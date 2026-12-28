#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read-only triage for YOGA logs, DiagnosticReports and issue regression signals (YGAP-13)."""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path
from typing import Any

UUID_RE = re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
HEX_RE = re.compile(r"\b0x[0-9A-Fa-f]+\b")
NUM_RE = re.compile(r"\b\d+\b")

# Known third-party / platform-noise signatures (LOG-12A..G). These are
# reported separately as "explained/non-kernel" and never counted as kernel
# regression failures; counts stay redacted (no SSIDs, IPs, paths or IDs).
NON_KERNEL_SIGNATURES = {
    "dia_ranking_crash": (re.compile(r"CommandBarRanking|__NSArray0 objectAtIndex", re.I), "LOG-12A", "third-party-app"),
    "dia_proxy_9816": (re.compile(r"failed to connect 3:-9816", re.I), "LOG-12A", "proxy-config"),
    "spotlight_donation_denied": (re.compile(r"SetStoreUpdateService|CoreSpotlight donation|not properly entitled", re.I), "LOG-12B", "third-party-entitlement"),
    "hid_entitlement_denied": (re.compile(r"IOHIDLibUserClient.*not entitled|not entitled for.*keyboard", re.I), "LOG-12C", "third-party-entitlement"),
    "contacts_sandbox_write": (re.compile(r"contactsd.*Sandbox access|Sandbox access to file-write-create denied", re.I), "LOG-12D", "sandbox-policy"),
    "mobileasset_sqlite": (re.compile(r"libsqlite3 API call with an unopened database|mobileassetd", re.I), "LOG-12D", "platform-daemon"),
    "xprotect_remediator": (re.compile(r"Pirrit Unhandled type|Error querying cloud docs root URL", re.I), "LOG-12E", "platform-security-noise"),
    "mdm_activation": (re.compile(r"mdmclient.*(?:DEP|activation)", re.I), "LOG-12G", "expected-no-mdm"),
    "cloudkit_no_account": (re.compile(r"CloudKit.*No primary account|Manatee.*not configured", re.I), "LOG-12G", "expected-no-account"),
    "contextstore_simulating_crash": (re.compile(r"Simulating crash", re.I), "LOG-12G", "platform-daemon"),
    "cfprefsd_missing_pref": (re.compile(r"cfprefsd.*Couldn't open", re.I), "LOG-12G", "platform-daemon"),
    "jetsam_label_missing": (re.compile(r"jetsamproperties.*Job missing a label", re.I), "LOG-12G", "platform-config"),
}

SIGNATURES = {
    "opengl_mipmap": re.compile(r"gldGenerateTexMipmaps|glGenerateMipmap", re.I),
    "metal_asset_upgrader": re.compile(r"MTLAssetUpgraderD|sliceIDForDevice", re.I),
    "video_wallpaper_12903": re.compile(r"VT-DS.*-12903|-12903.*VT-DS", re.I),
    "vpu_decode_stall": re.compile(r"dfrm reject|decOpen failed|dv decode", re.I),
    "skylight_digitizer_noise": re.compile(r"hid_event_callback: Invalid event type: 11", re.I),
    "ble_vsc_701": re.compile(r"status 701|BD_VSC_LE_META", re.I),
    "cryptexd_preboot": re.compile(r"cryptexd.*mkdirat|mkdirat.*Read-only file system", re.I),
    "cursor_surface": re.compile(r"set_cursor_surface|Cursor disabled", re.I),
    "iosurface_sid0": re.compile(r"SID: 0x0|fClientTask = 0x0", re.I),
    "shutdown_stall": re.compile(r"shutdown_stall|shutdownStall", re.I),
}


def redact(text: str) -> str:
    text = UUID_RE.sub("<UUID>", text)
    text = MAC_RE.sub("<MAC>", text)
    text = IP_RE.sub("<IP>", text)
    text = HEX_RE.sub("<HEX>", text)
    text = NUM_RE.sub("<N>", text)
    return text.strip()


def triage_lines(lines: list[str]) -> dict[str, Any]:
    signature_counts = collections.Counter()
    normalized = collections.Counter()
    for line in lines:
        for name, pattern in SIGNATURES.items():
            if pattern.search(line):
                signature_counts[name] += 1
        if re.search(r"\b(?:error|fault|E |F )\b", line, re.I):
            normalized[redact(line)] += 1
    non_kernel: collections.Counter[str] = collections.Counter()
    classified: collections.Counter[str] = collections.Counter()
    for line in lines:
        for name, (pattern, log_id, _category) in NON_KERNEL_SIGNATURES.items():
            if pattern.search(line):
                non_kernel[name] += 1
                classified[log_id] += 1
    return {
        "lines": len(lines),
        "signatures": dict(sorted(signature_counts.items())),
        "non_kernel": dict(sorted(non_kernel.items())),
        "non_kernel_by_log": dict(sorted(classified.items())),
        "non_kernel_total": sum(non_kernel.values()),
        "top": [{"count": count, "normalized": text} for text, count in normalized.most_common(20)],
    }


def count_ips(reports_dir: Path, limit: int = 500) -> dict[str, int]:
    counts: collections.Counter[str] = collections.Counter()
    if not reports_dir.is_dir():
        return {}
    for path in sorted(reports_dir.glob("*.ips"))[:limit]:
        try:
            first = path.read_text(encoding="utf-8", errors="replace").splitlines()[0]
            meta = json.loads(first)
            name = meta.get("procName") or meta.get("name") or path.stem.split("-")[0]
        except Exception:
            name = path.stem.split("-")[0]
        counts[str(name)] += 1
    return dict(sorted(counts.items()))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--log", type=Path, help="unified log text file (use '-' for stdin)")
    ap.add_argument("--reports-dir", type=Path, help="DiagnosticReports directory")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    lines: list[str] = []
    if args.log:
        if str(args.log) == "-":
            lines = sys.stdin.read().splitlines()
        else:
            lines = args.log.read_text(encoding="utf-8", errors="replace").splitlines()
    result: dict[str, Any] = {"format": "x1e-triage-v1"}
    if args.log:
        result["log"] = triage_lines(lines)
    if args.reports_dir:
        result["reports"] = count_ips(args.reports_dir)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        log_info = result.get("log")
        if log_info:
            print(f"lines={log_info['lines']}")
            for name, count in log_info["signatures"].items():
                print(f"signature {name}: {count}")
            for item in log_info["top"][:10]:
                print(f"{item['count']:6} {item['normalized']}")
        if "reports" in result:
            print("reports:")
            for name, count in result["reports"].items():
                print(f"{count:6} {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
