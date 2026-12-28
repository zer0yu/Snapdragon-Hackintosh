#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Read-only on-device verification for YOGA 83ED (macOS 27.3 / 26C62).

Phase-2 copy of the Phase-1 verifier with two deliberate fixes:
  * independent log windows are never subtracted (that could hide new errors);
  * LOG-08 cannot PASS from service state alone: it requires positive model
    compile/inference evidence, otherwise it reports PARTIAL.

This script NEVER writes system state, NEVER sleeps/reboots, NEVER runs sudo.
Usage: verify-on-device.sh --phase first-boot|runtime [--item LOG-xx ...]
                           [--window 10m] [--baseline FILE] [--json]
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import plistlib
import re
import subprocess
import sys
import time
from pathlib import Path

ITEMS = [
    "LOG-01", "LOG-02", "LOG-03", "LOG-04", "LOG-05", "LOG-06", "LOG-07", "LOG-08",
    "LOG-09", "LOG-10", "LOG-11", "LOG-12A", "LOG-12B", "LOG-12C", "LOG-12D",
    "LOG-12E", "LOG-12F", "LOG-12G",
]
ITEM_ALIASES = {"LOG-12": ["LOG-12A", "LOG-12B", "LOG-12C", "LOG-12D", "LOG-12E", "LOG-12F", "LOG-12G"]}

SYSCTLS = [
    "machdep.x1e_sleep", "debug.x1e_sleep_enable", "debug.x1e_sleep_max",
    "debug.x1e_power", "debug.x1e_batt_raw", "debug.x1e_gpu_diag",
    "debug.x1e_dvfs_diag", "debug.x1e_dvfs_cpu_res", "debug.x1e_tsens_cached",
    "debug.x1e_boot_wdog", "debug.x1e_hb_wdog", "debug.x1e_hw_wdog",
    "debug.x1e_edp_pwr_sleep", "debug.x1e_dispcc_sleep_mode",
    "debug.x1e_gpu_rscc_sleep", "debug.x1e_gpu_slumber",
    "debug.x1e_sleep_pd_mode", "debug.x1e_sleep_rpmh_mask",
    "debug.x1e_vpu_status", "debug.x1e_vtpv_status",
    "debug.x1e_wifi_sleep_mode", "debug.x1e_wifi_sleep_stats",
    "debug.x1e_bt_sleep_stats", "debug.x1e_usb_irq_stats",
    "debug.x1e_usb_idle_stats", "debug.x1e_typec_status",
    "debug.x1e_usb4_status", "debug.x1e_flip_status",
    "debug.x1e_clickpad", "debug.x1e_trackpad_test",
    "debug.x1e_input_boost", "debug.x1e_cdsp_stats",
    "debug.x1e_ane_chipid",
]

SAFE_BOOTARG_VALUE_PATTERNS = {
    "x1e-wifi-aj": r"[0-2]",
    "x1e-sleep": r"[01]",
    "x1e-camera": r"[0-3]",
    "x1e-usb4": r"[0-7]",
    "x1e-touch-native": r"[0-2]",
    "x1e-dp-auto": r"[0-3]",
    "x1e-wifi-sleep-mode": r"[0-2]",
}

LOG_NEEDLES = {
    "gpu_zero_client": ["fClientTask = 0x0", "fClientTask = 0", "SID: 0x0"],
    "gpu_fault": ["X1EGpuPanic", "GPU hang", "gpu reset", "IOSurface failure", "X1EAdreno"],
    "endpointsecurity": ["endpointsecurityd", "EndpointSecurity"],
    "xprotect": ["XProtectRemediator", "Pirrit", "xprotectd"],
    "wifi_errors": ["Bad page", "failed to set mhi state", "ath12k: failed", "ath12k error", "MHI error", "MHI timeout"],
    "wifi_ie": ["a80211: scan IE bounded", "scan IE"],
    "battery_guard": ["sleep guard held AC state", "wake guard released", "x1e-batt", "invalidate samples"],
    "work_interval": ["work_interval", "host_statistics64"],
    "i2c_hid": ["SnapI2CHIDBus", "IOHIDEventDriver", "geni-i2c-hid"],
    "ane": ["x1e-aned", "compileModel failed", "negative cache", "x1e-npud"],
    "vt": ["VT-DS", "decOpen failed", "x1e-vt-encoderd", "dfrm reject"],
    "nstat_848": ["below minimum 848", "TCP details message"],
    "dia": ["CommandBarRanking", "__NSArray0 objectAtIndex", "-9816"],
    "spotlight": ["SetStoreUpdateService", "CoreSpotlight donation", "not properly entitled"],
    "hid_entitlement": ["IOHIDLibUserClient", "not entitled for keyboard"],
    "contacts": ["Sandbox access to file-write-create", "contactsd"],
    "mobileasset": ["libsqlite3 API call with an unopened database", "mobileassetd"],
    "xprotect_noise": ["Pirrit Unhandled type", "cloud docs root URL"],
    "bt_driver": ["status 701", "status 717", "BD_VSC_LE_META", "0xFCE9"],
    "env_noise": ["mdmclient", "CloudKit", "Simulating crash", "cfprefsd", "jetsamproperties"],
    "watchdog": ["shutdown_stall", "shutdownStall", "watchdog"],
    "hid_noise": ["Invalid event type: 11", "hid_event_callback"],
}
ALL_NEEDLES = sorted({n for values in LOG_NEEDLES.values() for n in values})

PROTECTED_JOBS = [
    "com.apple.endpointsecurity.endpointsecurityd",
    "com.apple.security.xprotectd",
    "com.apple.prngseedd",
    "com.apple.watchdogd",
]
OWN_JOBS = [
    "com.x1e.disabled-jobs", "com.x1e.airplay-defaults", "com.x1e.clock-floor",
    "com.x1e.aned", "com.x1e.npud", "com.x1e.vt-encoderd",
]

REDACTIONS = [
    (re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b"), "<UUID>"),
    (re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b"), "<MAC>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<IP>"),
    (re.compile(r"(?i)\b(ser|serial)\s*=\s*(\"[^\"]*\"|\S+)"), r"\1=<redacted>"),
    (re.compile(r"(?i)\b(ssid|bssid)\s*=\s*(\"[^\"]*\"|\S+)"), r"\1=<redacted>"),
    (re.compile(r"/Users/[^ \t\n\r\"']+"), "<user-path>"),
]

ANE_LOG_NEEDLES = (
    "compileModel failed",
    "loadModel failed",
    "negative cache",
    "fail_reason",
    "compileModel OK",
    "loadModel OK",
    "reqdone",
)


def redact(value, limit=2400):
    text = "" if value is None else str(value)
    for pat, repl in REDACTIONS:
        text = pat.sub(repl, text)
    if len(text) > limit:
        text = text[:limit] + "…<truncated>"
    return text


def run(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except Exception as exc:  # read-only tooling: report, never abort
        return 127, "", str(exc)


def read_text(path, max_bytes=2_000_000):
    try:
        with open(path, "rb") as handle:
            data = handle.read()
        return data[-max_bytes:].decode("utf-8", errors="replace") if data else ""
    except OSError:
        return None


def sysctl_get(name):
    rc, out, _err = run(["/usr/sbin/sysctl", "-n", name])
    return redact(out) if rc == 0 else None


def defaults_read(domain, key):
    rc, out, _ = run(["/usr/bin/defaults", "read", domain, key])
    return out if rc == 0 else None


def defaults_domain(domain):
    rc, out, _ = run(["/usr/bin/defaults", "export", domain, "-"])
    if rc != 0 or not out:
        return None
    try:
        parsed = plistlib.loads(out.encode("utf-8", errors="replace"))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def launchd_state(label):
    rc, out, _ = run(["/bin/launchctl", "print", "system/" + label], timeout=8)
    if rc != 0:
        return {"loaded": False}
    state = None
    pid = None
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("state ="):
            state = s.split("=", 1)[1].strip()
        elif s.startswith("pid ="):
            pid = s.split("=", 1)[1].strip()
    return {"loaded": True, "state": state, "pid": pid}


def launchd_overrides():
    rc, out, _ = run(["/bin/launchctl", "print-disabled", "system"], timeout=8)
    result = {}
    if rc != 0:
        return None
    wanted = set(PROTECTED_JOBS + OWN_JOBS)
    for line in out.splitlines():
        m = re.match(r'\s*"([^"]+)"\s*=>\s*(disabled|enabled|true|false)\b', line)
        if m and m.group(1) in wanted:
            result[m.group(1)] = m.group(2) in ("disabled", "true")
    return result


def extract_ioreg():
    rc, out, _ = run(["/usr/sbin/ioreg", "-lw0"], timeout=45)
    wanted = {
        "X1EBattery": re.compile(r'"X1EBattery"\s*=\s*"([^"]*)"'),
        "X1EGpuIdleUnpins": re.compile(r'"(X1EGpuIdleUnpins|X1EGpuIdleUnpinMiB|X1EGpuSlumberEntries|X1EGpuResets)"\s*=\s*"?([^",}]+)'),
        "wifi": re.compile(r'"(wifiM3State|wifiM3FailCount|wifiMode|X1ECamera)"\s*=\s*"?([^",}]+)'),
        "external": re.compile(r'"(X1EExternalFetch|X1EExternalDisplay)"\s*=\s*"?([^",}]+)'),
    }
    found = {}
    if rc != 0:
        return found
    for line in out.splitlines():
        s = line.strip()
        m = wanted["X1EBattery"].search(s)
        if m:
            found["X1EBattery"] = redact(m.group(1), 800)
            continue
        m = wanted["X1EGpuIdleUnpins"].search(s)
        if m:
            found[m.group(1)] = redact(m.group(2), 120)
            continue
        m = wanted["wifi"].search(s)
        if m:
            found[m.group(1)] = redact(m.group(2), 200)
            continue
        m = wanted["external"].search(s)
        if m:
            found[m.group(1)] = redact(m.group(2), 120)
    return found


def extract_vm_stat():
    rc, out, _ = run(["/usr/bin/vm_stat"], timeout=10)
    if rc != 0:
        return {}
    result = {}
    for line in out.splitlines():
        for key in ("Pages free", "Pages active", "Pages inactive", "Pages wired down", "Pages speculative"):
            if line.startswith(key):
                m = re.search(r":\s*(\d+)", line)
                if m:
                    result[key] = int(m.group(1))
    return result


def pmset_sleep_wake():
    rc, out, _ = run(["/usr/bin/pmset", "-g", "log"], timeout=20)
    if rc != 0:
        return {"available": False}
    lines = [ln for ln in out.splitlines() if re.search(r"\b(Sleep|Wake|DarkWake)\b", ln)]
    recent = [redact(ln, 360) for ln in lines[-12:]]
    counts = {"sleep": 0, "wake": 0, "darkwake": 0}
    for ln in lines:
        low = ln.lower()
        if " sleep " in low or low.endswith(" sleep"):
            counts["sleep"] += 1
        if " darkwake " in low:
            counts["darkwake"] += 1
        elif " wake " in low:
            counts["wake"] += 1
    return {"available": True, "counts": counts, "recent": recent}


def summarize_bootargs(raw: str) -> dict:
    """Return bootarg hashes/counts and safe allowlisted x1e values only."""
    tokens = re.findall(r"\S+", raw or "")
    x1e = sorted(t for t in tokens if t.startswith("x1e-"))
    safe = {}
    for tok in x1e:
        key, sep, value = tok.partition("=")
        pattern = SAFE_BOOTARG_VALUE_PATTERNS.get(key)
        if pattern is None:
            continue
        candidate = value if sep else "1"
        if re.fullmatch(pattern, candidate):
            safe[key] = candidate
    return {
        "available": True,
        "sha256": hashlib.sha256((raw or "").encode("utf-8")).hexdigest(),
        "x1e_token_count": len(x1e),
        "x1e_tokens_sha256": hashlib.sha256("\n".join(x1e).encode("utf-8")).hexdigest(),
        "x1e_safe": safe,
        "x1e_wifi_aj": safe.get("x1e-wifi-aj", "unset"),
    }


def bootargs_summary():
    rc, out, _ = run(["/usr/sbin/sysctl", "-n", "kern.bootargs"])
    if rc != 0:
        return {"available": False}
    return summarize_bootargs(out)


def uname_summary(runner=None):
    """Return only sysname/release/machine; never include the private nodename."""
    runner = runner or run
    result = {}
    for flag, key in (("-s", "sysname"), ("-r", "release"), ("-m", "machine")):
        rc, out, _ = runner(["/usr/bin/uname", flag])
        result[key] = out.strip() if rc == 0 else None
    return result


def airplay_defaults_snapshot():
    values = {
        "com.apple.airplay.senderSupports4k60444": defaults_read("com.apple.airplay", "senderSupports4k60444"),
        "com.apple.airplay.AVConferenceBasedScreenMirroring": defaults_read("com.apple.airplay", "AVConferenceBasedScreenMirroring"),
        "com.apple.coremedia.wirelessdisplay_encoder_codec_type": defaults_read("com.apple.coremedia", "wirelessdisplay_encoder_codec_type"),
    }
    domain = defaults_domain("com.apple.ScreenSharingServer")
    host = domain.get("hostSettings") if isinstance(domain, dict) else None
    if isinstance(host, dict) and "preventHighPerformanceConnections" in host:
        values["com.apple.ScreenSharingServer.hostSettings.preventHighPerformanceConnections"] = host["preventHighPerformanceConnections"]
    else:
        values["com.apple.ScreenSharingServer.hostSettings.preventHighPerformanceConnections"] = None
    return values


def disabled_state_snapshot():
    state_path = Path("/private/var/db/x1e-disabled-jobs.json")
    owned = []
    state_readable = False
    if state_path.is_file():
        raw = read_text(state_path, 512_000)
        try:
            data = json.loads(raw or "{}")
            state_readable = True
            owned_obj = data.get("owned", data.get("services", {})) if isinstance(data, dict) else {}
            if isinstance(owned_obj, dict):
                owned = sorted(str(k) for k in owned_obj)
            elif isinstance(owned_obj, list):
                owned = sorted(str(x) for x in owned_obj)
        except Exception:
            state_readable = False
    labels = sorted(set(PROTECTED_JOBS + OWN_JOBS))
    return {
        "state_file_present": state_path.is_file(),
        "state_file_parsed": state_readable,
        "owned_labels": owned,
        "overrides": launchd_overrides(),
        "states": {label: launchd_state(label) for label in labels},
    }


def collect_log_counts(window):
    needles = " OR ".join(
        'eventMessage CONTAINS[c] "' + needle.replace("\\", "\\\\").replace('"', '\\"') + '"'
        for needle in ALL_NEEDLES
    )
    predicate = f'({needles}) AND NOT (process == "log" OR process == "logger")'
    rc, out, err = run(
        ["/usr/bin/log", "show", "--last", window, "--style", "compact", "--predicate", predicate],
        timeout=180,
    )
    if rc != 0:
        return None, err[:300]
    counts = {key: 0 for key in LOG_NEEDLES}
    for line in out.splitlines():
        low = line.lower()
        for key, needles in LOG_NEEDLES.items():
            if any(needle.lower() in low for needle in needles):
                counts[key] += 1
    return counts, None


def window_to_seconds(window: str) -> int:
    match = re.fullmatch(r"(\d+)([smhd])", window or "")
    if not match:
        return 0
    value = int(match.group(1))
    return value * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2)]


def boot_time_epoch() -> float | None:
    rc, out, _ = run(["/usr/sbin/sysctl", "-n", "kern.boottime"])
    if rc != 0:
        return None
    match = re.search(r"sec\s*=\s*(\d+)", out)
    return float(match.group(1)) if match else None


def select_ane_window_lines(
    raw: bytes,
    cursor,
    *,
    current_boot_epoch=None,
    current_inode=None,
) -> tuple[list[str], bool, str]:
    """Return ONLY post-baseline lines from the same boot; never trust mtime alone."""
    if not isinstance(cursor, dict):
        return [], False, "no baseline ANE log cursor"
    try:
        c_boot = float(cursor.get("boot_epoch"))
        c_off = int(cursor.get("offset"))
        c_inode = int(cursor.get("inode"))
    except (TypeError, ValueError):
        return [], False, "malformed baseline ANE log cursor"
    if not isinstance(current_boot_epoch, (int, float)):
        return [], False, "current boot time unavailable"
    if abs(c_boot - float(current_boot_epoch)) > 1.0:
        return [], False, "baseline cursor belongs to a different boot"
    if current_inode is not None and c_inode != int(current_inode):
        return [], False, "ANE log inode changed/rotated since baseline"
    if c_off < 0 or c_off > len(raw):
        return [], False, "ANE log truncated before baseline cursor"
    prefix_sha = cursor.get("prefix_sha256")
    if not isinstance(prefix_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", prefix_sha):
        return [], False, "baseline ANE log cursor missing valid prefix_sha256"
    if hashlib.sha256(raw[:c_off]).hexdigest() != prefix_sha:
        return [], False, "ANE log prefix changed/truncated since baseline cursor"
    window = raw[c_off:]
    if len(window) > 8 * 1024 * 1024:
        return [], False, "ANE log post-baseline window exceeds 8 MiB bound"
    if c_off > 0 and raw[c_off - 1 : c_off] != b"\n":
        newline = window.find(b"\n")
        if newline < 0:
            return [], True, "no complete post-baseline line"
        window = window[newline + 1 :]
    lines = window.decode("utf-8", "replace").splitlines()
    return lines, True, "same-boot post-baseline cursor window"


def ane_log_cursor(path="/var/log/x1e-aned.log", boot_epoch=None, now_epoch=None) -> dict:
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY)
        st = os.fstat(fd)
        offset = st.st_size
        chunks = []
        remaining = offset
        while remaining > 0:
            chunk = os.read(fd, min(1 << 20, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        prefix = b"".join(chunks)
        return {
            "path": path,
            "inode": st.st_ino,
            "offset": offset,
            "prefix_sha256": hashlib.sha256(prefix).hexdigest() if len(prefix) == offset else None,
            "boot_epoch": boot_epoch,
            "captured_epoch": now_epoch,
            "present": True,
        }
    except OSError:
        return {
            "path": path,
            "inode": None,
            "offset": None,
            "prefix_sha256": None,
            "boot_epoch": boot_epoch,
            "captured_epoch": now_epoch,
            "present": False,
        }
    finally:
        if fd >= 0:
            os.close(fd)


def evaluate_ane_evidence(
    lines,
    *,
    window_verified=False,
    window_reason="",
    boot_epoch=None,
    log_mtime=None,
    now_epoch=None,
    window_seconds=None,
    cursor_captured_epoch=None,
) -> dict:
    """Associate compile/load/request events internally; emit aggregates only.

    A post-baseline cursor only proves events are in the current acceptance
    window when the cursor itself was captured within that window.  Without a
    valid window_seconds + cursor.captured_epoch the evidence stays unproven.
    """
    line_list = [str(raw_line) for raw_line in (lines or [])]
    compile_models = set()
    loaded_handles = {}
    associated_count = 0
    unrelated_success = 0
    inference_fail = 0
    compile_fail = 0
    load_fail = 0
    negative_cache_fail = 0
    for line in line_list:
        low = line.lower()
        if "compilemodel rejected by negative cache" in low:
            compile_fail += 1
            negative_cache_fail += 1
        elif "compilemodel failed" in low:
            compile_fail += 1
        if "loadmodel rejected by negative cache" in low:
            load_fail += 1
            negative_cache_fail += 1
        elif "loadmodel failed" in low:
            load_fail += 1
        if "compilemodel ok" in low:
            match = re.search(r"hash=([0-9a-fA-F]{8,})", line)
            if match:
                compile_models.add(match.group(1).lower())
        if "loadmodel ok" in low:
            mh = re.search(r"handle=(0x[0-9a-fA-F]+)", line)
            mhash = re.search(r"hash=([0-9a-fA-F]{8,})", line)
            if mh and mhash:
                loaded_handles[mh.group(1).lower()] = mhash.group(1).lower()
        if "reqdone" in low:
            mh = re.search(r"handle=(0x[0-9a-fA-F]+)", line)
            ok = re.search(r"ok=([01])", line)
            if ok and ok.group(1) == "0":
                inference_fail += 1
            elif ok and ok.group(1) == "1":
                handle = mh.group(1).lower() if mh else None
                model_hash = loaded_handles.get(handle) if handle else None
                if model_hash and model_hash in compile_models:
                    associated_count += 1
                else:
                    unrelated_success += 1
        if "request fail" in low or "inference fail" in low:
            inference_fail += 1
    numeric = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)
    window_ok = numeric(window_seconds) and float(window_seconds) > 0
    cursor_ok = numeric(cursor_captured_epoch)
    now_ok = numeric(now_epoch)
    mtime_ok = numeric(log_mtime)
    boot_ok = numeric(boot_epoch)
    cursor_within_window = False
    if window_ok and cursor_ok and now_ok:
        now_f = float(now_epoch)
        captured_f = float(cursor_captured_epoch)
        # Cursor must be no older than the acceptance window start and no
        # later than now; no pre-window tolerance is allowed.
        cursor_within_window = now_f - float(window_seconds) <= captured_f <= now_f
        if boot_ok and captured_f < float(boot_epoch):
            cursor_within_window = False
    fresh = (
        bool(window_verified)
        and boot_ok
        and mtime_ok
        and now_ok
        and window_ok
        and cursor_ok
        and cursor_within_window
        and float(boot_epoch) <= float(log_mtime) <= float(now_epoch)
        and float(log_mtime) >= float(cursor_captured_epoch)
    )
    if not window_verified:
        reason = window_reason or "window not verified"
    elif not window_ok:
        reason = "window_seconds missing/invalid"
    elif not cursor_ok:
        reason = "baseline ANE cursor captured_epoch missing/invalid"
    elif not now_ok:
        reason = "current epoch unavailable"
    elif not cursor_within_window:
        reason = "baseline ANE cursor outside current acceptance window"
    elif not mtime_ok:
        reason = "ANE log mtime unavailable"
    elif not fresh:
        reason = "ANE log mtime outside current boot/window after baseline cursor"
    else:
        reason = window_reason or "window verified"
    proven = (
        fresh
        and associated_count > 0
        and inference_fail == 0
        and compile_fail == 0
        and load_fail == 0
        and negative_cache_fail == 0
        and unrelated_success == 0
    )
    return {
        "fresh": fresh,
        "window_verified": bool(window_verified),
        "cursor_within_window": cursor_within_window,
        "window_seconds": int(window_seconds) if window_ok else 0,
        "window_lines": len(line_list),
        "proven": proven,
        "compile_ok_model_count": len(compile_models),
        "loaded_handle_count": len(loaded_handles),
        "associated_inference_count": associated_count,
        "unrelated_inference_success": unrelated_success,
        "inference_fail": inference_fail,
        "compile_fail": compile_fail,
        "load_fail": load_fail,
        "negative_cache_fail": negative_cache_fail,
        "reason": reason,
    }


def ane_log_counts(
    boot_epoch=None,
    now_epoch=None,
    window_seconds=None,
    baseline_cursor=None,
    *,
    aned_path="/var/log/x1e-aned.log",
    npud_path="/var/log/x1e-npud.log",
    after_stat=None,
):
    """Read metadata and bytes from the SAME open fd (rotation-safe).

    A path rotation between stat() and open(path) must never pair the old
    inode/mtime with new file contents.  Opening once and fstat()/read() on that
    fd keeps the evidence bound to one inode; after_stat is an optional test
    injection point used to rotate the path between fstat and read.
    """
    out = {}
    for path, needles, is_aned in (
        (aned_path, list(ANE_LOG_NEEDLES), True),
        (npud_path, ["CDSP transport not ready", "not ready", "x1e-npud"], False),
    ):
        fd = -1
        try:
            fd = os.open(path, os.O_RDONLY)
            st = os.fstat(fd)
            if after_stat is not None:
                after_stat()
            chunks = []
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                chunks.append(chunk)
            raw = b"".join(chunks)
            st_after = os.fstat(fd)
        except OSError:
            out[path] = {"present": False}
            continue
        finally:
            if fd >= 0:
                os.close(fd)
        snapshot_stable = (
            st.st_ino == st_after.st_ino
            and st.st_size == st_after.st_size
            and st.st_mtime_ns == st_after.st_mtime_ns
            and st.st_ctime_ns == st_after.st_ctime_ns
            and len(raw) == st_after.st_size
        )
        text = raw[-4_000_000:].decode("utf-8", errors="replace") if raw else ""
        counts = {n: text.lower().count(n.lower()) for n in needles}
        tail_lines = text.splitlines()
        entry = {
            "present": True,
            "counts": counts,
            "mtime_epoch": st_after.st_mtime,
            "inode": st_after.st_ino,
            "size": st_after.st_size,
            "snapshot_stable": snapshot_stable,
        }
        if is_aned:
            counts["compile ok events"] = sum(
                1 for ln in tail_lines if "compilemodel ok" in ln.lower() or "compileModel OK" in ln
            )
            counts["inference ok events"] = sum(
                1 for ln in tail_lines if "reqdone" in ln.lower() and "ok=1" in ln
            )
            counts["inference fail events"] = sum(
                1 for ln in tail_lines if "reqdone" in ln.lower() and "ok=0" in ln
            )
            if not snapshot_stable:
                lines, window_verified, window_reason = (
                    [],
                    False,
                    "ANE log changed/truncated during read; cannot prove append-only window",
                )
            else:
                lines, window_verified, window_reason = select_ane_window_lines(
                    raw,
                    baseline_cursor,
                    current_boot_epoch=boot_epoch,
                    current_inode=entry.get("inode"),
                )
            entry["evidence"] = evaluate_ane_evidence(
                lines,
                window_verified=window_verified,
                window_reason=window_reason,
                boot_epoch=boot_epoch,
                log_mtime=entry["mtime_epoch"],
                now_epoch=now_epoch,
                window_seconds=window_seconds,
                cursor_captured_epoch=(
                    baseline_cursor.get("captured_epoch")
                    if isinstance(baseline_cursor, dict)
                    else None
                ),
            )
        out[path] = entry
    return out


def ane_evidence_summary(ane_logs):
    """Return evaluated current-window ANE aggregate evidence (never PASS from counts)."""
    if not isinstance(ane_logs, dict):
        return {"proven": False, "reason": "ANE logs missing"}
    aned = ane_logs.get("/var/log/x1e-aned.log")
    if isinstance(aned, dict) and isinstance(aned.get("evidence"), dict):
        return aned["evidence"]
    return {
        "fresh": False,
        "window_verified": False,
        "cursor_within_window": False,
        "window_seconds": 0,
        "window_lines": 0,
        "proven": False,
        "compile_ok_model_count": 0,
        "loaded_handle_count": 0,
        "associated_inference_count": 0,
        "unrelated_inference_success": 0,
        "inference_fail": 0,
        "compile_fail": 0,
        "load_fail": 0,
        "negative_cache_fail": 0,
        "reason": "ANE evidence not evaluated for current boot/window",
    }


def log_window_hits(log_counts, baseline_counts=None):
    """Independent sliding-window windows cannot be subtracted.

    The previous verifier computed max(0, current - baseline), which hides new
    error hits whenever the baseline window happened to contain more matches.
    Each window is independent, so its counts are the hits for that window.
    """
    if not isinstance(log_counts, dict):
        return None
    return {str(key): max(0, int(value)) for key, value in log_counts.items()}


def collect_baseline(window, include_logs=True, baseline_ane_cursor=None):
    sw_rc, sw_out, _ = run(["/usr/bin/sw_vers"])
    now_epoch = time.time()
    boot_epoch = boot_time_epoch()
    window_seconds = window_to_seconds(window)
    current_ane_cursor = ane_log_cursor("/var/log/x1e-aned.log", boot_epoch, now_epoch)
    snapshot = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generated_epoch": now_epoch,
        "boot_epoch": boot_epoch,
        "window_seconds": window_seconds,
        "sw_vers": [ln for ln in sw_out.splitlines()] if sw_rc == 0 else [],
        "uname": uname_summary(),
        "bootargs": bootargs_summary(),
        "sysctls": {},
        "vm_stat": extract_vm_stat(),
        "pmset_batt": redact(run(["/usr/bin/pmset", "-g", "batt"])[1], 500),
        "sleep_wake": pmset_sleep_wake(),
        "ioreg": extract_ioreg(),
        "launchd": disabled_state_snapshot(),
        "airplay_defaults": airplay_defaults_snapshot(),
        "cdsp_stats": sysctl_get("debug.x1e_cdsp_stats"),
        "ane_log_cursor": current_ane_cursor,
        "ane_logs": ane_log_counts(
            boot_epoch, now_epoch, window_seconds, baseline_cursor=baseline_ane_cursor
        ),
    }
    for name in SYSCTLS:
        snapshot["sysctls"][name] = sysctl_get(name)
    snapshot["log_window"] = window
    snapshot["log_counts"] = None
    snapshot["log_error"] = None
    if include_logs:
        counts, err = collect_log_counts(window)
        snapshot["log_counts"] = counts
        snapshot["log_error"] = err
    return snapshot


def status_for_item(item, base, log_counts, delta, log_ok, baseline_loaded):
    note = []

    def delta_of(key):
        if isinstance(delta, dict) and key in delta:
            return delta[key]
        return (log_counts or {}).get(key, 0)

    boot_ok = bool(base.get("bootargs", {}).get("available"))  # noqa: F841 - schema parity
    x1e_loaded = any(  # noqa: F841 - schema parity
        base.get("sysctls", {}).get(k) is not None
        for k in ("machdep.x1e_sleep", "debug.x1e_gpu_diag", "debug.x1e_sleep_enable")
    )
    state = base.get("launchd", {})
    air = base.get("airplay_defaults", {})
    if item == "LOG-01":
        if not log_ok:
            return "BLOCKED", "log show unavailable"
        hits = delta_of("gpu_zero_client") + delta_of("gpu_fault")
        s = "FAIL" if hits else "PARTIAL"
        return s, f"window hits={hits}; 30 min multi-app + IOSurface/BO counters still required"
    if item == "LOG-02":
        overrides = state.get("overrides")
        if overrides is None:
            return "BLOCKED", "launchctl print-disabled unavailable"
        disabled_protected = [x for x in PROTECTED_JOBS if overrides.get(x)]
        disabled_owned = sorted(k for k, v in overrides.items() if v)  # noqa: F841
        preexisting_allowed = {"com.apple.watchdogd"}
        unexpected = [x for x in disabled_protected if x not in preexisting_allowed]
        owned_protected = [x for x in (state.get("owned_labels") or []) if x in PROTECTED_JOBS]
        if unexpected or owned_protected:
            return "FAIL", f"protected security job disabled: unexpected={unexpected} owned={owned_protected}; owned={state.get('owned_labels')}"
        if disabled_protected:
            note.append(f"preexisting allowed disable={disabled_protected}")
        note.append(f"owned={state.get('owned_labels')}")
        if state.get("state_file_present") and not state.get("state_file_parsed"):
            return "FAIL", "ownership state file present but unparseable"
        return "PASS", "; ".join(note) + "; explicit authorization required for any disable experiment"
    if item in ("LOG-03", "LOG-04"):
        if not log_ok:
            return "BLOCKED", "log show unavailable"
        hits = delta_of("work_interval")
        s = "FAIL" if hits else "PARTIAL"
        return s, f"quick host_statistics64/work_interval log hits={hits}; ABI exercised by host suite only"
    if item == "LOG-05":
        batt = base.get("sysctls", {}).get("debug.x1e_batt_raw")
        pwr = base.get("sysctls", {}).get("debug.x1e_power")
        guard_hits = delta_of("battery_guard") if log_ok else None
        if batt is None and pwr is None:
            return "BLOCKED", "debug.x1e_batt_raw/debug.x1e_power absent"
        return "PARTIAL", f"batt/power sysctls present; guard_log_hits={guard_hits}; raw mWh 8h/24h sleep test required"
    if item == "LOG-06":
        expected = {
            "com.apple.airplay.senderSupports4k60444": "0",
            "com.apple.airplay.AVConferenceBasedScreenMirroring": "0",
            "com.apple.coremedia.wirelessdisplay_encoder_codec_type": "avc1",
            "com.apple.ScreenSharingServer.hostSettings.preventHighPerformanceConnections": True,
        }
        missing = []
        wrong = []
        for key, exp in expected.items():
            got = air.get(key)
            if got is None:
                missing.append(key)
            else:
                if key.endswith("preventHighPerformanceConnections"):
                    ok = got is True
                else:
                    ok = str(got) == exp
                if not ok:
                    wrong.append(f"{key}={got!r}")
        if wrong:
            return "FAIL", "unexpected values: " + ", ".join(wrong)
        if missing:
            return "PARTIAL", "not installed/missing: " + ", ".join(missing)
        return "PASS", "four AirPlay/ScreenSharing compatibility keys present with expected types"
    if item == "LOG-07":
        if not log_ok:
            return "BLOCKED", "log show unavailable"
        wifi_err = delta_of("wifi_errors")
        ie = delta_of("wifi_ie")
        aj = base.get("bootargs", {}).get("x1e_wifi_aj")
        s = "FAIL" if wifi_err else "PARTIAL"
        return s, f"x1e-wifi-aj={aj}; wifi error hits={wifi_err}, IE trim logs={ie}; 2h+10 sleep cycles required"
    if item == "LOG-08":
        logs = base.get("ane_logs", {})
        evidence = ane_evidence_summary(logs)
        x1e_aned = state.get("states", {}).get("com.x1e.aned", {})
        x1e_npud = state.get("states", {}).get("com.x1e.npud", {})
        apple = state.get("states", {}).get("com.apple.aned", {})
        compile_fail = int(evidence.get("compile_fail", 0))
        load_fail = int(evidence.get("load_fail", 0))
        inference_fail = int(evidence.get("inference_fail", 0))
        negative_cache_fail = int(evidence.get("negative_cache_fail", 0))
        if compile_fail > 0 or load_fail > 0 or inference_fail > 0 or negative_cache_fail > 0:
            return "PARTIAL", (
                f"x1e-aned loaded={x1e_aned.get('loaded')} state={x1e_aned.get('state')}; "
                f"compile_fail={compile_fail}, load_fail={load_fail}, "
                f"inference_fail={inference_fail}, negative_cache_fail={negative_cache_fail}; "
                f"verify negative-cache flow and real H16G model"
            )
        if x1e_aned.get("loaded") and x1e_aned.get("state") == "running":
            if evidence.get("proven") is True:
                return "PASS", (
                    f"x1e-aned running; verified same-boot post-baseline associated compile/inference evidence "
                    f"(models={evidence.get('compile_ok_model_count', 0)}, "
                    f"requests={evidence.get('associated_inference_count', 0)}); "
                    f"manual Photos/Vision check still required"
                )
            return "PARTIAL", (
                f"x1e-aned running but no verified current-boot/window model compile/inference evidence "
                f"(window_verified={evidence.get('window_verified')}, fresh={evidence.get('fresh')}, "
                f"cursor_within_window={evidence.get('cursor_within_window')}, "
                f"window_seconds={evidence.get('window_seconds')}, "
                f"associated={evidence.get('associated_inference_count', 0)}, "
                f"unrelated={evidence.get('unrelated_inference_success', 0)}, "
                f"inference_fail={evidence.get('inference_fail', 0)}, "
                f"compile_fail={evidence.get('compile_fail', 0)}, load_fail={evidence.get('load_fail', 0)}, "
                f"negative_cache_fail={evidence.get('negative_cache_fail', 0)}, "
                f"reason={evidence.get('reason')}, npud_loaded={bool(x1e_npud.get('loaded'))}); "
                f"service state alone is not PASS"
            )
        return "PARTIAL", (
            f"xAne not promoted (x1e.aned loaded={x1e_aned.get('loaded')}, "
            f"stock loaded={apple.get('loaded')}); fail-safe stock state acceptable"
        )
    if item == "LOG-09":
        if not log_ok:
            return "BLOCKED", "log show unavailable"
        hits = delta_of("i2c_hid") + delta_of("hid_noise")
        ioreg_blob = json.dumps(base.get("ioreg", {}))
        seen = "SnapI2CHIDBus" in ioreg_blob or "IOHIDEventDriver" in ioreg_blob
        return ("FAIL" if hits else "PARTIAL"), f"i2c/hid log hits={hits}; ioreg match={seen}; final prelink uniqueness needs V2 artifact check"
    if item == "LOG-10":
        if not log_ok:
            return "BLOCKED", "log show unavailable"
        hits = delta_of("watchdog") + delta_of("gpu_fault") + delta_of("vt")
        return ("FAIL" if hits else "PARTIAL"), f"watchdog/freeze/vt hits={hits}; freeze is not reproducible and 24-72h mixed load required"
    if item == "LOG-11":
        hits = delta_of("nstat_848") if log_ok else None
        return "PARTIAL", f"nstat 832-vs-848 warning hits={hits}; ABI difference not patched (needs 27.3 headers)"
    if item == "LOG-12A":
        hits = delta_of("dia") if log_ok else None
        return "PARTIAL", f"Dia signature hits={hits}; manual 20 operations required"
    if item == "LOG-12B":
        hits = delta_of("spotlight") if log_ok else None
        return "PARTIAL", f"Spotlight donation/entitlement hits={hits}; 10 min donation-off check required"
    if item == "LOG-12C":
        hits = delta_of("hid_entitlement") if log_ok else None
        return "PARTIAL", f"HID entitlement hits={hits}; TCC Input Monitoring baseline is manual"
    if item == "LOG-12D":
        hits = (delta_of("contacts") + delta_of("mobileasset")) if log_ok else None
        return "PARTIAL", f"contacts/mobileasset hits={hits}; sandbox-policy audit only"
    if item == "LOG-12E":
        hits = delta_of("xprotect") if log_ok else None
        return "PARTIAL", f"XProtect hits={hits}; stock service untouched; disablement needs explicit per-label authorization"
    if item == "LOG-12F":
        hits = delta_of("bt_driver") if log_ok else None
        stats = base.get("sysctls", {}).get("debug.x1e_bt_sleep_stats")
        return ("FAIL" if (isinstance(hits, int) and hits > 0) else "PARTIAL"), f"bt-vsc error hits={hits}; sleep stats present={stats is not None}; manual 20 sleep/wake HID cycles required"
    if item == "LOG-12G":
        if not log_ok:
            return "BLOCKED", "log show unavailable"
        noise = sum(delta_of(k) for k in ("env_noise", "spotlight", "contacts", "mobileasset"))
        return "PASS", f"explained/non-kernel noise hits={noise}; do not count toward kernel failure"
    return "BLOCKED", "unknown item"


def normalize_items(raw_items):
    if not raw_items:
        return list(ITEMS)
    out = []
    for item in raw_items:
        key = item.upper()
        if key in ITEM_ALIASES:
            out.extend(ITEM_ALIASES[key])
        elif key in ITEMS:
            out.append(key)
        else:
            raise SystemExit(f"unknown --item {item!r}; choices: {', '.join(ITEMS)} or LOG-12")
    return [x for x in ITEMS if x in set(out)]


def main(argv=None):
    ap = argparse.ArgumentParser(add_help=True, description="Read-only YOGA 83ED on-device verification")
    ap.add_argument("--phase", choices=["first-boot", "runtime"], default="runtime")
    ap.add_argument("--item", action="append", default=[], help="LOG-01..LOG-12G (repeatable; LOG-12 expands to 12A-G)")
    ap.add_argument("--window", default="10m", help="log show window, e.g. 10m/1h (default 10m)")
    ap.add_argument("--baseline", help="first-boot JSON output for reference comparison")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    ap.add_argument(
        "--strict",
        action="store_true",
        help="return non-zero if any selected item is not PASS (PARTIAL/BLOCKED are not acceptance)",
    )
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    if not re.fullmatch(r"\d+[smhd]", args.window):
        print("invalid --window (use e.g. 30s, 10m, 1h, 1d)", file=sys.stderr)
        return 2
    baseline_obj = None
    baseline_ane_cursor = None
    if args.baseline:
        try:
            baseline_obj = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"cannot read --baseline: {exc}", file=sys.stderr)
            return 2
        if isinstance(baseline_obj, dict):
            baseline_ane_cursor = baseline_obj.get("ane_log_cursor")
            if baseline_ane_cursor is None and isinstance(baseline_obj.get("baseline"), dict):
                baseline_ane_cursor = baseline_obj["baseline"].get("ane_log_cursor")
    base_window = "2m" if args.phase == "first-boot" else args.window
    base = collect_baseline(
        base_window, include_logs=True, baseline_ane_cursor=baseline_ane_cursor
    )
    log_counts = base.get("log_counts")
    log_ok = log_counts is not None
    baseline_counts = None
    if isinstance(baseline_obj, dict):
        baseline_counts = baseline_obj.get("log_counts")
        if baseline_counts is None and isinstance(baseline_obj.get("baseline"), dict):
            baseline_counts = baseline_obj["baseline"].get("log_counts")
    hits = log_window_hits(log_counts, baseline_counts) if isinstance(log_counts, dict) else None
    selected = normalize_items(args.item)
    items = {}
    for item in selected:
        st, detail = status_for_item(item, base, log_counts, hits, log_ok, baseline_counts is not None)
        items[item] = {"status": st, "detail": detail}
    result = {
        "format": "x1e-verify-on-device-v2",
        "read_only": True,
        "phase": args.phase,
        "window": base_window,
        "log_window": base_window if args.phase == "runtime" else args.window,
        "log_counts": log_counts,
        "log_delta": hits,
        "log_delta_method": "independent_window_hits_no_subtraction",
        "baseline_log_counts": baseline_counts if isinstance(baseline_counts, dict) else None,
        "ane_log_cursor": base.get("ane_log_cursor"),
        "log_available": log_ok,
        "log_error": base.get("log_error"),
        "items": items,
        "baseline": base if args.phase == "first-boot" else None,
    }
    if args.phase == "first-boot":
        result["log_counts"] = log_counts
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"phase={args.phase} window={base_window} log={'available' if log_ok else 'BLOCKED'}")
        if log_counts:
            nonzero = {k: v for k, v in log_counts.items() if v}
            print("log_counts(nonzero)=" + json.dumps(nonzero, sort_keys=True))
        for item, info in items.items():
            print(f"{info['status']:<7} {item:<7} {info['detail']}")
        if base.get("bootargs", {}).get("available"):
            b = base["bootargs"]
            print(
                f"bootargs sha256={b['sha256']} x1e-wifi-aj={b['x1e_wifi_aj']} "
                f"tokens={b.get('x1e_token_count', 0)}"
            )
    if any(v["status"] == "FAIL" for v in items.values()):
        return 1
    if args.strict and any(v["status"] != "PASS" for v in items.values()):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
