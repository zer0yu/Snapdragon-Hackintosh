#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Manifest-driven one-shot Ubuntu Live installer for Phase-2 payloads.

Default mode is read-only preflight (APPLY=0). An apply requires
APPLY=1 SET_BOOTNEXT=1 plus PACKET_MANIFEST_SHA256 matching the sealed outer
manifest-packet.sha256 digest. BootOrder is never modified. Failure is
fail-closed: preflight mismatches write nothing; an apply/readback failure
stops immediately and never sets BootNext.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.dont_write_bytecode = True
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from phase2_common import (
    EXPECTED_BOOTNEXT_ONCE,
    EXPECTED_BOOT_ORDER,
    FROZEN_TRUSTCACHE_SHA256,
    LIVE_BASELINE_ESP,
    MACAO_ONLY_PREREQUISITES,
    PAYLOAD_ALLOWLIST,
    PROTECTED_ESP_PATHS,
    Phase2Error,
    is_sha256_hex,
    load_manifest,
    resolve_under,
    sha256_bytes,
    sha256_file,
    validate_relpath,
    verify_manifest_tree,
)

TRUSTCACHE_ESP_PATH = "EFI/UniXNU/Payloads/kc-x1e.macho.trustcache"
REQUIRED_PRESERVE = (
    "EFI/UniXNU/unixnu.toml",
    "EFI/UniXNU/UniXNU.efi",
    "EFI/UniXNU/Drivers/DarwinBoot.efi",
    "Persisted_Capsules.bin",
    "BootOrder",
)
REQUIRED_DEPLOYMENT_FIELDS = (
    "release_id",
    "source_commit",
    "artifact_dir",
    "payload_manifest_sha256",
    "verification_status",
    "admitted_changes",
    "baseline",
    "writes",
    "preserve",
    "bootnext_once",
    "backup_requirements",
    "transaction_journal",
    "installer",
    "rollback",
    "authorization",
)


@dataclass
class InstallPlan:
    packet_root: Path
    packet_manifest_sha256: str
    deployment: dict[str, Any]
    writes: list[dict[str, Any]]
    baseline_esp: dict[str, str]
    protected_paths: tuple[str, ...] = PROTECTED_ESP_PATHS
    extra: dict[str, Any] = field(default_factory=dict)


def _load_json_under(root: Path, rel: str, label: str) -> Any:
    path = resolve_under(root, rel)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise Phase2Error(f"{label}: invalid JSON: {error}") from error


def load_plan(
    packet_dir: str | Path,
    expected_packet_sha256: str,
    *,
    baseline_constants: dict[str, str] = LIVE_BASELINE_ESP,
    macos_constants: dict[str, str] = MACAO_ONLY_PREREQUISITES,
    expected_trustcache_sha256: str = FROZEN_TRUSTCACHE_SHA256,
) -> InstallPlan:
    """Validate the sealed packet, payload manifest and deployment contract."""
    packet = Path(packet_dir).resolve()
    if not packet.is_dir():
        raise Phase2Error(f"packet directory missing: {packet_dir}")
    if not is_sha256_hex(expected_packet_sha256):
        raise Phase2Error("explicit 64-hex PACKET_MANIFEST_SHA256 confirmation required")
    outer_path = resolve_under(packet, "manifest-packet.sha256")
    actual_outer = sha256_file(outer_path)
    if actual_outer != expected_packet_sha256:
        raise Phase2Error(
            f"outer manifest digest {actual_outer} != confirmed {expected_packet_sha256}"
        )
    outer_entries = verify_manifest_tree(
        packet,
        "manifest-packet.sha256",
        label="manifest-packet",
        scope_prefixes=("",),
        exact_files=True,
    )
    for needed in ("manifest-payload.sha256", "deployment.json"):
        if needed not in outer_entries:
            raise Phase2Error(f"outer manifest missing {needed}")

    payload_manifest_path = resolve_under(packet, "manifest-payload.sha256")
    payload_manifest_digest = sha256_file(payload_manifest_path)
    verify_manifest_tree(
        packet,
        "manifest-payload.sha256",
        label="manifest-payload",
        scope_prefixes=("package/",),
        exact_files=True,
    )
    deployment = _load_json_under(packet, "deployment.json", "deployment")
    if not isinstance(deployment, dict):
        raise Phase2Error("deployment.json must be an object")
    missing = [k for k in REQUIRED_DEPLOYMENT_FIELDS if k not in deployment]
    if missing:
        raise Phase2Error(f"deployment.json missing fields: {missing}")
    if deployment.get("verification_status") != "READY FOR HUMAN REVIEW":
        raise Phase2Error(
            f"deployment verdict must be READY FOR HUMAN REVIEW, got {deployment.get('verification_status')!r}"
        )
    if deployment.get("payload_manifest_sha256") != payload_manifest_digest:
        raise Phase2Error("deployment.payload_manifest_sha256 does not match manifest-payload.sha256")
    if not isinstance(deployment.get("source_commit"), str) or not (
        len(deployment["source_commit"]) == 40
        and all(c in "0123456789abcdef" for c in deployment["source_commit"])
    ):
        raise Phase2Error("deployment.source_commit must be a full 40-hex commit")
    for field in ("release_id", "artifact_dir", "backup_requirements", "transaction_journal", "authorization"):
        value = deployment.get(field)
        if not isinstance(value, str) or not value.strip():
            raise Phase2Error(f"deployment.{field} must be a non-empty string")
    admitted = deployment.get("admitted_changes")
    if not isinstance(admitted, list) or not admitted:
        raise Phase2Error("deployment.admitted_changes must be non-empty")
    if any((isinstance(item, str) and not item.strip()) for item in admitted):
        raise Phase2Error("deployment.admitted_changes contains an empty entry")
    if deployment.get("bootnext_once") != EXPECTED_BOOTNEXT_ONCE:
        raise Phase2Error("deployment.bootnext_once must be 0001")
    preserve = deployment.get("preserve")
    if not isinstance(preserve, list) or not all(isinstance(x, str) for x in preserve):
        raise Phase2Error("deployment.preserve must be a list of paths")
    for required in REQUIRED_PRESERVE:
        if required not in preserve:
            raise Phase2Error(f"deployment.preserve missing {required}")
    for field in ("installer", "rollback"):
        rel = deployment.get(field)
        if not isinstance(rel, str) or not rel:
            raise Phase2Error(f"deployment.{field} missing")
        tool_path = resolve_under(packet, rel)
        if not tool_path.is_file():
            raise Phase2Error(f"deployment.{field} path missing: {rel}")

    baseline = deployment.get("baseline")
    if not isinstance(baseline, dict):
        raise Phase2Error("deployment.baseline must be an object")
    esp_baseline = baseline.get("esp")
    if not isinstance(esp_baseline, dict):
        raise Phase2Error("deployment.baseline.esp missing")
    expected_keys = set(baseline_constants)
    if set(esp_baseline) != expected_keys:
        raise Phase2Error(
            "deployment.baseline.esp keys differ from expected ESP-scope baseline"
        )
    for rel, expected in baseline_constants.items():
        got = esp_baseline.get(rel)
        if not is_sha256_hex(got):
            raise Phase2Error(f"baseline.esp.{rel} malformed")
        if rel == TRUSTCACHE_ESP_PATH:
            if got != expected_trustcache_sha256:
                raise Phase2Error("baseline trustcache differs from required frozen hash")
        elif got != expected:
            raise Phase2Error(f"baseline.esp.{rel} mismatch")
    macos = baseline.get("macos_only_prerequisites")
    if not isinstance(macos, dict):
        raise Phase2Error("deployment.baseline.macos_only_prerequisites missing")
    for key, expected in macos_constants.items():
        if macos.get(key) != expected:
            raise Phase2Error(f"macos_only_prerequisites.{key} mismatch")
    if macos.get("NativeMetal") != MACAO_ONLY_PREREQUISITES["NativeMetal"]:
        raise Phase2Error("NativeMetal rollback 115dd68c baseline not recorded")

    writes = deployment.get("writes")
    if not isinstance(writes, list) or not writes:
        raise Phase2Error("deployment.writes must be non-empty (empty write set rejected)")
    validated: list[dict[str, Any]] = []
    seen: set[str] = set()
    staged_paths: set[str] = set()
    for idx, write in enumerate(writes):
        if not isinstance(write, dict):
            raise Phase2Error(f"writes[{idx}] must be an object")
        for key in ("esp_path", "old_sha256", "new_sha256", "bytes", "staged_path"):
            if key not in write:
                raise Phase2Error(f"writes[{idx}] missing {key}")
        esp_path = write["esp_path"]
        validate_relpath(esp_path)
        if esp_path not in PAYLOAD_ALLOWLIST:
            raise Phase2Error(f"unauthorized destination: {esp_path}")
        if esp_path in seen:
            raise Phase2Error(f"duplicate destination: {esp_path}")
        seen.add(esp_path)
        if esp_path == TRUSTCACHE_ESP_PATH:
            raise Phase2Error("trustcache must be byte-identical and omitted from writes")
        if esp_path not in baseline_constants:
            raise Phase2Error(f"destination not in baseline: {esp_path}")
        old = write["old_sha256"]
        new = write["new_sha256"]
        if not is_sha256_hex(old) or not is_sha256_hex(new):
            raise Phase2Error(f"{esp_path}: invalid old/new digest")
        if old != baseline_constants[esp_path]:
            raise Phase2Error(f"{esp_path}: old hash does not match live baseline")
        if old == new:
            raise Phase2Error(f"{esp_path}: unchanged file must be omitted from writes")
        if esp_path == TRUSTCACHE_ESP_PATH:
            raise Phase2Error("trustcache byte difference rejected")
        size = write["bytes"]
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise Phase2Error(f"{esp_path}: bytes must be a positive integer")
        staged_rel = write["staged_path"]
        validate_relpath(staged_rel)
        if not staged_rel.startswith("package/"):
            raise Phase2Error(f"{esp_path}: staged_path must be under package/: {staged_rel}")
        if staged_rel in staged_paths:
            raise Phase2Error(f"duplicate staged_path: {staged_rel}")
        staged_paths.add(staged_rel)
        staged = resolve_under(packet, staged_rel)
        if not staged.is_file():
            raise Phase2Error(f"staged payload missing: {staged_rel}")
        if staged.stat().st_size != size:
            raise Phase2Error(f"{esp_path}: staged size mismatch")
        data = staged.read_bytes()
        if sha256_bytes(data) != new:
            raise Phase2Error(f"{esp_path}: staged sha256 mismatch")
        validated.append({**write, "_data": data})

    tc_staged = packet / "package/kernel/kc-x1e.macho.trustcache"
    if tc_staged.exists() or tc_staged.is_symlink():
        if tc_staged.is_symlink() or not tc_staged.is_file():
            raise Phase2Error("staged trustcache path invalid")
        if sha256_file(tc_staged) != expected_trustcache_sha256:
            raise Phase2Error("staged trustcache differs from required frozen hash")

    return InstallPlan(
        packet_root=packet,
        packet_manifest_sha256=actual_outer,
        deployment=deployment,
        writes=validated,
        baseline_esp=dict(esp_baseline),
    )


def _esp_path(mnt: str | Path, rel: str) -> Path:
    validate_relpath(rel)
    return resolve_under(mnt, rel, must_exist=True)


def _validate_boot_vars(vars_: dict[str, Any], *, allow_bootnext: str | None = None) -> None:
    order = vars_.get("boot_order")
    if order != EXPECTED_BOOT_ORDER:
        raise Phase2Error(f"BootOrder {order!r} != expected {EXPECTED_BOOT_ORDER}")
    next_value = vars_.get("boot_next")
    if allow_bootnext is None:
        if next_value is not None:
            raise Phase2Error(f"BootNext must be absent before apply, got {next_value!r}")
    elif next_value != allow_bootnext:
        raise Phase2Error(f"BootNext {next_value!r} != expected {allow_bootnext!r}")
    if not vars_.get("boot0001_unixnu"):
        raise Phase2Error("Boot0001 does not point to UniXNU")


def _verify_backup_meta(
    host: Any, backup_dir: str | Path, meta: dict[str, Any], plan: InstallPlan
) -> None:
    if not isinstance(meta, dict) or meta.get("format") != "x1e-phase2-backup-v1":
        raise Phase2Error("invalid backup metadata")
    files = meta.get("files")
    if not isinstance(files, dict) or not files:
        raise Phase2Error("backup metadata has no file hashes")
    bdir = Path(backup_dir)
    for rel, digest in files.items():
        validate_relpath(rel)
        path = resolve_under(bdir, rel)
        if not path.is_file() or host.sha256_file(path) != digest:
            raise Phase2Error(f"backup file missing or hash mismatch: {rel}")
    for key in ("esp_tar", "gpt_dump", "efivars_snapshot"):
        rel = meta.get(key)
        if not isinstance(rel, str) or rel not in files:
            raise Phase2Error(f"backup missing {key}")
        if host.file_size(resolve_under(bdir, rel)) <= 0:
            raise Phase2Error(f"backup {key} is empty")
    payloads = meta.get("payloads")
    if not isinstance(payloads, dict):
        raise Phase2Error("backup payload map missing")
    for write in plan.writes:
        entry = payloads.get(write["esp_path"])
        if not isinstance(entry, dict):
            raise Phase2Error(f"backup missing individual payload {write['esp_path']}")
        if entry.get("old_sha256") != write["old_sha256"] or entry.get("new_sha256") != write["new_sha256"]:
            raise Phase2Error(f"backup metadata mismatch for {write['esp_path']}")
        rel = entry.get("backup")
        if not isinstance(rel, str) or rel not in files:
            raise Phase2Error(f"backup payload file unlisted for {write['esp_path']}")
        if host.sha256_file(resolve_under(bdir, rel)) != write["old_sha256"]:
            raise Phase2Error(f"backup payload hash mismatch for {write['esp_path']}")


def _write_journal(host: Any, path: Path, journal: dict[str, Any], now: str) -> None:
    journal["updated_utc"] = now
    host.write_journal_atomic(
        path, (json.dumps(journal, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    host.sync()


def run_install(
    host: Any,
    plan: InstallPlan,
    *,
    esp_dev: str,
    esp_mnt: str,
    efivars_dir: str,
    backup_dir: str,
    apply: bool,
    set_bootnext: bool,
    now: str | None = None,
) -> dict[str, Any]:
    """Run read-only preflight or the single authorized apply transaction."""
    if apply and not set_bootnext:
        raise Phase2Error("APPLY=1 requires SET_BOOTNEXT=1")
    if not host.is_persistent(backup_dir):
        raise Phase2Error("backup destination is not on persistent storage")
    backup_path = Path(backup_dir)
    if backup_path.exists() and any(backup_path.iterdir()):
        raise Phase2Error("backup directory must be new or empty")
    write_specs = [{k: v for k, v in w.items() if k != "_data"} for w in plan.writes]
    now = now or host.now()
    mounted = False
    preflight_tree: dict[str, str] = {}
    boot_before: dict[str, Any] = {}
    journal: dict[str, Any] | None = None
    journal_path = backup_path / "transaction-journal.json"

    try:
        host.mount(esp_dev, esp_mnt, ro=True)
        mounted = True
        esp_info = host.validate_esp(esp_dev, esp_mnt)
        free = esp_info.get("free_bytes", host.free_bytes(esp_mnt))
        required = sum(w["bytes"] for w in plan.writes) + 2 * 1024 * 1024
        if free < required:
            raise Phase2Error(
                f"insufficient ESP free space: {free} < {required} (payloads + 2 MiB headroom)"
            )
        live_hashes: dict[str, str] = {}
        for rel, want in plan.baseline_esp.items():
            path = _esp_path(esp_mnt, rel)
            if not path.is_file() or path.is_symlink():
                raise Phase2Error(f"live baseline file missing/symlink: {rel}")
            got = host.sha256_file(path)
            if got != want:
                raise Phase2Error(f"live baseline hash mismatch for {rel}: {got} != {want}")
            live_hashes[rel] = got
        boot_before = host.boot_vars(efivars_dir, esp_dev)
        _validate_boot_vars(boot_before)
        preflight_tree = host.tree_hashes(esp_mnt)
        result: dict[str, Any] = {
            "release_id": plan.deployment.get("release_id"),
            "packet_manifest_sha256": plan.packet_manifest_sha256,
            "preflight": "PASS",
            "apply": bool(apply),
            "writes": [w["esp_path"] for w in plan.writes],
            "baseline_verification": "PASS",
            "boot_vars_before": boot_before,
        }
        if not apply:
            result["writes_performed"] = 0
            return result

        plan_meta = {
            "release_id": plan.deployment.get("release_id"),
            "source_commit": plan.deployment.get("source_commit"),
            "packet_manifest_sha256": plan.packet_manifest_sha256,
            "efivars_dir": efivars_dir,
        }
        meta = host.create_backup(str(backup_path), esp_mnt, esp_dev, write_specs, plan_meta)
        _verify_backup_meta(host, backup_path, meta, plan)
        host.umount(esp_mnt)
        mounted = False

        journal = {
            "format": "x1e-phase2-journal-v1",
            "release_id": plan.deployment.get("release_id"),
            "source_commit": plan.deployment.get("source_commit"),
            "packet_manifest_sha256": plan.packet_manifest_sha256,
            "backup_dir": str(backup_path),
            "state": "planned",
            "started_utc": now,
            "writes": [
                {
                    "esp_path": w["esp_path"],
                    "old_sha256": w["old_sha256"],
                    "new_sha256": w["new_sha256"],
                    "bytes": w["bytes"],
                    "status": "planned",
                    "current_sha256": None,
                }
                for w in plan.writes
            ],
        }
        _write_journal(host, journal_path, journal, now)
        host.mount(esp_dev, esp_mnt, ro=False)
        mounted = True

        # Recheck preconditions after remounting read-write, before any write.
        for rel, want in plan.baseline_esp.items():
            path = _esp_path(esp_mnt, rel)
            if host.sha256_file(path) != want:
                raise Phase2Error(f"precondition changed before write: {rel}")
        if host.boot_vars(efivars_dir, esp_dev) != boot_before:
            raise Phase2Error("EFI boot variables changed between preflight and apply")
        if host.tree_hashes(esp_mnt) != preflight_tree:
            raise Phase2Error("ESP tree changed between preflight and apply")
        before_tree = host.tree_hashes(esp_mnt)

        for idx, write in enumerate(plan.writes):
            journal["writes"][idx]["status"] = "writing"
            _write_journal(host, journal_path, journal, now)
            dest = _esp_path(esp_mnt, write["esp_path"])
            if dest.is_symlink():
                raise Phase2Error(f"destination symlink refused: {write['esp_path']}")
            host.write_file(dest, write["_data"])
            host.sync()
            if host.file_size(dest) != write["bytes"]:
                raise Phase2Error(f"post-write size mismatch: {write['esp_path']}")
            got = host.sha256_file(dest)
            if got != write["new_sha256"]:
                raise Phase2Error(f"post-write hash mismatch: {write['esp_path']}")
            journal["writes"][idx]["status"] = "completed"
            journal["writes"][idx]["current_sha256"] = got
            _write_journal(host, journal_path, journal, now)

        journal["state"] = "readback_pending"
        _write_journal(host, journal_path, journal, now)
        host.umount(esp_mnt)
        mounted = False
        host.mount(esp_dev, esp_mnt, ro=True)
        mounted = True

        changed_map = {w["esp_path"]: w for w in plan.writes}
        for write in plan.writes:
            path = _esp_path(esp_mnt, write["esp_path"])
            if host.file_size(path) != write["bytes"] or host.sha256_file(path) != write["new_sha256"]:
                raise Phase2Error(f"readback verification failed for {write['esp_path']}")
        for rel, old in plan.baseline_esp.items():
            path = _esp_path(esp_mnt, rel)
            expected = changed_map[rel]["new_sha256"] if rel in changed_map else old
            if path.is_symlink() or host.sha256_file(path) != expected:
                raise Phase2Error(f"readback mismatch or protected file changed: {rel}")
        after_tree = host.tree_hashes(esp_mnt)
        actual_changed = {
            rel
            for rel in set(before_tree) | set(after_tree)
            if before_tree.get(rel) != after_tree.get(rel)
        }
        expected_changed = {w["esp_path"] for w in plan.writes}
        if actual_changed != expected_changed:
            raise Phase2Error(
                f"unexpected ESP filesystem delta: {sorted(actual_changed ^ expected_changed)}"
            )
        for rel in expected_changed:
            if after_tree.get(rel) != changed_map[rel]["new_sha256"]:
                raise Phase2Error(f"unexpected delta hash for {rel}")

        boot_mid = host.boot_vars(efivars_dir, esp_dev)
        _validate_boot_vars(boot_mid)
        if boot_mid["boot_order"] != boot_before["boot_order"]:
            raise Phase2Error("BootOrder changed during apply")
        host.set_bootnext(efivars_dir, EXPECTED_BOOTNEXT_ONCE)
        boot_after = host.boot_vars(efivars_dir, esp_dev)
        _validate_boot_vars(boot_after, allow_bootnext=EXPECTED_BOOTNEXT_ONCE)
        if boot_after["boot_order"] != boot_before["boot_order"]:
            raise Phase2Error("BootOrder changed after BootNext set")
        journal["state"] = "complete"
        journal["completed_utc"] = now
        _write_journal(host, journal_path, journal, now)
        result.update(
            {
                "apply": "PASS",
                "writes_performed": len(plan.writes),
                "boot_vars_after": boot_after,
                "backup_dir": str(backup_path),
                "journal": str(journal_path),
            }
        )
        return result
    except Exception as error:
        if journal is not None:
            for entry in journal.get("writes", []):
                if entry.get("status") == "writing":
                    entry["status"] = "interrupted"
            journal["state"] = "failed"
            journal["error"] = str(error)
            try:
                _write_journal(host, journal_path, journal, now)
            except Exception:
                pass
        if isinstance(error, Phase2Error):
            raise
        raise Phase2Error(f"install failed: {error}") from error
    finally:
        if mounted:
            try:
                host.umount(esp_mnt)
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="YOGA 83ED Phase-2 one-shot ESP installer (default dry-run)")
    parser.add_argument("--packet", required=True, help="sealed Phase-2 packet directory")
    parser.add_argument("--esp-dev", required=True, help="ESP block device, e.g. /dev/nvme0n1p1")
    parser.add_argument("--esp-mnt", required=True, help="ESP mount point")
    parser.add_argument("--efivars-dir", default="/sys/firmware/efi/efivars")
    parser.add_argument("--backup-dir", required=True, help="new persistent backup directory")
    parser.add_argument("--confirm-packet-sha256", default=os.environ.get("PACKET_MANIFEST_SHA256", ""))
    parser.add_argument("--apply", action="store_true", default=(os.environ.get("APPLY", "0") == "1"))
    parser.add_argument("--set-bootnext", action="store_true", default=(os.environ.get("SET_BOOTNEXT", "0") == "1"))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        plan = load_plan(args.packet, args.confirm_packet_sha256)
        from phase2_host import RealHost

        result = run_install(
            RealHost(),
            plan,
            esp_dev=args.esp_dev,
            esp_mnt=args.esp_mnt,
            efivars_dir=args.efivars_dir,
            backup_dir=args.backup_dir,
            apply=bool(args.apply),
            set_bootnext=bool(args.set_bootnext),
        )
    except Phase2Error as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"PHASE2_PREFLIGHT_OK release={result.get('release_id')} writes={result['writes']}")
        if result.get("apply") == "PASS":
            print(
                f"PHASE2_APPLY_OK writes_performed={result.get('writes_performed')} "
                f"BootNext={result.get('boot_vars_after', {}).get('boot_next')} "
                f"BootOrder={result.get('boot_vars_after', {}).get('boot_order')}"
            )
        else:
            print("dry-run only: set APPLY=1 SET_BOOTNEXT=1 with confirmed outer digest to apply")
    return 0


if __name__ == "__main__":
    sys.exit(main())
