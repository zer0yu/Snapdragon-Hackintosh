#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Manifest/backup-driven rollback for the Phase-2 one-shot installer.

Supports a partially applied payload set: for every recorded payload it
confirms the current file is either the old baseline (skip) or the new
payload (restore from the persistent backup); unknown content aborts before
any write. BootNext is never cleared unless --clear-bootnext <expected> is
explicitly supplied and the current value matches.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.dont_write_bytecode = True
from pathlib import Path
from typing import Any

from phase2_common import (
    PAYLOAD_ALLOWLIST,
    Phase2Error,
    is_sha256_hex,
    resolve_under,
    sha256_file,
    validate_relpath,
)


def _snapshot_tree(host: Any, mnt: str) -> dict[str, str]:
    return host.tree_hashes(mnt)


def _load_interrupted_authorization(
    backup_dir: Path, meta: dict[str, Any]
) -> tuple[set[str], dict[str, Any] | None]:
    """Read the persistent transaction journal; authorize only recorded interrupted writes."""
    path = backup_dir / "transaction-journal.json"
    if not path.is_file():
        return set(), None
    try:
        journal = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise Phase2Error(f"cannot read transaction journal: {error}") from error
    if not isinstance(journal, dict) or journal.get("format") != "x1e-phase2-journal-v1":
        raise Phase2Error("unsupported transaction journal format")
    plan_meta = meta.get("plan") if isinstance(meta.get("plan"), dict) else {}
    expected_sha = plan_meta.get("packet_manifest_sha256")
    if expected_sha and journal.get("packet_manifest_sha256") != expected_sha:
        raise Phase2Error("transaction journal/backup packet digest mismatch")
    entries = journal.get("writes")
    if not isinstance(entries, list):
        raise Phase2Error("transaction journal has malformed writes")
    payloads = meta.get("payloads") if isinstance(meta.get("payloads"), dict) else {}
    allowed: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise Phase2Error("transaction journal write entry malformed")
        esp_path = entry.get("esp_path")
        meta_entry = payloads.get(esp_path)
        if not isinstance(meta_entry, dict):
            raise Phase2Error(f"transaction journal path absent from backup: {esp_path}")
        if (
            entry.get("old_sha256") != meta_entry.get("old_sha256")
            or entry.get("new_sha256") != meta_entry.get("new_sha256")
        ):
            raise Phase2Error(f"transaction journal hashes differ from backup for {esp_path}")
        if journal.get("state") != "complete" and entry.get("status") in (
            "writing",
            "interrupted",
            "failed",
        ):
            allowed.add(esp_path)
    return allowed, journal


def _load_rollback_interrupted_authorization(
    backup_dir: Path, bdir: Path, meta: dict[str, Any]
) -> tuple[set[str], dict[str, Any] | None]:
    """Authorize partial paths recorded by an interrupted rollback journal."""
    path = backup_dir / "rollback-journal.json"
    if not path.is_file():
        return set(), None
    try:
        journal = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise Phase2Error(f"cannot read rollback journal: {error}") from error
    if not isinstance(journal, dict) or journal.get("format") != "x1e-phase2-rollback-journal-v1":
        raise Phase2Error("unsupported rollback journal format")
    if journal.get("backup_dir") != str(bdir):
        raise Phase2Error("rollback journal backup directory mismatch")
    plan_meta = meta.get("plan") if isinstance(meta.get("plan"), dict) else {}
    expected_sha = plan_meta.get("packet_manifest_sha256")
    journal_sha = journal.get("packet_manifest_sha256")
    if expected_sha and journal_sha is not None and journal_sha != expected_sha:
        raise Phase2Error("rollback journal/backup packet digest mismatch")
    if expected_sha and journal_sha is None:
        raise Phase2Error("rollback journal missing packet_manifest_sha256")
    steps = journal.get("steps")
    if not isinstance(steps, list):
        raise Phase2Error("rollback journal has malformed steps")
    restore_paths = journal.get("restore_paths")
    if not isinstance(restore_paths, list):
        raise Phase2Error("rollback journal has malformed restore_paths")
    payloads = meta.get("payloads") if isinstance(meta.get("payloads"), dict) else {}
    allowed: set[str] = set()
    seen: list[str] = []
    for step in steps:
        if not isinstance(step, dict):
            raise Phase2Error("rollback journal step malformed")
        esp_path = step.get("esp_path")
        if not isinstance(esp_path, str) or esp_path not in payloads:
            raise Phase2Error(f"rollback journal path absent from backup: {esp_path}")
        seen.append(esp_path)
        if journal.get("state") != "complete" and step.get("status") in (
            "writing",
            "interrupted",
            "failed",
        ):
            allowed.add(esp_path)
    if len(seen) != len(set(seen)) or sorted(seen) != sorted(str(p) for p in restore_paths):
        raise Phase2Error("rollback journal restore_paths/steps mismatch")
    return allowed, journal


def _classify_payloads(
    host: Any,
    mnt: str,
    payloads: dict[str, dict[str, Any]],
    *,
    interrupted_allowed: set[str] | frozenset[str] = frozenset(),
    recover_interrupted: bool = False,
) -> dict[str, str]:
    states: dict[str, str] = {}
    for esp_path, entry in payloads.items():
        validate_relpath(esp_path)
        if esp_path not in PAYLOAD_ALLOWLIST:
            raise Phase2Error(f"backup contains non-allowlisted payload path: {esp_path}")
        old = entry.get("old_sha256")
        new = entry.get("new_sha256")
        if not is_sha256_hex(old) or not is_sha256_hex(new) or old == new:
            raise Phase2Error(f"invalid backup hashes for {esp_path}")
        path = resolve_under(mnt, esp_path, must_exist=True)
        if path.is_symlink() or not path.is_file():
            raise Phase2Error(f"payload path invalid: {esp_path}")
        current = host.sha256_file(path)
        if current == old:
            states[esp_path] = "old"
        elif current == new:
            states[esp_path] = "new"
        elif recover_interrupted and esp_path in interrupted_allowed:
            states[esp_path] = "interrupted"
        else:
            raise Phase2Error(
                f"unknown current payload identity for {esp_path}: {current}; refusing overwrite"
            )
    return states


def _verify_backup_files(host: Any, backup_dir: Path, meta: dict[str, Any]) -> dict[str, bytes]:
    files = meta.get("files")
    payloads = meta.get("payloads")
    if not isinstance(files, dict) or not files or not isinstance(payloads, dict) or not payloads:
        raise Phase2Error("backup metadata incomplete")
    payload_bytes: dict[str, bytes] = {}
    for rel, digest in files.items():
        validate_relpath(rel)
        path = resolve_under(backup_dir, rel)
        if not path.is_file() or host.sha256_file(path) != digest:
            raise Phase2Error(f"backup file missing/hash mismatch: {rel}")
    for esp_path, entry in payloads.items():
        if not isinstance(entry, dict):
            raise Phase2Error(f"malformed backup payload entry: {esp_path}")
        rel = entry.get("backup")
        if not isinstance(rel, str):
            raise Phase2Error(f"backup payload missing file for {esp_path}")
        path = resolve_under(backup_dir, rel)
        data = host.read_file(path)
        if host.sha256_file(path) != entry.get("old_sha256"):
            raise Phase2Error(f"backup payload hash mismatch for {esp_path}")
        payload_bytes[esp_path] = data
    return payload_bytes


def _write_journal(host: Any, path: Path, journal: dict[str, Any], now: str) -> None:
    journal["updated_utc"] = now
    host.write_journal_atomic(
        path, (json.dumps(journal, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    host.sync()


def run_rollback(
    host: Any,
    backup_dir: str,
    *,
    esp_dev: str,
    esp_mnt: str,
    efivars_dir: str,
    apply: bool,
    clear_bootnext: str | None = None,
    recover_interrupted: bool = False,
    now: str | None = None,
) -> dict[str, Any]:
    bdir = Path(backup_dir)
    if not host.is_persistent(backup_dir):
        raise Phase2Error("backup directory is not on persistent storage")
    try:
        meta = json.loads(resolve_under(bdir, "backup.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise Phase2Error(f"cannot read backup.json: {error}") from error
    if meta.get("format") != "x1e-phase2-backup-v1":
        raise Phase2Error("unsupported backup format")
    payloads = meta.get("payloads")
    if not isinstance(payloads, dict) or not payloads:
        raise Phase2Error("backup payload map missing")
    if clear_bootnext is not None and not (
        isinstance(clear_bootnext, str)
        and len(clear_bootnext) == 4
        and all(c in "0123456789abcdefABCDEF" for c in clear_bootnext)
    ):
        raise Phase2Error("invalid --clear-bootnext value")
    now = now or host.now()
    mounted = False
    journal_path = bdir / "rollback-journal.json"
    journal: dict[str, Any] | None = None
    try:
        payload_bytes = _verify_backup_files(host, bdir, meta)
        tx_allowed, journal_state = _load_interrupted_authorization(bdir, meta)
        rb_allowed, rollback_journal_state = _load_rollback_interrupted_authorization(
            bdir, bdir, meta
        )
        interrupted_allowed = tx_allowed | rb_allowed
        host.mount(esp_dev, esp_mnt, ro=True)
        mounted = True
        boot_before = host.boot_vars(efivars_dir, esp_dev)
        if clear_bootnext is not None:
            current_next = boot_before.get("boot_next")
            if current_next is not None and current_next != clear_bootnext.lower():
                raise Phase2Error(
                    f"refusing to clear unrelated BootNext {current_next}; expected {clear_bootnext.lower()}"
                )
        states = _classify_payloads(
            host,
            esp_mnt,
            payloads,
            interrupted_allowed=interrupted_allowed,
            recover_interrupted=recover_interrupted,
        )
        restore = sorted(k for k, v in states.items() if v in ("new", "interrupted"))
        result: dict[str, Any] = {
            "apply": bool(apply),
            "states": states,
            "restore_paths": restore,
            "interrupted_recovery_paths": sorted(
                k for k, v in states.items() if v == "interrupted"
            ),
            "clear_bootnext_requested": clear_bootnext,
            "journal_state": journal_state.get("state") if isinstance(journal_state, dict) else None,
            "rollback_journal_state": (
                rollback_journal_state.get("state")
                if isinstance(rollback_journal_state, dict)
                else None
            ),
        }
        if not apply:
            result["writes_performed"] = 0
            return result

        host.umount(esp_mnt)
        mounted = False
        host.mount(esp_dev, esp_mnt, ro=False)
        mounted = True
        # Recheck identity after remount before writing anything.
        states2 = _classify_payloads(
            host,
            esp_mnt,
            payloads,
            interrupted_allowed=interrupted_allowed,
            recover_interrupted=recover_interrupted,
        )
        if states2 != states:
            raise Phase2Error("payload state changed between preflight and rollback apply")
        before_tree = _snapshot_tree(host, esp_mnt)
        plan_meta = meta.get("plan") if isinstance(meta.get("plan"), dict) else {}
        journal = {
            "format": "x1e-phase2-rollback-journal-v1",
            "backup_dir": str(bdir),
            "packet_manifest_sha256": plan_meta.get("packet_manifest_sha256"),
            "state": "planned",
            "started_utc": now,
            "restore_paths": restore,
            "clear_bootnext_requested": clear_bootnext,
            # Keep recovery authorization for paths still holding partial
            # unknown content until their restore completes on this retry.
            "steps": [
                {
                    "esp_path": p,
                    "status": "interrupted" if states.get(p) == "interrupted" else "planned",
                }
                for p in restore
            ],
        }
        _write_journal(host, journal_path, journal, now)

        for idx, esp_path in enumerate(restore):
            journal["steps"][idx]["status"] = "writing"
            _write_journal(host, journal_path, journal, now)
            dest = resolve_under(esp_mnt, esp_path, must_exist=True)
            if dest.is_symlink():
                raise Phase2Error(f"destination symlink refused: {esp_path}")
            data = payload_bytes[esp_path]
            host.write_file(dest, data)
            host.sync()
            old = payloads[esp_path]["old_sha256"]
            if host.file_size(dest) != len(data) or host.sha256_file(dest) != old:
                raise Phase2Error(f"rollback post-write mismatch for {esp_path}")
            journal["steps"][idx]["status"] = "completed"
            _write_journal(host, journal_path, journal, now)

        journal["state"] = "readback_pending"
        _write_journal(host, journal_path, journal, now)
        host.umount(esp_mnt)
        mounted = False
        host.mount(esp_dev, esp_mnt, ro=True)
        mounted = True
        states_after = _classify_payloads(host, esp_mnt, payloads)
        if any(state != "old" for state in states_after.values()):
            raise Phase2Error(f"readback after rollback not all old: {states_after}")
        after_tree = _snapshot_tree(host, esp_mnt)
        actual_changed = {
            rel
            for rel in set(before_tree) | set(after_tree)
            if before_tree.get(rel) != after_tree.get(rel)
        }
        if actual_changed != set(restore):
            raise Phase2Error(f"unexpected rollback delta: {sorted(actual_changed ^ set(restore))}")
        for esp_path in restore:
            if after_tree.get(esp_path) != payloads[esp_path]["old_sha256"]:
                raise Phase2Error(f"rollback readback hash mismatch for {esp_path}")
        cleared = False
        if clear_bootnext is not None:
            boot_mid = host.boot_vars(efivars_dir, esp_dev)
            if boot_mid.get("boot_next") is not None:
                if boot_mid["boot_next"] != clear_bootnext.lower():
                    raise Phase2Error(
                        f"BootNext changed to unrelated {boot_mid['boot_next']}; not clearing"
                    )
                cleared = host.clear_bootnext(efivars_dir, clear_bootnext.lower())
                boot_after = host.boot_vars(efivars_dir, esp_dev)
                if boot_after.get("boot_next") is not None:
                    raise Phase2Error("BootNext still present after explicit clear")
        journal["state"] = "complete"
        journal["completed_utc"] = now
        journal["bootnext_cleared"] = cleared
        _write_journal(host, journal_path, journal, now)
        result.update({"apply": "PASS", "writes_performed": len(restore), "bootnext_cleared": cleared})
        return result
    except Exception as error:
        if journal is not None:
            journal["state"] = "failed"
            journal["error"] = str(error)
            try:
                _write_journal(host, journal_path, journal, now)
            except Exception:
                pass
        if isinstance(error, Phase2Error):
            raise
        raise Phase2Error(f"rollback failed: {error}") from error
    finally:
        if mounted:
            try:
                host.umount(esp_mnt)
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="YOGA 83ED Phase-2 rollback (default dry-run)")
    parser.add_argument("--backup-dir", required=True)
    parser.add_argument("--esp-dev", required=True)
    parser.add_argument("--esp-mnt", required=True)
    parser.add_argument("--efivars-dir", default="/sys/firmware/efi/efivars")
    parser.add_argument("--clear-bootnext", default=None, help="explicitly clear BootNext only if it equals this value")
    parser.add_argument(
        "--recover-interrupted",
        action="store_true",
        help="explicitly allow restoring a payload left partial by a journal-recorded interrupted write",
    )
    parser.add_argument("--apply", action="store_true", default=(os.environ.get("APPLY", "0") == "1"))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        from phase2_host import RealHost

        result = run_rollback(
            RealHost(),
            args.backup_dir,
            esp_dev=args.esp_dev,
            esp_mnt=args.esp_mnt,
            efivars_dir=args.efivars_dir,
            apply=bool(args.apply),
            clear_bootnext=args.clear_bootnext,
            recover_interrupted=bool(args.recover_interrupted),
        )
    except Phase2Error as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"PHASE2_ROLLBACK_PREFLIGHT states={result['states']} restore={result['restore_paths']}")
        if result.get("apply") == "PASS":
            print(
                f"PHASE2_ROLLBACK_OK writes_performed={result.get('writes_performed')} "
                f"bootnext_cleared={result.get('bootnext_cleared')}"
            )
        else:
            print("dry-run only: set APPLY=1 to restore recorded payloads")
    return 0


if __name__ == "__main__":
    sys.exit(main())
