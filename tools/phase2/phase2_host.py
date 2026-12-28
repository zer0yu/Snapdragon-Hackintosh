#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Concrete Linux/Ubuntu host operations for the Phase-2 one-shot installer.

The core state machine lives in install_phase2_live.py / rollback_phase2_live.py
and receives a host object implementing this interface. Tests substitute a
mocked-filesystem host; the real implementation below never runs on the worker
workstation (worker Stage A never touches the target device or mounts ESP).
"""
from __future__ import annotations

import datetime
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

from phase2_common import Phase2Error, sha256_file, verify_boot0001

VOLATILE_PREFIXES = ("/tmp", "/run", "/dev/shm", "/proc", "/sys", "/var/tmp")
VOLATILE_FSTYPES = {
    "tmpfs",
    "ramfs",
    "devtmpfs",
    "proc",
    "sysfs",
    "overlay",
    "squashfs",
    "iso9660",
    "efivarfs",
    "autofs",
}
BOOT_ORDER_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"


def _run(cmd: list[str], *, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Phase2Error(f"command failed: {cmd[0]}: {error}") from error
    if check and result.returncode != 0:
        raise Phase2Error(
            f"command failed ({result.returncode}): {' '.join(cmd)}: {(result.stderr or result.stdout).strip()[:300]}"
        )
    return result


class RealHost:
    """Real host primitives used only in the human Ubuntu Live window."""

    def now(self) -> str:
        return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def sha256_file(self, path: str | Path) -> str:
        try:
            return sha256_file(path)
        except OSError as error:
            raise Phase2Error(f"cannot hash {path}: {error}") from error

    def file_size(self, path: str | Path) -> int:
        try:
            return Path(path).stat().st_size
        except OSError as error:
            raise Phase2Error(f"cannot stat {path}: {error}") from error

    def read_file(self, path: str | Path) -> bytes:
        try:
            return Path(path).read_bytes()
        except OSError as error:
            raise Phase2Error(f"cannot read {path}: {error}") from error

    def write_file(self, path: str | Path, data: bytes) -> None:
        target = Path(path)
        try:
            with open(target, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as error:
            raise Phase2Error(f"cannot write {path}: {error}") from error

    def write_journal_atomic(self, path: str | Path, data: bytes) -> None:
        """Durable atomic update: temp file + fsync + rename + directory fsync."""
        target = Path(path)
        tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(tmp, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, target)
            try:
                dirfd = os.open(str(target.parent), os.O_RDONLY)
                try:
                    os.fsync(dirfd)
                finally:
                    os.close(dirfd)
            except OSError as error:
                if error.errno not in (22, 95):  # EINVAL / EOPNOTSUPP on some FS
                    raise
        except OSError as error:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise Phase2Error(f"cannot atomically write journal {path}: {error}") from error

    def sync(self) -> None:
        _run(["sync"])

    def mount(self, dev: str, mnt: str, *, ro: bool) -> None:
        mnt_path = Path(mnt)
        if not mnt_path.is_dir():
            raise Phase2Error(f"mount point does not exist: {mnt}")
        if not Path(dev).exists():
            raise Phase2Error(f"block device does not exist: {dev}")
        _run(["mount", "-t", "vfat", "-o", "ro" if ro else "rw", dev, mnt])

    def umount(self, mnt: str) -> None:
        _run(["umount", mnt])

    def validate_esp(self, dev: str, mnt: str) -> dict[str, Any]:
        result = _run(["findmnt", "-n", "-o", "SOURCE,FSTYPE", "-T", mnt])
        fields = result.stdout.strip().split()
        if len(fields) < 2:
            raise Phase2Error(f"cannot verify ESP mount: {result.stdout!r}")
        source, fstype = fields[0], fields[1]
        source_clean = source.split("[", 1)[0]
        if os.path.realpath(source_clean) != os.path.realpath(dev):
            raise Phase2Error(f"ESP mount source {source_clean} != {dev}")
        if fstype != "vfat":
            raise Phase2Error(f"ESP filesystem must be vfat, got {fstype}")
        usage = shutil.disk_usage(mnt)
        return {"source": source_clean, "fstype": fstype, "free_bytes": usage.free}

    def free_bytes(self, mnt: str) -> int:
        return shutil.disk_usage(mnt).free

    def tree_hashes(self, root: str | Path) -> dict[str, str]:
        root_path = Path(root)
        result: dict[str, str] = {}
        for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
            dirnames.sort()
            filenames.sort()
            for name in dirnames:
                if (Path(dirpath) / name).is_symlink():
                    raise Phase2Error(f"symlink directory refused in ESP tree: {name}")
            for name in filenames:
                full = Path(dirpath) / name
                if full.is_symlink():
                    raise Phase2Error(f"symlink file refused in ESP tree: {name}")
                if not full.is_file():
                    continue
                rel = full.relative_to(root_path).as_posix()
                result[rel] = sha256_file(full)
        return result

    def _efivar_path(self, efivars_dir: str, name: str) -> Path | None:
        matches = sorted(glob.glob(os.path.join(efivars_dir, f"{name}-*")))
        if not matches:
            return None
        return Path(matches[0])

    def partition_info(self, esp_dev: str) -> dict[str, Any]:
        dev = os.path.realpath(esp_dev)
        name = os.path.basename(dev)
        try:
            number = int(Path(f"/sys/class/block/{name}/partition").read_text().strip())
        except (OSError, ValueError) as error:
            raise Phase2Error(f"cannot read ESP partition number for {esp_dev}: {error}") from error
        result = _run(["blkid", "-s", "PARTUUID", "-o", "value", dev])
        part_uuid = result.stdout.strip().lower()
        if not part_uuid:
            raise Phase2Error(f"cannot read ESP PARTUUID for {esp_dev}")
        return {"partition_number": number, "partition_uuid": part_uuid}

    def boot_vars(self, efivars_dir: str, esp_dev: str | None = None) -> dict[str, Any]:
        order_path = self._efivar_path(efivars_dir, "BootOrder")
        next_path = self._efivar_path(efivars_dir, "BootNext")
        boot0001 = self._efivar_path(efivars_dir, "Boot0001")

        def decode_u16_list(path: Path | None) -> list[str] | None:
            if path is None:
                return None
            try:
                data = path.read_bytes()
            except OSError as error:
                raise Phase2Error(f"cannot read {path}: {error}") from error
            if len(data) < 4 or (len(data) - 4) % 2:
                raise Phase2Error(f"malformed EFI variable {path.name}")
            payload = data[4:]
            return [f"{v:04x}" for v in struct.unpack(f"<{len(payload) // 2}H", payload)]

        order = decode_u16_list(order_path)
        next_values = decode_u16_list(next_path)
        boot_next = next_values[0] if next_values else None
        if next_values is not None and len(next_values) != 1:
            raise Phase2Error("BootNext variable must contain exactly one boot number")
        boot0001_unixnu = False
        boot0001_reason = "Boot0001 absent"
        if boot0001 is not None:
            if esp_dev is None:
                boot0001_reason = "target ESP device required to verify Boot0001 device path"
            else:
                try:
                    raw = boot0001.read_bytes()
                    verify_boot0001(raw, self.partition_info(esp_dev))
                    boot0001_unixnu = True
                    boot0001_reason = "verified FilePath + GPT partition UUID/number"
                except Phase2Error as error:
                    boot0001_unixnu = False
                    boot0001_reason = str(error)
        return {
            "boot_order": order,
            "boot_next": boot_next,
            "boot0001_unixnu": boot0001_unixnu,
            "boot0001_reason": boot0001_reason,
            "boot_order_present": order_path is not None,
            "boot_next_present": next_path is not None,
            "boot0001_present": boot0001 is not None,
        }

    def set_bootnext(self, efivars_dir: str, value: str) -> None:
        if not (isinstance(value, str) and len(value) == 4 and all(c in "0123456789abcdefABCDEF" for c in value)):
            raise Phase2Error(f"invalid BootNext value: {value!r}")
        before = self.boot_vars(efivars_dir)
        if before["boot_next"] is not None:
            raise Phase2Error(f"BootNext already set ({before['boot_next']}); refusing overwrite")
        matches = sorted(glob.glob(os.path.join(efivars_dir, "BootNext-*")))
        path = Path(matches[0]) if matches else Path(efivars_dir) / f"BootNext-{BOOT_ORDER_GUID}"
        num = int(value, 16)
        try:
            with open(path, "wb") as handle:
                handle.write(struct.pack("<IH", 0x7, num))
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as error:
            raise Phase2Error(f"cannot write BootNext: {error}") from error
        self.sync()
        after = self.boot_vars(efivars_dir)
        if after["boot_next"] != value.lower() or after["boot_order"] != before["boot_order"]:
            raise Phase2Error("BootNext write/readback failed or BootOrder changed")

    def clear_bootnext(self, efivars_dir: str, expected: str) -> bool:
        before = self.boot_vars(efivars_dir)
        if before["boot_next"] is None:
            return False
        if before["boot_next"] != expected.lower():
            raise Phase2Error(
                f"refusing to clear BootNext {before['boot_next']} != expected {expected}"
            )
        path = self._efivar_path(efivars_dir, "BootNext")
        if path is None:
            raise Phase2Error("BootNext present but file missing")
        try:
            path.unlink()
        except OSError as error:
            raise Phase2Error(f"cannot clear BootNext: {error}") from error
        self.sync()
        after = self.boot_vars(efivars_dir)
        if after["boot_next"] is not None:
            raise Phase2Error("BootNext still present after clear")
        return True

    def is_persistent(self, path: str | Path) -> bool:
        raw_abs = os.path.abspath(str(path))
        real = os.path.realpath(str(path))
        for candidate in (raw_abs, real):
            for prefix in (*VOLATILE_PREFIXES, "/private/tmp", "/private/run"):
                if candidate == prefix or candidate.startswith(prefix + "/"):
                    return False
        text = real
        probe = Path(text)
        while not probe.exists() and probe != probe.parent:
            probe = probe.parent
        try:
            result = _run(["findmnt", "-n", "-o", "FSTYPE", "-T", str(probe)], check=False)
        except Phase2Error:
            return False
        if result.returncode != 0:
            return False
        fstype = result.stdout.strip().splitlines()[0].strip() if result.stdout.strip() else ""
        return fstype not in VOLATILE_FSTYPES

    def create_backup(
        self,
        backup_dir: str,
        mnt: str,
        esp_dev: str,
        writes: list[dict[str, Any]],
        plan_meta: dict[str, Any],
    ) -> dict[str, Any]:
        bdir = Path(backup_dir)
        if bdir.exists() and any(bdir.iterdir()):
            raise Phase2Error(f"backup directory must be new/empty: {backup_dir}")
        bdir.mkdir(parents=True, exist_ok=True)
        files: dict[str, str] = {}

        def record(rel: str) -> None:
            files[rel] = sha256_file(bdir / rel)

        esp_tar = "esp-full-before.tar"
        _run(["tar", "-C", mnt, "-cf", str(bdir / esp_tar), "."], timeout=900)
        _run(["tar", "-tf", str(bdir / esp_tar)], timeout=300)
        record(esp_tar)

        gpt_dump = "gpt-before.txt"
        try:
            pk = _run(["lsblk", "-no", "PKNAME", esp_dev])
            pkname = pk.stdout.strip().splitlines()[0].strip()
        except Phase2Error:
            pkname = ""
        disk = f"/dev/{pkname}" if pkname else esp_dev.rstrip("0123456789")
        if not disk.startswith("/dev/"):
            raise Phase2Error(f"cannot determine parent disk for GPT dump: {esp_dev}")
        dump = _run(["sfdisk", "-d", disk])
        (bdir / gpt_dump).write_text(dump.stdout, encoding="utf-8")
        record(gpt_dump)

        efivars_dir = Path(plan_meta["efivars_dir"])
        efi_snapshot_rel = "efivars-before.json"
        boot_vars = self.boot_vars(str(efivars_dir), esp_dev)
        raw_vars: dict[str, str] = {}
        for var in ("BootOrder", "BootNext", "Boot0001", "BootCurrent"):
            p = self._efivar_path(str(efivars_dir), var)
            if p is not None:
                dest_rel = f"efivars-before/{p.name}"
                (bdir / "efivars-before").mkdir(exist_ok=True)
                shutil.copy2(p, bdir / dest_rel)
                record(dest_rel)
                raw_vars[var] = dest_rel
        (bdir / efi_snapshot_rel).write_text(
            json.dumps({"boot_vars": boot_vars, "raw_files": raw_vars}, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        record(efi_snapshot_rel)

        payloads: dict[str, dict[str, Any]] = {}
        (bdir / "payloads").mkdir(exist_ok=True)
        for write in writes:
            rel = write["esp_path"]
            source = Path(mnt) / rel
            old = sha256_file(source)
            if old != write["old_sha256"]:
                raise Phase2Error(f"backup old hash mismatch for {rel}")
            dest_rel = f"payloads/{Path(rel).name}.old"
            shutil.copy2(source, bdir / dest_rel)
            if sha256_file(bdir / dest_rel) != old:
                raise Phase2Error(f"backup copy hash mismatch for {rel}")
            record(dest_rel)
            payloads[rel] = {
                "backup": dest_rel,
                "old_sha256": old,
                "new_sha256": write["new_sha256"],
            }

        meta = {
            "format": "x1e-phase2-backup-v1",
            "created_utc": self.now(),
            "esp_dev": esp_dev,
            "esp_tar": esp_tar,
            "gpt_dump": gpt_dump,
            "efivars_snapshot": efi_snapshot_rel,
            "efivars_dir": str(efivars_dir),
            "boot_vars_before": boot_vars,
            "payloads": payloads,
            "plan": plan_meta,
            "files": files,
        }
        (bdir / "backup.json").write_text(
            json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        sums = bdir / "SHA256SUMS"
        lines = [f"{digest}  {rel}" for rel, digest in sorted(files.items())]
        lines.append(f"{sha256_file(bdir / 'backup.json')}  backup.json")
        sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.sync()
        return meta


def load_backup_meta(backup_dir: str | Path) -> dict[str, Any]:
    meta_path = Path(backup_dir) / "backup.json"
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise Phase2Error(f"cannot read backup metadata: {error}") from error
    if not isinstance(meta, dict) or meta.get("format") != "x1e-phase2-backup-v1":
        raise Phase2Error("unsupported backup metadata format")
    return meta
