#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline tests/negative fixtures for P2-00 Phase-2 tooling.

No device access, no root, no real mounts, no network. Run:
  python3 tools/phase2/test_phase2_tools.py
  python3 tools/phase2/test_phase2_tools.py --json
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
import tarfile
import tempfile
import unittest
import uuid
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import verify_on_device as vod  # noqa: E402
import verify_packet as vp  # noqa: E402
from install_phase2_live import load_plan, run_install  # noqa: E402
from phase2_common import (  # noqa: E402
    CUSTOM_TRUSTCACHE_CDHASHES,
    CUSTOM_TRUSTCACHE_MODULE_SHA256,
    CUSTOM_TRUSTCACHE_MODULE_UUID,
    EXPECTED_BOOT_ORDER,
    FROZEN_PHASE1_MANIFEST_SHA256,
    FROZEN_TRUSTCACHE_SHA256,
    G0_BASELINE_HEAD,
    LIVE_BASELINE_ESP,
    MACAO_ONLY_PREREQUISITES,
    NATIVE_METAL_SELECTOR,
    Phase2Error,
    check_i2chid_personality,
    efi_guid_canonical,
    find_join_txt,
    parse_efi_device_path,
    parse_efi_load_option,
    parse_sha256_manifest,
    parse_trustcache,
    prelink_dependency_errors,
    resolve_under,
    scan_packet_for_secrets,
    scan_text_for_secrets,
    sha256_bytes,
    sha256_file,
    validate_relpath,
    verify_boot0001,
    verify_frozen_trustcache,
    verify_manifest_tree,
    verify_native_metal_bundle,
    verify_bundle_signature_integrity,
    verify_objc_selector_implementation,
    verify_trustcache_executable_mapping,
    verify_trustcache_policy,
)
from rollback_phase2_live import run_rollback  # noqa: E402

TRUSTCACHE_ESP = "EFI/UniXNU/Payloads/kc-x1e.macho.trustcache"


# ---------------------------------------------------------------------------
# Synthetic trustcache / Mach-O / packet builders
# ---------------------------------------------------------------------------

def _tc_entry(cdhash_hex: str, hash_type: int = 2, flags: int = 0, pad: int = 0) -> bytes:
    return bytes.fromhex(cdhash_hex) + struct.pack("<BBH", hash_type, flags, pad)


def build_trustcache(modules: list[tuple[str, list[bytes]]]) -> bytes:
    encoded = []
    for uuid_hex, entries in modules:
        entries = sorted(entries)
        mod = struct.pack("<I16sI", 2, bytes.fromhex(uuid_hex), len(entries)) + b"".join(entries)
        encoded.append(mod)
    header = 4 + 4 * len(encoded)
    offsets = []
    pos = header
    for mod in encoded:
        offsets.append(pos)
        pos += len(mod)
    return struct.pack(f"<I{len(encoded)}I", len(encoded), *offsets) + b"".join(encoded)


def synthetic_trustcache(*, drop=(), mutate_entry=None, duplicate_custom=False, modules_override=None):
    custom_entries = [_tc_entry(h) for h in CUSTOM_TRUSTCACHE_CDHASHES]
    if "one-custom-hash" in drop:
        custom_entries = custom_entries[:1]
    if mutate_entry:
        custom_entries[0] = mutate_entry(custom_entries[0])
    modules = []
    if "custom-module" not in drop:
        if modules_override is not None:
            return build_trustcache(modules_override)
        modules.append((CUSTOM_TRUSTCACHE_MODULE_UUID, custom_entries))
    dummy_uuids = [
        "00000000000000000000000000000001",
        "00000000000000000000000000000002",
        "00000000000000000000000000000003",
    ]
    for idx, uuid_hex in enumerate(dummy_uuids):
        hashes = [_tc_entry((bytes([idx + 1]) * 20).hex()), _tc_entry((bytes([idx + 17]) * 20).hex())]
        if duplicate_custom and idx == 0:
            hashes.append(_tc_entry(CUSTOM_TRUSTCACHE_CDHASHES[0]))
        modules.append((uuid_hex, hashes))
    return build_trustcache(modules)


def _section_header(sectname: str, segname: str, addr: int, size: int, offset: int, flags: int = 0) -> bytes:
    return (
        sectname.encode().ljust(16, b"\0")[:16]
        + segname.encode().ljust(16, b"\0")[:16]
        + struct.pack("<QQIIIIIIII", addr, size, offset, 2, 0, 0, flags, 0, 0, 0)
    )


def build_synthetic_macho(*, include_selector: bool = True, include_entry: bool = True, bad_imp: bool = False) -> bytes:
    """Build a minimal arm64 Mach-O with ObjC relative method list metadata."""
    text_off = 0x1000
    methname_off = 0x2000
    methtype_off = 0x2100
    selrefs_off = 0x2200
    methlist_off = 0x2300
    total = 0x2400
    data = bytearray(total)
    # Text instruction bytes (non-zero).
    data[text_off : text_off + 4] = b"\x20\x00\x80\xd2"
    selector = NATIVE_METAL_SELECTOR.encode() + b"\0"
    name_bytes = selector if include_selector else b"otherSelector\0"
    data[methname_off : methname_off + len(name_bytes)] = name_bytes
    types = b"B16@0:8\0"
    data[methtype_off : methtype_off + len(types)] = types
    target_addr = methname_off
    selref_value = (0x00080000 << 32) | target_addr
    struct.pack_into("<Q", data, selrefs_off, selref_value)
    if include_entry:
        entry_addr = methlist_off + 8
        name_off = selrefs_off - entry_addr
        types_off = methtype_off - entry_addr
        imp_addr = 0x2300 if bad_imp else text_off
        imp_off = imp_addr - (entry_addr + 8)
        struct.pack_into("<II", data, methlist_off, 0x8000000C, 1)
        struct.pack_into("<iii", data, methlist_off + 8, name_off, types_off, imp_off)
    else:
        struct.pack_into("<II", data, methlist_off, 0x8000000C, 1)
        entry_addr = methlist_off + 8
        name_off = selrefs_off - entry_addr
        types_off = methtype_off - entry_addr
        imp_off = text_off - (entry_addr + 8)
        struct.pack_into("<iii", data, methlist_off + 8, name_off, types_off, imp_off)
    # Make the method entry refer to a different selector when include_selector is False.
    if not include_selector and include_entry:
        # selref points to the name string at methname_off; replace selector target with other string at methname_off+32
        other_off = methname_off + 32
        other = b"notTheSelector\0"
        data[other_off : other_off + len(other)] = other
        struct.pack_into("<Q", data, selrefs_off, (0x00080000 << 32) | other_off)
    # Build one LC_SEGMENT_64 with five sections.
    sections = [
        ("__text", "__TEXT", text_off, 16, text_off, 0x80000400),
        ("__objc_methlist", "__TEXT", methlist_off, 0x100, methlist_off, 0),
        ("__objc_methname", "__TEXT", methname_off, 0x100, methname_off, 2),
        ("__objc_methtype", "__TEXT", methtype_off, 0x100, methtype_off, 2),
        ("__objc_selrefs", "__DATA", selrefs_off, 0x10, selrefs_off, 0),
    ]
    cmdsize = 72 + len(sections) * 80
    seg_cmd = (
        struct.pack("<II", 0x19, cmdsize)
        + b"__TEXT".ljust(16, b"\0")
        + struct.pack("<QQQQ", 0, total, 0, total)
        + struct.pack("<iiII", 7, 7, len(sections), 0)
    )
    cmd_bytes = seg_cmd + b"".join(
        _section_header(name, seg, addr, size, off, flags) for name, seg, addr, size, off, flags in sections
    )
    header = struct.pack(
        "<8I",
        0xFEEDFACF,
        0x0100000C,
        0x80000002,
        8,
        1,
        len(cmd_bytes),
        0,
        0,
    )
    data[:32] = header
    data[32 : 32 + len(cmd_bytes)] = cmd_bytes
    return bytes(data)


def _write_under(root: Path, rel: str, data: bytes) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def write_manifest_file(path: Path, entries: dict[str, str]) -> None:
    path.write_text("\n".join(f"{digest}  {rel}" for rel, digest in sorted(entries.items())) + "\n", encoding="utf-8")


def reseal_packet(packet: Path, *, update_payload_digest: bool = True) -> str:
    pkg = packet / "package"
    payload_entries = {}
    for path in sorted(pkg.rglob("*")):
        if path.is_symlink():
            raise Phase2Error(f"symlink in test fixture: {path}")
        if path.is_file():
            rel = path.relative_to(packet).as_posix()
            payload_entries[rel] = sha256_file(path)
    write_manifest_file(packet / "manifest-payload.sha256", payload_entries)
    deployment_path = packet / "deployment.json"
    if update_payload_digest and deployment_path.is_file():
        deployment = json.loads(deployment_path.read_text(encoding="utf-8"))
        deployment["payload_manifest_sha256"] = sha256_file(packet / "manifest-payload.sha256")
        deployment_path.write_text(json.dumps(deployment, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    outer_entries = {}
    for path in sorted(packet.rglob("*")):
        if path.is_symlink():
            raise Phase2Error(f"symlink in test fixture: {path}")
        if path.is_file():
            rel = path.relative_to(packet).as_posix()
            if rel == "manifest-packet.sha256":
                continue
            outer_entries[rel] = sha256_file(path)
    write_manifest_file(packet / "manifest-packet.sha256", outer_entries)
    return sha256_file(packet / "manifest-packet.sha256")


class PacketFixture:
    def __init__(self, tmp: Path, *, with_trustcache_package_file: bool = True):
        self.base = tmp
        self.packet = tmp / "packet"
        self.esp = tmp / "esp"
        self.packet.mkdir(parents=True)
        self.esp.mkdir(parents=True)
        old_files: dict[str, bytes] = {}
        for rel in LIVE_BASELINE_ESP:
            if rel == TRUSTCACHE_ESP:
                old_files[rel] = b"FAKE-TRUSTCACHE-IDENTICAL"
            else:
                old_files[rel] = f"OLD:{rel}".encode()
        for rel, data in old_files.items():
            _write_under(self.esp, rel, data)
        self.old_files = old_files
        self.baseline_constants = {rel: sha256_bytes(data) for rel, data in old_files.items()}
        self.expected_tc = self.baseline_constants[TRUSTCACHE_ESP]
        self.new_files = {
            "package/kernel/kc-x1e.macho": b"NEW-KC-PAYLOAD-BYTES",
            "package/kernel/kc-x1e.macho.adt": b"NEW-ADT-PAYLOAD-BYTES",
            "package/kernel/kc-x1e.macho.gpuaddon": b"NEW-GPUADDON-PAYLOAD-BYTES",
        }
        for rel, data in self.new_files.items():
            _write_under(self.packet, rel, data)
        if with_trustcache_package_file:
            _write_under(self.packet, "package/kernel/kc-x1e.macho.trustcache", old_files[TRUSTCACHE_ESP])
        for stub_rel, stub in {
            "stage-deploy/install-phase2-live.sh": "#!/usr/bin/env bash\n",
            "stage-deploy/rollback-phase2-live.sh": "#!/usr/bin/env bash\n",
        }.items():
            _write_under(self.packet, stub_rel, stub.encode())
        writes = []
        for esp_rel, pkg_rel in (
            ("EFI/UniXNU/Payloads/kc-x1e.macho", "package/kernel/kc-x1e.macho"),
            ("EFI/UniXNU/Payloads/kc-x1e.macho.adt", "package/kernel/kc-x1e.macho.adt"),
            ("EFI/UniXNU/Payloads/kc-x1e.macho.gpuaddon", "package/kernel/kc-x1e.macho.gpuaddon"),
        ):
            new_data = self.new_files[pkg_rel]
            writes.append(
                {
                    "esp_path": esp_rel,
                    "old_sha256": self.baseline_constants[esp_rel],
                    "new_sha256": sha256_bytes(new_data),
                    "bytes": len(new_data),
                    "staged_path": pkg_rel,
                }
            )
        self.deployment = {
            "release_id": "x1e-phase2-test-01",
            "source_commit": "a" * 40,
            "artifact_dir": "x1e-artifacts-phase2-test-01",
            "payload_manifest_sha256": "",
            "verification_status": "READY FOR HUMAN REVIEW",
            "admitted_changes": [{"id": "P2-00", "summary": "synthetic fixture"}],
            "baseline": {
                "esp": dict(self.baseline_constants),
                "macos_only_prerequisites": dict(MACAO_ONLY_PREREQUISITES),
            },
            "writes": writes,
            "preserve": [
                "EFI/UniXNU/unixnu.toml",
                "EFI/UniXNU/UniXNU.efi",
                "EFI/UniXNU/Drivers/DarwinBoot.efi",
                "Persisted_Capsules.bin",
                "BootOrder",
                "Windows/firmware partitions",
            ],
            "bootnext_once": "0001",
            "backup_requirements": "fresh persistent full ESP + GPT + EFI vars + payload backup before writable mount",
            "transaction_journal": "backup_dir/transaction-journal.json",
            "installer": "stage-deploy/install-phase2-live.sh",
            "rollback": "stage-deploy/rollback-phase2-live.sh",
            "authorization": "REQUIRES_FRESH_EXPLICIT_USER_APPROVAL_BOUND_TO_OUTER_MANIFEST_AND_PATHS",
        }
        (self.packet / "deployment.json").write_text(
            json.dumps(self.deployment, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        self.digest = reseal_packet(self.packet)

    def save_deployment(self) -> str:
        (self.packet / "deployment.json").write_text(
            json.dumps(self.deployment, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        self.digest = reseal_packet(self.packet)
        return self.digest

    def load(self):
        return load_plan(
            self.packet,
            self.digest,
            baseline_constants=self.baseline_constants,
            expected_trustcache_sha256=self.expected_tc,
        )


class FakeHost:
    """Mocked filesystem host for installer/rollback negative fixtures."""

    def __init__(
        self,
        *,
        esp_mnt: Path,
        free_space: int = 64 * 1024 * 1024,
        boot_vars: dict[str, Any] | None = None,
        fail_write_match: str | None = None,
        fail_write_mode: str = "before",
        extra_file_on_write: bool = False,
        on_rw_mount=None,
        on_ro_mount=None,
        raw_boot0001: bytes | None = None,
        partition_info: dict[str, Any] | None = None,
        fail_journal_contains: str | None = None,
    ):
        self.esp_mnt = Path(esp_mnt).resolve()
        self.free_space = free_space
        self.boot_state = boot_vars or {
            "boot_order": list(EXPECTED_BOOT_ORDER),
            "boot_next": None,
            "boot0001_unixnu": True,
            "boot_order_present": True,
            "boot_next_present": False,
            "boot0001_present": True,
        }
        self.fail_write_match = fail_write_match
        self.fail_write_mode = fail_write_mode
        self.extra_file_on_write = extra_file_on_write
        self.on_rw_mount = on_rw_mount
        self.on_ro_mount = on_ro_mount
        self.raw_boot0001 = raw_boot0001
        self.partition_info = partition_info
        self.fail_journal_contains = fail_journal_contains
        self.mounted = False
        self.ro = False
        self.current_mnt: Path | None = None
        self.mount_calls: list[tuple[str, str, bool]] = []
        self.events: list[tuple[str, str]] = []
        self.esp_writes: list[str] = []
        self.bootnext_writes = 0
        self.bootnext_clears = 0
        self.backup_calls: list[str] = []
        self.sync_calls = 0
        self.recovery_seen = False
        self.fail_backup = False
        self._written_once = False

    def now(self) -> str:
        return "2026-12-28T00:00:00Z"

    def sha256_file(self, path):
        return sha256_file(path)

    def file_size(self, path):
        return Path(path).stat().st_size

    def read_file(self, path):
        return Path(path).read_bytes()

    def _under_mnt(self, path) -> bool:
        if not self.mounted or self.current_mnt is None:
            return False
        try:
            Path(path).resolve().relative_to(self.current_mnt)
            return True
        except ValueError:
            return False

    def write_file(self, path, data: bytes) -> None:
        path = Path(path)
        self.events.append(("write", str(path)))
        if self._under_mnt(path):
            if self.ro:
                raise Phase2Error("write attempted while read-only")
            rel = path.resolve().relative_to(self.current_mnt).as_posix()
            if self.fail_write_match and self.fail_write_match in rel:
                if self.fail_write_mode == "before":
                    raise Phase2Error(f"simulated interrupted write before {rel}")
                if self.fail_write_mode == "partial":
                    path.write_bytes(data[: max(1, len(data) // 2)])
                    raise Phase2Error(f"simulated interrupted partial write for {rel}")
            self.esp_writes.append(rel)
            path.write_bytes(data)
            self._written_once = True
            if self.extra_file_on_write:
                extra = self.current_mnt / "EFI/UniXNU/Payloads/unexpected.extra"
                extra.write_bytes(b"unexpected-delta")
                self.extra_file_on_write = False
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def write_journal_atomic(self, path, data: bytes) -> None:
        target = Path(path)
        self.events.append(("write", str(target)))
        tmp = target.with_name(target.name + ".tmp")
        target.parent.mkdir(parents=True, exist_ok=True)
        if self.fail_journal_contains and self.fail_journal_contains in data.decode("utf-8", "replace"):
            tmp.write_bytes(data[: max(1, len(data) // 2)])
            raise Phase2Error("simulated interrupted atomic journal update")
        tmp.write_bytes(data)
        os.replace(tmp, target)

    def sync(self) -> None:
        self.sync_calls += 1

    def mount(self, dev: str, mnt: str, *, ro: bool) -> None:
        if self.mounted:
            raise Phase2Error("already mounted")
        self.mounted = True
        self.ro = ro
        self.current_mnt = Path(mnt).resolve()
        self.mount_calls.append((dev, mnt, ro))
        self.events.append(("mount", f"{dev}:{'ro' if ro else 'rw'}"))
        if ro and any(not call[2] for call in self.mount_calls[:-1]):
            self.recovery_seen = True
            if self.on_ro_mount:
                self.on_ro_mount(self)
        if not ro:
            if self.on_rw_mount:
                self.on_rw_mount(self)

    def umount(self, mnt: str) -> None:
        if not self.mounted:
            raise Phase2Error("not mounted")
        self.events.append(("umount", mnt))
        self.mounted = False
        self.ro = False
        self.current_mnt = None

    def validate_esp(self, dev: str, mnt: str) -> dict[str, Any]:
        return {"source": dev, "fstype": "vfat", "free_bytes": self.free_space}

    def free_bytes(self, mnt: str) -> int:
        return self.free_space

    def tree_hashes(self, root) -> dict[str, str]:
        root_path = Path(root)
        result = {}
        for dirpath, _dirnames, filenames in os.walk(root_path):
            for name in sorted(filenames):
                full = Path(dirpath) / name
                rel = full.relative_to(root_path).as_posix()
                result[rel] = sha256_file(full)
        return result

    def boot_vars(self, efivars_dir: str, esp_dev: str | None = None) -> dict[str, Any]:
        result = dict(self.boot_state)
        if self.raw_boot0001 is not None and self.partition_info is not None:
            try:
                verify_boot0001(self.raw_boot0001, self.partition_info)
                result["boot0001_unixnu"] = True
                result["boot0001_reason"] = "verified"
            except Phase2Error as error:
                result["boot0001_unixnu"] = False
                result["boot0001_reason"] = str(error)
        return result

    def set_bootnext(self, efivars_dir: str, value: str) -> None:
        if self.boot_state.get("boot_next") is not None:
            raise Phase2Error("BootNext already set")
        self.bootnext_writes += 1
        self.events.append(("bootnext", value))
        self.boot_state["boot_next"] = value.lower()
        self.boot_state["boot_next_present"] = True

    def clear_bootnext(self, efivars_dir: str, expected: str) -> bool:
        current = self.boot_state.get("boot_next")
        if current is None:
            return False
        if current != expected.lower():
            raise Phase2Error("refusing to clear unrelated BootNext")
        self.bootnext_clears += 1
        self.boot_state["boot_next"] = None
        self.boot_state["boot_next_present"] = False
        self.events.append(("bootnext_clear", expected))
        return True

    def is_persistent(self, path) -> bool:
        raw_abs = os.path.abspath(str(path))
        real = os.path.realpath(str(path))
        for candidate in (raw_abs, real):
            for prefix in ("/tmp", "/private/tmp", "/run", "/private/run", "/dev/shm", "/proc", "/sys"):
                if candidate == prefix or candidate.startswith(prefix + "/"):
                    return False
        return True

    def create_backup(self, backup_dir, mnt, esp_dev, writes, plan_meta) -> dict[str, Any]:
        if self.fail_backup:
            raise Phase2Error("simulated backup failure")
        bdir = Path(backup_dir)
        if bdir.exists() and any(bdir.iterdir()):
            raise Phase2Error("backup directory must be new/empty")
        bdir.mkdir(parents=True, exist_ok=True)
        mnt_path = Path(mnt)
        files: dict[str, str] = {}
        esp_tar = bdir / "esp-full-before.tar"
        with tarfile.open(esp_tar, "w") as tar:
            tar.add(mnt_path, arcname=".")
        files["esp-full-before.tar"] = sha256_file(esp_tar)
        (bdir / "gpt-before.txt").write_text("synthetic GPT dump\n", encoding="utf-8")
        files["gpt-before.txt"] = sha256_file(bdir / "gpt-before.txt")
        (bdir / "efivars-before.json").write_text(json.dumps(self.boot_state) + "\n", encoding="utf-8")
        files["efivars-before.json"] = sha256_file(bdir / "efivars-before.json")
        payloads = {}
        (bdir / "payloads").mkdir()
        for write in writes:
            rel = write["esp_path"]
            src = mnt_path / rel
            old_hash = sha256_file(src)
            if old_hash != write["old_sha256"]:
                raise Phase2Error(f"backup old hash mismatch for {rel}")
            backup_rel = f"payloads/{Path(rel).name}.old"
            shutil.copy2(src, bdir / backup_rel)
            files[backup_rel] = sha256_file(bdir / backup_rel)
            payloads[rel] = {
                "backup": backup_rel,
                "old_sha256": old_hash,
                "new_sha256": write["new_sha256"],
            }
        meta = {
            "format": "x1e-phase2-backup-v1",
            "created_utc": self.now(),
            "esp_dev": esp_dev,
            "esp_tar": "esp-full-before.tar",
            "gpt_dump": "gpt-before.txt",
            "efivars_snapshot": "efivars-before.json",
            "efivars_dir": plan_meta.get("efivars_dir"),
            "boot_vars_before": dict(self.boot_state),
            "payloads": payloads,
            "plan": plan_meta,
            "files": files,
        }
        (bdir / "backup.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        sums = [f"{digest}  {rel}" for rel, digest in sorted(files.items())]
        sums.append(f"{sha256_file(bdir / 'backup.json')}  backup.json")
        (bdir / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
        self.backup_calls.append(str(bdir))
        self.events.append(("backup", str(bdir)))
        return meta


TEST_PARTITION_UUID = "11111111-2222-3333-4444-555555555555"
TEST_PARTITION_INFO = {"partition_number": 1, "partition_uuid": TEST_PARTITION_UUID}


def build_boot0001(
    description: str,
    file_path: str,
    *,
    partition_number: int = 1,
    partition_uuid: str = TEST_PARTITION_UUID,
    format_byte: int = 2,
    signature_type: int = 2,
    extra_file_path_node: bool = False,
    end_node: bool = True,
) -> bytes:
    hd = (
        struct.pack("<BBH", 4, 1, 42)
        + struct.pack("<IQQ", partition_number, 2048, 1024 * 1024)
        + uuid.UUID(partition_uuid).bytes_le
        + bytes([format_byte, signature_type])
    )
    fp_bytes = file_path.encode("utf-16le") + b"\0\0"
    fp = struct.pack("<BBH", 4, 4, 4 + len(fp_bytes)) + fp_bytes
    nodes = hd + (fp + fp if extra_file_path_node else fp)
    if end_node:
        nodes += struct.pack("<BBH", 0x7F, 0xFF, 4)
    desc = description.encode("utf-16le") + b"\0\0"
    load = struct.pack("<IH", 1, len(nodes)) + desc + nodes
    return struct.pack("<I", 7) + load


def codesign_output(cdhash: str, *, identifier: bool = True, plist: bool = True) -> str:
    lines = []
    if identifier:
        lines.append("Identifier=com.apple.MenuBarAgent")
    lines.append("Hash type=sha256 size=32")
    if plist:
        lines.append("Info.plist entries=26")
    lines.append(f"CDHash={cdhash}")
    return "\n".join(lines) + "\n"


VALID_ANE_LINES = [
    "[x1e-aned] compileModel OK [npu]: hash=abcdef1234567890 cid=1 in=1 out=1 /model.mil",
    "[x1e-aned] loadModel OK [npu] t=1.0 ms=2.00 resident=1: handle=0x100 hash=abcdef1234567890 in=1 out=1 url=/model.mil",
    "[x1e-aned] reqdone t=1.0 [npu] handle=0x100 proc=0 ok=1 ms=2.00",
]


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TrustcachePolicyTests(unittest.TestCase):
    def test_valid_synthetic_policy(self):
        data = synthetic_trustcache()
        mods = parse_trustcache(data, "test")
        self.assertEqual(len(mods), 4)
        summary = verify_trustcache_policy(
            data,
            expected_sha256=sha256_bytes(data),
            expected_bytes=len(data),
            expected_modules=4,
            expected_entries=sum(len(m["entries"]) for m in mods),
            label="test",
        )
        self.assertEqual(summary["modules"], 4)
        self.assertEqual(summary["custom_cdhashes"], sorted(CUSTOM_TRUSTCACHE_CDHASHES))

    def test_missing_custom_module_or_cdhash_rejected(self):
        data = synthetic_trustcache(drop=("custom-module",))
        with self.assertRaises(Phase2Error):
            verify_trustcache_policy(data, expected_modules=4, label="test")
        data = synthetic_trustcache(drop=("one-custom-hash",))
        with self.assertRaises(Phase2Error):
            verify_trustcache_policy(data, expected_modules=4, label="test")

    def test_any_byte_difference_rejected(self):
        data = synthetic_trustcache()
        digest = sha256_bytes(data)
        verify_trustcache_policy(data, expected_sha256=digest, expected_modules=4, label="test")
        mutated = bytearray(data)
        mutated[-1] ^= 0x01
        with self.assertRaises(Phase2Error):
            verify_trustcache_policy(bytes(mutated), expected_sha256=digest, expected_modules=4, label="test")

    def test_bad_entry_flags_or_hash_type_rejected(self):
        def bad_type(entry):
            return entry[:20] + struct.pack("<BBH", 1, 0, 0)

        data = synthetic_trustcache(mutate_entry=bad_type)
        with self.assertRaises(Phase2Error):
            verify_trustcache_policy(data, expected_modules=4, label="test")

    def test_duplicate_custom_cdhash_rejected(self):
        data = synthetic_trustcache(duplicate_custom=True)
        with self.assertRaises(Phase2Error):
            verify_trustcache_policy(data, expected_modules=4, label="test")

    def test_wrong_module_uuid_rejected(self):
        entries = [_tc_entry(h) for h in CUSTOM_TRUSTCACHE_CDHASHES]
        modules = [("11111111111111111111111111111111", entries)]
        for i in range(1, 4):
            modules.append((f"{i:032d}", [_tc_entry((bytes([i]) * 20).hex())]))
        data = build_trustcache(modules)
        with self.assertRaises(Phase2Error):
            verify_trustcache_policy(data, expected_modules=4, label="test")


class MachOSelectorTests(unittest.TestCase):
    def test_selector_implementation_verified(self):
        data = build_synthetic_macho()
        summary = verify_objc_selector_implementation(data, NATIVE_METAL_SELECTOR, "synthetic")
        self.assertEqual(summary["method_count"], 1)
        self.assertTrue(summary["implementations"])

    def test_selector_string_only_is_rejected(self):
        data = build_synthetic_macho(include_selector=False)
        with self.assertRaises(Phase2Error):
            verify_objc_selector_implementation(data, NATIVE_METAL_SELECTOR, "synthetic")

    def test_selector_without_method_list_entry_rejected(self):
        data = bytearray(build_synthetic_macho())
        # zero out method list count -> parser rejects unsupported/empty entry
        struct.pack_into("<I", data, 0x2304, 0)
        with self.assertRaises(Phase2Error):
            verify_objc_selector_implementation(bytes(data), NATIVE_METAL_SELECTOR, "synthetic")

    def test_implementation_outside_executable_section_rejected(self):
        data = build_synthetic_macho(bad_imp=True)
        with self.assertRaises(Phase2Error):
            verify_objc_selector_implementation(data, NATIVE_METAL_SELECTOR, "synthetic")

    def test_native_metal_bundle_negative_codesign_fixture(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "NativeAdrenoMetalV2.bundle"
            binary = bundle / "Contents/MacOS/NativeAdrenoMetalV2"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(build_synthetic_macho())
            summary = verify_native_metal_bundle(
                bundle,
                expected_sha256=None,
                require_codesign=True,
                codesign_runner=lambda args: (0, "valid"),
            )
            self.assertEqual(summary["selector"], NATIVE_METAL_SELECTOR)
            with self.assertRaises(Phase2Error):
                verify_native_metal_bundle(
                    bundle,
                    expected_sha256=None,
                    require_codesign=True,
                    codesign_runner=lambda args: (1, "bad signature"),
                )


class ManifestAndHygieneTests(unittest.TestCase):
    def test_manifest_parsing_negatives(self):
        good = f"{'a' * 64}  package/a\n"
        self.assertEqual(parse_sha256_manifest(good, "m"), {"package/a": "a" * 64})
        for bad in ("", "abc  x\n", f"{'a' * 64}  ../x\n", f"{'a' * 64}  /abs\n", f"{'a' * 64}  a\\b\n"):
            with self.assertRaises(Phase2Error):
                parse_sha256_manifest(bad, "m")
        duplicate = f"{'a' * 64}  x\n{'b' * 64}  x\n"
        with self.assertRaises(Phase2Error):
            parse_sha256_manifest(duplicate, "m")
        for rel in ("../x", "/x", "a/../b", "a//b", "a/", ""):
            with self.assertRaises(Phase2Error):
                validate_relpath(rel)

    def test_manifest_tree_rejects_extra_missing_and_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_under(root, "package/a", b"one")
            _write_under(root, "package/b", b"two")
            write_manifest_file(root / "manifest.sha256", {
                "package/a": sha256_bytes(b"one"),
                "package/b": sha256_bytes(b"two"),
            })
            verify_manifest_tree(root, "manifest.sha256", label="m", scope_prefixes=("package/",), exact_files=True)
            _write_under(root, "package/c", b"extra")
            with self.assertRaises(Phase2Error):
                verify_manifest_tree(root, "manifest.sha256", label="m", scope_prefixes=("package/",), exact_files=True)
            (root / "package/c").unlink()
            write_manifest_file(root / "manifest.sha256", {"package/a": sha256_bytes(b"one")})
            with self.assertRaises(Phase2Error):
                verify_manifest_tree(root, "manifest.sha256", label="m", scope_prefixes=("package/",), exact_files=True)
            write_manifest_file(root / "manifest.sha256", {
                "package/a": sha256_bytes(b"wrong"),
                "package/b": sha256_bytes(b"two"),
            })
            with self.assertRaises(Phase2Error):
                verify_manifest_tree(root, "manifest.sha256", label="m", scope_prefixes=("package/",), exact_files=True)
            (root / "manifest.sha256").write_text("", encoding="utf-8")
            with self.assertRaises(Phase2Error):
                verify_manifest_tree(root, "manifest.sha256", label="m", scope_prefixes=("package/",), exact_files=True)

    def test_secret_and_join_scans(self):
        self.assertTrue(scan_text_for_secrets("password=hunter22"))
        self.assertTrue(scan_text_for_secrets("ssid=PrivateNet"))
        self.assertTrue(scan_text_for_secrets("-----BEGIN PRIVATE KEY-----"))
        self.assertTrue(scan_text_for_secrets("/Users/alice/Desktop/x"))
        self.assertEqual(scan_text_for_secrets("clean report text"), [])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_under(root, "package/kernel/join.txt", b"secret")
            _write_under(root, "reports/note.md", b"password=hunter22\n")
            self.assertEqual(find_join_txt(root, "package"), ["package/kernel/join.txt"])
            self.assertTrue(scan_packet_for_secrets(root))

    def test_prelink_dependency_and_i2chid_checks(self):
        errors = prelink_dependency_errors({"com.example.A": {"OSBundleLibraries": {"com.example.B": "1.0", "com.example.C": "1.0"}}}, ["com.example.C"])
        self.assertEqual(errors, ["com.example.A -> com.example.B"])
        good = {
            "com.x1e.driver.I2CHID": {
                "IOKitPersonalities": {
                    "SnapI2CHIDBus": {"IOClass": "SnapI2CHIDBus"},
                    "X1EI2CHIDTouchEventDriver": {
                        "CFBundleIdentifier": "com.apple.iokit.IOHIDFamily",
                        "IOClass": "IOHIDEventDriver",
                        "IOProviderClass": "IOHIDInterface",
                        "IOProbeScore": 3000,
                        "VendorID": 10182,
                        "ProductID": 291,
                        "DigitizerCollectionDispatch": True,
                        "DisplayIntegrated": True,
                    },
                }
            }
        }
        self.assertIn("unique", check_i2chid_personality(good))
        bad = json.loads(json.dumps(good))
        bad["com.example.other"] = {"IOKitPersonalities": {"X": {"VendorID": 10182, "ProductID": 291}}}
        with self.assertRaises(Phase2Error):
            check_i2chid_personality(bad)

    def test_bootargs_changed_toml_negative(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            packet = tmp / "packet"
            toml_candidates = (
                HERE.parent / "package/config/unixnu.toml",
                REPO_ROOT / "config/unixnu.toml",
            )
            toml_src = next((p for p in toml_candidates if p.is_file()), None)
            self.assertIsNotNone(toml_src, f"config/unixnu.toml unavailable: {toml_candidates}")
            text = toml_src.read_text(encoding="utf-8")
            _write_under(packet, "package/config/unixnu.toml", text.encode())
            # Self-contained stub repo so the copied stage-deploy fixture does
            # not assume the source checkout's grandparent path.
            fake_repo = tmp / "fake-repo"
            checker = fake_repo / "tools/check-bootargs-len.py"
            checker.parent.mkdir(parents=True)
            checker.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "from pathlib import Path\n"
                "text = Path(sys.argv[1]).read_text(encoding='utf-8')\n"
                "raise SystemExit(0 if ('x' * 1100) not in text else 1)\n",
                encoding="utf-8",
            )
            checker.chmod(0o755)
            gate = vp.check_bootargs(packet, fake_repo)
            self.assertEqual(gate["status"], "PASS", gate)
            bad = text.replace('args = "', 'args = "' + ("x" * 1100) + " ", 1)
            _write_under(packet, "package/config/unixnu.toml", bad.encode())
            gate = vp.check_bootargs(packet, fake_repo)
            self.assertEqual(gate["status"], "FAIL")
            extra = {"package/config/unixnu.toml": "a" * 64}
            write_manifest_file(packet / "manifest-payload.sha256", extra)
            _write_under(packet, "package/kernel/join.txt", b"x")
            # gate list includes join/secret negative paths
            gates = {g["id"]: g for g in vp.check_hygiene(packet)}
            self.assertEqual(gates["no-join-txt"]["status"], "FAIL")


class VerifyOnDevicePolicyTests(unittest.TestCase):
    def _base(self, *, loaded=True, state="running", logs=None):
        return {
            "sysctls": {},
            "launchd": {
                "states": {
                    "com.x1e.aned": {"loaded": loaded, "state": state},
                    "com.x1e.npud": {"loaded": True, "state": "running"},
                    "com.apple.aned": {"loaded": False},
                },
                "overrides": {},
                "owned_labels": [],
                "state_file_present": False,
                "state_file_parsed": False,
            },
            "ane_logs": logs if logs is not None else {},
            "ioreg": {},
            "airplay_defaults": {},
            "bootargs": {"available": True, "x1e_wifi_aj": "2"},
            "generated_epoch": 200,
            "boot_epoch": 100,
            "window_seconds": 60,
        }

    def _logs(self, lines, *, window_verified=True, reason="same-boot post-baseline cursor window", boot=100, mtime=150, now=200, window=60, cursor=150):
        evidence = vod.evaluate_ane_evidence(
            lines,
            window_verified=window_verified,
            window_reason=reason,
            boot_epoch=boot,
            log_mtime=mtime,
            now_epoch=now,
            window_seconds=window,
            cursor_captured_epoch=cursor,
        )
        return {
            "/var/log/x1e-aned.log": {"present": True, "evidence": evidence},
            "/var/log/x1e-npud.log": {"present": True, "counts": {}},
        }

    def _log08(self, lines, **kwargs):
        base = self._base(logs=self._logs(lines, **kwargs))
        return vod.status_for_item("LOG-08", base, {"ane": 0}, {"ane": 0}, True, False)

    def test_ane_service_running_without_inference_is_not_pass(self):
        status, detail = vod.status_for_item("LOG-08", self._base(), {"ane": 0}, {"ane": 0}, True, False)
        self.assertEqual(status, "PARTIAL")
        self.assertIn("no verified current-boot/window", detail)
        status, _detail = self._log08(VALID_ANE_LINES)
        self.assertEqual(status, "PASS")

    def test_ane_failures_and_stale_or_unrelated_evidence_stay_partial(self):
        status, _ = self._log08(VALID_ANE_LINES + ["[x1e-aned] reqdone t=1 [npu] handle=0x100 proc=0 ok=0 ms=1"])
        self.assertEqual(status, "PARTIAL")
        status, _ = self._log08(VALID_ANE_LINES + ["[x1e-aned] loadModel failed (cid=1 url=/x): bad"])
        self.assertEqual(status, "PARTIAL")
        status, _ = self._log08(VALID_ANE_LINES + ["[x1e-aned] compileModel failed (/x): bad"])
        self.assertEqual(status, "PARTIAL")
        # mtime before current boot cannot be fresh
        status, _ = self._log08(VALID_ANE_LINES, boot=100, mtime=50, now=200, window=60)
        self.assertEqual(status, "PARTIAL")
        # no window verification cannot be proven even with valid lines
        status, _ = self._log08(VALID_ANE_LINES, window_verified=False, reason="no baseline ANE log cursor")
        self.assertEqual(status, "PARTIAL")
        # successful compile of model A but inference success for unrelated model B handle
        unrelated = [
            "[x1e-aned] compileModel OK [npu]: hash=aaaaaaaaaaaaaaaa cid=1 in=1 out=1 /a.mil",
            "[x1e-aned] loadModel OK [npu] t=1 ms=2 resident=1: handle=0x200 hash=bbbbbbbbbbbbbbbb in=1 out=1 url=/b.mil",
            "[x1e-aned] reqdone t=1 [npu] handle=0x200 proc=0 ok=1 ms=2",
        ]
        status, detail = self._log08(unrelated)
        self.assertEqual(status, "PARTIAL")
        self.assertIn("unrelated=1", detail)
        evidence = vod.evaluate_ane_evidence(
            VALID_ANE_LINES + ["[x1e-aned] reqdone t=1 [npu] handle=0x100 proc=0 ok=0 ms=1"],
            window_verified=True,
            boot_epoch=100, log_mtime=150, now_epoch=200, window_seconds=60,
            cursor_captured_epoch=150,
        )
        self.assertFalse(evidence["proven"])
        self.assertGreaterEqual(evidence["inference_fail"], 1)
        self.assertEqual(evidence["compile_ok_model_count"], 1)

    def test_ane_cursor_window_excludes_old_events_and_new_appends(self):
        old_bytes = ("\n".join(VALID_ANE_LINES) + "\n").encode()
        appended = b"[x1e-aned] waiting for X1ECdspNpu service...\n"
        raw = old_bytes + appended
        cursor = {
            "inode": 7,
            "offset": len(old_bytes),
            "boot_epoch": 100,
            "captured_epoch": 150,
            "prefix_sha256": hashlib.sha256(old_bytes).hexdigest(),
        }
        lines, verified, reason = vod.select_ane_window_lines(
            raw, cursor, current_boot_epoch=100, current_inode=7
        )
        self.assertTrue(verified)
        self.assertEqual(lines, ["[x1e-aned] waiting for X1ECdspNpu service..."])
        evidence = vod.evaluate_ane_evidence(
            lines, window_verified=True, window_reason=reason,
            boot_epoch=100, log_mtime=200, now_epoch=200, window_seconds=60,
            cursor_captured_epoch=150,
        )
        base = self._base(logs={"/var/log/x1e-aned.log": {"present": True, "evidence": evidence}})
        status, _detail = vod.status_for_item("LOG-08", base, {"ane": 0}, {"ane": 0}, True, True)
        self.assertEqual(status, "PARTIAL")
        for bad_cursor in (
            None,
            {**cursor, "boot_epoch": 50},
            {**cursor, "inode": 8},
            {**cursor, "offset": len(raw) + 1},
            {**cursor, "prefix_sha256": None},
            {**cursor, "prefix_sha256": "0" * 64},
        ):
            lines_bad, verified_bad, _ = vod.select_ane_window_lines(
                raw, bad_cursor, current_boot_epoch=100, current_inode=7
            )
            self.assertFalse(verified_bad)
            self.assertEqual(lines_bad, [])
        new_bytes = ("\n".join(VALID_ANE_LINES) + "\n").encode()
        raw2 = old_bytes + new_bytes
        lines2, verified2, reason2 = vod.select_ane_window_lines(
            raw2, cursor, current_boot_epoch=100, current_inode=7
        )
        self.assertTrue(verified2)
        self.assertEqual(len(lines2), len(VALID_ANE_LINES))
        evidence2 = vod.evaluate_ane_evidence(
            lines2, window_verified=True, window_reason=reason2,
            boot_epoch=100, log_mtime=200, now_epoch=200, window_seconds=60,
            cursor_captured_epoch=150,
        )
        self.assertTrue(evidence2["proven"])

    def test_ane_cursor_outside_window_and_negative_cache_stay_partial(self):
        # Successful events after a cursor captured outside the current
        # acceptance window must not PASS hours later.
        stale = vod.evaluate_ane_evidence(
            VALID_ANE_LINES, window_verified=True,
            boot_epoch=100, log_mtime=300, now_epoch=300, window_seconds=60,
            cursor_captured_epoch=150,
        )
        self.assertFalse(stale["proven"])
        self.assertFalse(stale["cursor_within_window"])
        self.assertIn("outside current acceptance window", stale["reason"])
        # Missing/invalid cursor capture time, future cursor, or log mtime
        # before the cursor cannot prove current-window evidence.
        for kwargs in (
            {"cursor_captured_epoch": None},
            {"cursor_captured_epoch": 310},
            {"cursor_captured_epoch": 150, "log_mtime": 140},
            {"window_seconds": None},
        ):
            params = dict(
                window_verified=True,
                boot_epoch=100,
                log_mtime=200,
                now_epoch=300,
                window_seconds=60,
                cursor_captured_epoch=150,
            )
            params.update(kwargs)
            ev = vod.evaluate_ane_evidence(VALID_ANE_LINES, **params)
            self.assertFalse(ev["proven"])
        # Real negative-cache reject log formats after a successful sequence
        # must poison the result, not hide behind the successes.
        for rejected, fail_key in (
            ("[x1e-aned] compileModel rejected by negative cache (fp=1): bad", "compile_fail"),
            ("[x1e-aned] loadModel rejected by negative cache (fp=2): bad", "load_fail"),
        ):
            status, detail = self._log08(VALID_ANE_LINES + [rejected])
            self.assertEqual(status, "PARTIAL")
            self.assertIn("negative_cache_fail=1", detail)
            ev = self._logs(VALID_ANE_LINES + [rejected])["/var/log/x1e-aned.log"]["evidence"]
            self.assertFalse(ev["proven"])
            self.assertEqual(ev["negative_cache_fail"], 1)
            self.assertEqual(ev[fail_key], 1)
            self.assertEqual(ev["associated_inference_count"], 1)
        # Exact window start boundary is accepted; the smallest amount before
        # the requested window and any future cursor are rejected.
        boundary_ok = vod.evaluate_ane_evidence(
            VALID_ANE_LINES, window_verified=True,
            boot_epoch=100, log_mtime=150, now_epoch=200, window_seconds=60,
            cursor_captured_epoch=140.0,
        )
        self.assertTrue(boundary_ok["cursor_within_window"])
        self.assertTrue(boundary_ok["proven"])
        boundary_bad = vod.evaluate_ane_evidence(
            VALID_ANE_LINES, window_verified=True,
            boot_epoch=100, log_mtime=150, now_epoch=200, window_seconds=60,
            cursor_captured_epoch=139.999,
        )
        self.assertFalse(boundary_bad["cursor_within_window"])
        self.assertFalse(boundary_bad["proven"])
        future_bad = vod.evaluate_ane_evidence(
            VALID_ANE_LINES, window_verified=True,
            boot_epoch=100, log_mtime=150, now_epoch=200, window_seconds=60,
            cursor_captured_epoch=200.001,
        )
        self.assertFalse(future_bad["cursor_within_window"])
        self.assertFalse(future_bad["proven"])
        # Valid cursor inside the window still proves a clean sequence.
        ok_ev = self._logs(VALID_ANE_LINES, now=200, cursor=150)["/var/log/x1e-aned.log"]["evidence"]
        self.assertTrue(ok_ev["proven"])

    def test_ane_log_rotation_between_fstat_and_read_stays_partial(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            path = tmp / "x1e-aned.log"
            old_bytes = b"[x1e-aned] waiting for X1ECdspNpu service...\n"
            path.write_bytes(old_bytes)
            os.utime(path, (150, 150))
            old_stat = os.stat(path)
            cursor = vod.ane_log_cursor(str(path), boot_epoch=100, now_epoch=150)
            self.assertEqual(cursor["offset"], len(old_bytes))
            rotated = []

            def rotate_between_fstat_and_read():
                new_path = tmp / "new-aned.log"
                new_path.write_bytes(("\n".join(VALID_ANE_LINES) + "\n").encode())
                os.utime(new_path, (150, 150))
                os.replace(new_path, path)
                rotated.append(True)

            logs = vod.ane_log_counts(
                boot_epoch=100,
                now_epoch=200,
                window_seconds=60,
                baseline_cursor=cursor,
                aned_path=str(path),
                npud_path=str(tmp / "missing-npud.log"),
                after_stat=rotate_between_fstat_and_read,
            )
            self.assertEqual(rotated, [True])
            self.assertNotEqual(os.stat(path).st_ino, old_stat.st_ino)
            entry = logs[str(path)]
            self.assertTrue(entry["present"])
            # Metadata and bytes must both belong to the original fd/inode.
            self.assertEqual(entry["inode"], old_stat.st_ino)
            self.assertEqual(entry["mtime_epoch"], old_stat.st_mtime)
            # Path unlink/rename changes old inode ctime; the single-fd read
            # must still contain ONLY old-file content, never rotated success.
            self.assertFalse(entry["snapshot_stable"])
            self.assertEqual(entry["counts"]["compile ok events"], 0)
            self.assertEqual(entry["counts"]["inference ok events"], 0)
            self.assertFalse(entry["evidence"]["fresh"])
            self.assertFalse(entry["evidence"]["proven"])
            self.assertEqual(entry["evidence"]["associated_inference_count"], 0)
            self.assertIn("changed/truncated during read", entry["evidence"]["reason"])
            # Map under the canonical key so status_for_item actually consumes
            # this evidence rather than hitting a missing-log fallback.
            canonical_logs = {"/var/log/x1e-aned.log": entry}
            base = {
                "sysctls": {},
                "launchd": {
                    "states": {
                        "com.x1e.aned": {"loaded": True, "state": "running"},
                        "com.x1e.npud": {"loaded": True, "state": "running"},
                        "com.apple.aned": {"loaded": False},
                    },
                    "overrides": {},
                    "owned_labels": [],
                    "state_file_present": False,
                    "state_file_parsed": False,
                },
                "ane_logs": canonical_logs,
            }
            status, detail = vod.status_for_item(
                "LOG-08", base, {"ane": 0}, {"ane": 0}, True, False
            )
            self.assertEqual(status, "PARTIAL")
            self.assertIn("fresh=False", detail)
            self.assertIn("associated=0", detail)

    def test_ane_log_copy_truncate_same_inode_stays_partial(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            path = tmp / "x1e-aned.log"
            old_bytes = b"old-prefix-line\n"
            path.write_bytes(old_bytes)
            os.utime(path, (150, 150))
            old_stat = os.stat(path)
            cursor = vod.ane_log_cursor(str(path), boot_epoch=100, now_epoch=150)
            self.assertIsNotNone(cursor.get("prefix_sha256"))
            # Copy-truncate rotation: same inode, longer new content containing
            # a full successful sequence after the old cursor offset.
            new_bytes = b"Z" * len(old_bytes) + ("\n".join(VALID_ANE_LINES) + "\n").encode()
            with open(path, "r+b") as handle:
                handle.truncate(0)
                handle.seek(0)
                handle.write(new_bytes)
            os.utime(path, (150, 150))
            self.assertEqual(os.stat(path).st_ino, old_stat.st_ino)
            logs = vod.ane_log_counts(
                boot_epoch=100,
                now_epoch=200,
                window_seconds=60,
                baseline_cursor=cursor,
                aned_path=str(path),
                npud_path=str(tmp / "missing-npud.log"),
            )
            entry = logs[str(path)]
            self.assertTrue(entry["present"])
            self.assertTrue(entry["snapshot_stable"])
            self.assertFalse(entry["evidence"]["window_verified"])
            self.assertFalse(entry["evidence"]["proven"])
            self.assertIn("prefix changed", entry["evidence"]["reason"])
            base = {
                "sysctls": {},
                "launchd": {
                    "states": {
                        "com.x1e.aned": {"loaded": True, "state": "running"},
                        "com.x1e.npud": {"loaded": True, "state": "running"},
                        "com.apple.aned": {"loaded": False},
                    },
                    "overrides": {},
                    "owned_labels": [],
                    "state_file_present": False,
                    "state_file_parsed": False,
                },
                "ane_logs": {"/var/log/x1e-aned.log": entry},
            }
            status, detail = vod.status_for_item(
                "LOG-08", base, {"ane": 0}, {"ane": 0}, True, False
            )
            self.assertEqual(status, "PARTIAL")
            self.assertIn("prefix changed", detail)

            # Also cover copy-truncate rewrite BETWEEN fstat and read on the
            # same inode: pre/post stat mismatch must reject the snapshot.
            path.write_bytes(old_bytes)
            os.utime(path, (150, 150))
            cursor2 = vod.ane_log_cursor(str(path), boot_epoch=100, now_epoch=150)

            def truncate_rewrite_after_stat():
                with open(path, "r+b") as handle:
                    handle.truncate(0)
                    handle.seek(0)
                    handle.write(new_bytes)
                os.utime(path, (150, 150))

            logs2 = vod.ane_log_counts(
                boot_epoch=100,
                now_epoch=200,
                window_seconds=60,
                baseline_cursor=cursor2,
                aned_path=str(path),
                npud_path=str(tmp / "missing-npud.log"),
                after_stat=truncate_rewrite_after_stat,
            )
            entry2 = logs2[str(path)]
            self.assertFalse(entry2["snapshot_stable"])
            self.assertFalse(entry2["evidence"]["window_verified"])
            self.assertFalse(entry2["evidence"]["proven"])
            self.assertIn("changed/truncated during read", entry2["evidence"]["reason"])
            base2 = dict(base)
            base2["ane_logs"] = {"/var/log/x1e-aned.log": entry2}
            status2, detail2 = vod.status_for_item(
                "LOG-08", base2, {"ane": 0}, {"ane": 0}, True, False
            )
            self.assertEqual(status2, "PARTIAL")
            self.assertIn("associated=0", detail2)

    def test_ane_output_is_aggregate_only(self):
        evidence = vod.evaluate_ane_evidence(
            VALID_ANE_LINES, window_verified=True,
            boot_epoch=100, log_mtime=150, now_epoch=200, window_seconds=60,
            cursor_captured_epoch=150,
        )
        blob = json.dumps(evidence, sort_keys=True)
        for forbidden in ("abcdef1234567890", "0x100", "/model.mil", "hash=", "handle="):
            self.assertNotIn(forbidden, blob)
        self.assertEqual(evidence["compile_ok_model_count"], 1)
        self.assertEqual(evidence["loaded_handle_count"], 1)
        self.assertEqual(evidence["associated_inference_count"], 1)
        logs = {"/var/log/x1e-aned.log": {"present": True, "evidence": evidence}}
        base = self._base(logs=logs)
        status, detail = vod.status_for_item("LOG-08", base, {"ane": 0}, {"ane": 0}, True, False)
        self.assertEqual(status, "PASS")
        for forbidden in ("abcdef1234567890", "0x100", "/model.mil"):
            self.assertNotIn(forbidden, detail)
        full_blob = json.dumps({"base": base, "detail": detail}, sort_keys=True)
        for forbidden in ("abcdef1234567890", "0x100", "/model.mil"):
            self.assertNotIn(forbidden, full_blob)

    def test_log_window_hits_do_not_hide_new_errors(self):
        current = {"gpu_zero_client": 1, "work_interval": 0}
        baseline = {"gpu_zero_client": 5, "work_interval": 9}
        hits = vod.log_window_hits(current, baseline)
        self.assertEqual(hits, {"gpu_zero_client": 1, "work_interval": 0})
        base = self._base()
        status, detail = vod.status_for_item("LOG-01", base, current, hits, True, True)
        self.assertEqual(status, "FAIL")
        self.assertIn("window hits=1", detail)
        hits_zero = vod.log_window_hits({"gpu_zero_client": 0}, {"gpu_zero_client": 5})
        self.assertEqual(hits_zero, {"gpu_zero_client": 0})


class VerifyOnDevicePrivacyTests(unittest.TestCase):
    def test_bootargs_summary_redacts_unlisted_tokens(self):
        raw = (
            "x1e-wifi-aj=2 x1e-sleep=1 x1e-camera=13 x1e-secret=topsecretvalue "
            "serial=ABC12345 debug=private"
        )
        summary = vod.summarize_bootargs(raw)
        blob = json.dumps(summary, sort_keys=True)
        self.assertNotIn("topsecretvalue", blob)
        self.assertNotIn("ABC12345", blob)
        self.assertNotIn("x1e-secret", blob)
        self.assertNotIn("x1e_tokens", summary)
        self.assertEqual(summary["x1e_wifi_aj"], "2")
        self.assertEqual(summary["x1e_token_count"], 4)
        self.assertEqual(summary["x1e_safe"], {"x1e-sleep": "1", "x1e-wifi-aj": "2"})
        self.assertNotIn("13", summary["x1e_safe"].values())

    def test_uname_summary_omits_nodename(self):
        calls = []

        def runner(cmd):
            calls.append(cmd)
            if cmd[-1] == "-s":
                return 0, "Darwin", ""
            if cmd[-1] == "-r":
                return 0, "27.3.0", ""
            if cmd[-1] == "-m":
                return 0, "arm64", ""
            return 0, "private-hostname.local", ""

        summary = vod.uname_summary(runner)
        self.assertEqual(summary, {"sysname": "Darwin", "release": "27.3.0", "machine": "arm64"})
        self.assertNotIn("private-hostname.local", json.dumps(summary))
        for call in calls:
            self.assertNotIn("-a", call)
            self.assertNotIn("-n", call)


class TrustcacheExecutableMappingTests(unittest.TestCase):
    def _runner(self, mapping, *, identifier=True, plist=True, verify_ok=True):
        def runner(args):
            if "--verify" in args:
                return (0, "valid") if verify_ok else (1, "invalid signature")
            arch = args[args.index("--arch") + 1]
            if arch not in mapping:
                return 1, "unsupported arch"
            return 0, codesign_output(mapping[arch], identifier=identifier, plist=plist)

        return runner

    def test_mapping_matches_real_bundle_cdhashes_and_rejects_mismatch(self):
        data = synthetic_trustcache()
        expected = sorted(CUSTOM_TRUSTCACHE_CDHASHES)
        mapping = {"arm64e": expected[0], "arm64e.x1": expected[1]}
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "MenuBarAgent.app"
            bundle.mkdir()
            result = verify_trustcache_executable_mapping(
                data, bundle, codesign_runner=self._runner(mapping)
            )
            self.assertTrue(result["matched"])
            self.assertEqual(result["bundle_cdhashes"], expected)
            wrong = {"arm64e": "0" * 40, "arm64e.x1": expected[1]}
            with self.assertRaises(Phase2Error):
                verify_trustcache_executable_mapping(data, bundle, codesign_runner=self._runner(wrong))
            with self.assertRaises(Phase2Error):
                verify_trustcache_executable_mapping(
                    data, bundle, codesign_runner=self._runner(mapping, plist=False)
                )
            with self.assertRaises(Phase2Error):
                verify_trustcache_executable_mapping(
                    data, bundle, codesign_runner=self._runner(mapping, identifier=False)
                )
            with self.assertRaises(Phase2Error):
                verify_trustcache_executable_mapping(
                    data, bundle, codesign_runner=self._runner(mapping, verify_ok=False)
                )

    def test_signature_integrity_rejects_tampered_signed_binary(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "MenuBarAgent.app"
            bundle.mkdir()
            with self.assertRaises(Phase2Error):
                verify_bundle_signature_integrity(
                    bundle,
                    codesign_runner=lambda args: (1, "code page modified"),
                )
        stock = Path("/System/Library/CoreServices/MenuBarAgent.app")
        if sys.platform != "darwin" or not stock.is_dir() or shutil.which("codesign") is None:
            self.skipTest("requires macOS with codesign and stock MenuBarAgent.app")
        with tempfile.TemporaryDirectory() as td:
            app = Path(td) / "MenuBarAgent.app"
            subprocess.run(["/bin/cp", "-R", str(stock), str(app)], check=True)
            binary = app / "Contents/MacOS/MenuBarAgent"
            subprocess.run(
                [
                    "/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
                    "--preserve-metadata=identifier,entitlements",
                    "--generate-entitlement-der", "--digest-algorithm=sha256", str(app),
                ],
                check=True,
                capture_output=True,
            )
            verify_bundle_signature_integrity(app)
            raw = bytearray(binary.read_bytes())
            # Mutate a byte inside the signed Mach-O code page while keeping signature structures.
            raw[0x20000] ^= 0x01
            binary.write_bytes(bytes(raw))
            with self.assertRaises(Phase2Error):
                verify_bundle_signature_integrity(app)

    def test_json_runner_marks_skips_not_passed(self):
        class SkipFixture(unittest.TestCase):
            def test_skip(self):
                self.skipTest("environment prerequisite absent")

        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SkipFixture)
        result = JsonTestResult()
        suite.run(result)
        self.assertEqual(len(result.records), 1)
        self.assertEqual(result.records[0]["status"], "skipped")
        self.assertIn("environment prerequisite absent", result.records[0]["detail"])

    def test_gate_blocks_without_app_and_passes_with_app(self):
        with tempfile.TemporaryDirectory() as td:
            packet = Path(td) / "packet"
            _write_under(packet, "package/kernel/kc-x1e.macho.trustcache", synthetic_trustcache())
            gate = vp.check_trustcache_mapping(packet, None)
            self.assertEqual(gate["status"], "BLOCKED")
            app = Path(td) / "MenuBarAgent.app"
            app.mkdir()
            expected = sorted(CUSTOM_TRUSTCACHE_CDHASHES)
            mapping = {"arm64e": expected[0], "arm64e.x1": expected[1]}
            gate = vp.check_trustcache_mapping(packet, str(app), codesign_runner=self._runner(mapping))
            self.assertEqual(gate["status"], "PASS", gate)


class EfiBoot0001Tests(unittest.TestCase):
    def test_valid_boot0001_path_and_partition(self):
        raw = build_boot0001("UniXNU", "\\EFI\\UniXNU\\UniXNU.efi")
        load = parse_efi_load_option(raw)
        self.assertEqual(load["description"], "UniXNU")
        nodes = parse_efi_device_path(load["device_path"])
        self.assertEqual(nodes[-1]["type"], 0x7F)
        result = verify_boot0001(raw, TEST_PARTITION_INFO)
        self.assertEqual(result["partition_number"], 1)
        self.assertEqual(result["partition_uuid"], TEST_PARTITION_UUID)
        self.assertEqual(result["file_path"], "\\EFI\\UniXNU\\UniXNU.efi")
        # slash-normalized path accepted
        self.assertIn("file_path", verify_boot0001(
            build_boot0001("UniXNU", "/EFI/UniXNU/UniXNU.efi"), TEST_PARTITION_INFO
        ))

    def test_misleading_description_and_wrong_partition_rejected(self):
        misleading = build_boot0001(
            "\\EFI\\UniXNU\\UniXNU.efi",
            "\\EFI\\Microsoft\\Boot\\bootmgfw.efi",
        )
        with self.assertRaises(Phase2Error):
            verify_boot0001(misleading, TEST_PARTITION_INFO)
        wrong_number = build_boot0001(
            "UniXNU", "\\EFI\\UniXNU\\UniXNU.efi", partition_number=2
        )
        with self.assertRaises(Phase2Error):
            verify_boot0001(wrong_number, TEST_PARTITION_INFO)
        wrong_uuid = build_boot0001(
            "UniXNU", "\\EFI\\UniXNU\\UniXNU.efi",
            partition_uuid="99999999-8888-7777-6666-555555555555",
        )
        with self.assertRaises(Phase2Error):
            verify_boot0001(wrong_uuid, TEST_PARTITION_INFO)
        with self.assertRaises(Phase2Error):
            verify_boot0001(
                build_boot0001("UniXNU", "\\EFI\\UniXNU\\UniXNU.efi", format_byte=1),
                TEST_PARTITION_INFO,
            )
        with self.assertRaises(Phase2Error):
            verify_boot0001(
                build_boot0001("UniXNU", "\\EFI\\UniXNU\\UniXNU.efi", signature_type=1),
                TEST_PARTITION_INFO,
            )
        with self.assertRaises(Phase2Error):
            verify_boot0001(
                build_boot0001("UniXNU", "\\EFI\\UniXNU\\UniXNU.efi", end_node=False),
                TEST_PARTITION_INFO,
            )
        with self.assertRaises(Phase2Error):
            verify_boot0001(
                build_boot0001("UniXNU", "\\EFI\\UniXNU\\UniXNU.efi", extra_file_path_node=True),
                TEST_PARTITION_INFO,
            )
        self.assertEqual(efi_guid_canonical(uuid.UUID(TEST_PARTITION_UUID).bytes_le), TEST_PARTITION_UUID)

    def test_installer_rejects_misleading_boot0001_fixture(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = PacketFixture(tmp)
            plan = fx.load()
            raw = build_boot0001(
                "\\EFI\\UniXNU\\UniXNU.efi",
                "\\EFI\\Microsoft\\Boot\\bootmgfw.efi",
            )
            host = FakeHost(
                esp_mnt=fx.esp,
                raw_boot0001=raw,
                partition_info=TEST_PARTITION_INFO,
            )
            with self.assertRaises(Phase2Error):
                run_install(
                    host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), backup_dir=str(tmp / "bk-boot"),
                    apply=False, set_bootnext=False,
                )
            self.assertEqual(host.esp_writes, [])
            self.assertEqual(host.bootnext_writes, 0)


class SealedGateProvenanceTests(unittest.TestCase):
    def _manual_attestations(self):
        return {
            "verification_kind": "MANUAL_STAGE_B_REQUIRED",
            "status": "UNVERIFIED_HUMAN_CONFIRMATION_REQUIRED",
            "human_confirmation_required": True,
            "claims": {
                name: {
                    "verification_kind": "MANUAL_STAGE_B_REQUIRED",
                    "status": "UNVERIFIED_HUMAN_CONFIRMATION_REQUIRED",
                    "human_confirmation_required": True,
                    "automated_pass": False,
                    "worker_observation": "worker recorded observation only; not independently verified",
                    "human_action": "human reviewer must confirm before deployment authorization",
                }
                for name in vp.MANUAL_ATTESTATION_CLAIMS
            },
        }

    def _valid_gates(self):
        records = [
            {
                "id": gate_id,
                "expected": "pass",
                "observed": "pass",
                "status": "PASS",
                "required_for_release": True,
                "verification_kind": "AUTOMATED",
                "evidence": f"evidence/{gate_id}.json",
                "evidence_sha256": "a" * 64,
            }
            for gate_id in vp.REQUIRED_MANDATORY_GATES
        ]
        records.append(
            {
                "id": "manual-build-provenance",
                "expected": "human confirms build provenance claims",
                "observed": "UNVERIFIED_HUMAN_CONFIRMATION_REQUIRED",
                "status": "BLOCKED",
                "required_for_release": False,
                "verification_kind": "MANUAL_STAGE_B_REQUIRED",
                "human_confirmation_required": True,
                "evidence": "evidence/manual-build-provenance.json",
                "evidence_sha256": "b" * 64,
            }
        )
        records.append(
            {
                "id": "V3-first-boot",
                "expected": "not run",
                "observed": "BLOCKED: human Stage B required",
                "status": "BLOCKED",
                "required_for_release": False,
                "runtime_stage": "V3",
                "verification_kind": "MANUAL_STAGE_B_REQUIRED",
                "evidence": "Stage B only; worker does not access device",
            }
        )
        return records

    def test_gate_records_require_mandatory_unique_bool_and_no_runtime_pass(self):
        records = self._valid_gates()
        self.assertEqual(vp.validate_gate_records(records), [])
        missing = [r for r in records if r["id"] != "v2-artifacts"]
        self.assertTrue(any("missing mandatory gate v2-artifacts" in e for e in vp.validate_gate_records(missing)))
        duplicate = records + [dict(records[0])]
        self.assertTrue(any("duplicate gate id" in e for e in vp.validate_gate_records(duplicate)))
        wrong_type = json.loads(json.dumps(records))
        wrong_type[0]["required_for_release"] = "true"
        self.assertTrue(any("must be boolean" in e for e in vp.validate_gate_records(wrong_type)))
        failed = json.loads(json.dumps(records))
        failed[0]["status"] = "FAIL"
        self.assertTrue(any("status=FAIL" in e for e in vp.validate_gate_records(failed)))
        runtime_pass = json.loads(json.dumps(records))
        runtime_pass[-1]["status"] = "PASS"
        self.assertTrue(any("must not be PASS" in e for e in vp.validate_gate_records(runtime_pass)))
        runtime_req = json.loads(json.dumps(records))
        runtime_req[-1]["required_for_release"] = True
        self.assertTrue(any("must not be required_for_release" in e for e in vp.validate_gate_records(runtime_req)))
        no_kind = json.loads(json.dumps(records))
        no_kind[0].pop("verification_kind")
        self.assertTrue(any("verification_kind" in e for e in vp.validate_gate_records(no_kind)))
        bad_evidence = json.loads(json.dumps(records))
        bad_evidence[0]["evidence"] = "outside/x.json"
        self.assertTrue(any("under evidence/" in e for e in vp.validate_gate_records(bad_evidence)))
        bad_sha = json.loads(json.dumps(records))
        bad_sha[0]["evidence_sha256"] = "xyz"
        self.assertTrue(any("evidence_sha256" in e for e in vp.validate_gate_records(bad_sha)))
        no_manual = [r for r in records if r["id"] != "manual-build-provenance"]
        self.assertTrue(any("missing manual gate manual-build-provenance" in e for e in vp.validate_gate_records(no_manual)))
        manual_pass = json.loads(json.dumps(records))
        next(r for r in manual_pass if r["id"] == "manual-build-provenance")["status"] = "PASS"
        self.assertTrue(any("manual gate status must be BLOCKED" in e for e in vp.validate_gate_records(manual_pass)))
        manual_req = json.loads(json.dumps(records))
        next(r for r in manual_req if r["id"] == "manual-build-provenance")["required_for_release"] = True
        self.assertTrue(any("manual gate must be required_for_release=false" in e for e in vp.validate_gate_records(manual_req)))

    def _write_valid_gates(self, packet: Path) -> list[dict[str, Any]]:
        records = self._valid_gates()
        for record in records:
            rel = record.get("evidence")
            if not isinstance(rel, str) or not rel.startswith("evidence/"):
                continue
            _write_under(packet, rel, ("evidence-" + record["id"]).encode())
            record["evidence_sha256"] = sha256_file(packet / rel)
        _write_under(packet, "gates.json", json.dumps(records).encode())
        return records

    def test_check_gates_packet_positive_and_negative(self):
        with tempfile.TemporaryDirectory() as td:
            packet = Path(td) / "packet"
            records = self._write_valid_gates(packet)
            self.assertEqual(vp.check_gates(packet)["status"], "PASS")
            # tamper an evidence file -> digest mismatch must fail
            _write_under(packet, records[0]["evidence"], b"tampered")
            self.assertEqual(vp.check_gates(packet)["status"], "FAIL")
            records = self._write_valid_gates(packet)
            missing = [r for r in records if r["id"] != "negative-fixtures"]
            _write_under(packet, "gates.json", json.dumps(missing).encode())
            self.assertEqual(vp.check_gates(packet)["status"], "FAIL")

    def test_preflight_script_real_output_and_branch_integration(self):
        script = HERE / "preflight-v2-inputs.sh"
        self.assertTrue(script.is_file(), "reviewed preflight-v2-inputs.sh must be bundled with P2-00 tooling")

        def write_file(path: Path, data: bytes = b"x") -> None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = tmp / "Snapdragon-Hackintosh"
            dvm = tmp / "dvm"
            linux = tmp / "linux-7.3.8"
            fw = tmp / "firmware"
            fakebin = tmp / "fakebin"
            fakebin.mkdir()
            (fakebin / "sha256sum").write_text(
                "#!/usr/bin/env python3\n"
                "import hashlib, os, sys\n"
                "SPECIAL = {\n"
                "  'kc-26C62-vma2.bin': '96d4d0ca6f528aebf92d6ed4cd6c0abce454d044f85d0c89cb117187ff771c3c',\n"
                "  'x1e-usb4-uc.bin': 'cd4f5929b51f2dbb0b583693ff8d024521c87f0d2e45c7adc142fed976650b99',\n"
                "  'ov02c10.c': 'dad178adde33b0c5f5e179830187e2a42bddb7fa40686ce1a7b906caf14346d3',\n"
                "  'camss-csiphy-3ph-1-0.c': '7b1fc8f45d02bd861455ab90ca509e3a688e1714290121e6f7319c8a10091d71',\n"
                "  'kc-x1e.macho.trustcache': 'e005bbf6e4fe079e357487b28767e1aec0c6384d075c0e51e40a98f2f99d9d25',\n"
                "}\n"
                "for path in sys.argv[1:]:\n"
                "    name = os.path.basename(path)\n"
                "    digest = SPECIAL.get(name)\n"
                "    if digest is None:\n"
                "        h = hashlib.sha256()\n"
                "        with open(path, 'rb') as fh:\n"
                "            for chunk in iter(lambda: fh.read(1 << 20), b''):\n"
                "                h.update(chunk)\n"
                "        digest = h.hexdigest()\n"
                "    print(f'{digest}  {path}')\n",
                encoding="utf-8",
            )
            (fakebin / "ip").write_text(
                "#!/bin/sh\n"
                "case \"$*\" in\n"
                "  \"-4 route show table all\")\n"
                "    echo 'local 127.0.0.0/8 dev lo table local proto kernel scope host src 127.0.0.1'\n"
                "    echo 'local 127.0.0.1 dev lo table local proto kernel scope host src 127.0.0.1'\n"
                "    echo 'broadcast 127.255.255.255 dev lo table local proto kernel scope link src 127.0.0.1'\n"
                "    echo 'broadcast 127.0.0.0 dev lo table local proto kernel scope link src 127.0.0.1'\n"
                "    if [ -n \"${FAKE_IP_TABLE_ROUTE:-}\" ]; then printf '%s\\n' \"$FAKE_IP_TABLE_ROUTE\"; fi ;;\n"
                "  \"-6 route show table all\")\n"
                "    echo 'local ::1 dev lo table local proto kernel metric 0 pref medium'\n"
                "    echo 'local fe80::/10 dev lo table local proto kernel metric 0 pref medium'\n"
                "    echo 'ff00::/8 dev lo table local metric 256 pref medium' ;;\n"
                "  \"-o link show up\")\n"
                "    echo '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN' ;;\n"
                "  \"-o addr show\")\n"
                "    echo '1: lo    inet 127.0.0.1/8 scope host lo' ;;\n"
                "  *)\n"
                "    exit 1 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            (fakebin / "git").write_text(
                "#!/bin/sh\n"
                "if [ \"${1:-}\" = \"-C\" ]; then dir=\"$2\"; shift 2; fi\n"
                "case \"$*\" in\n"
                "  \"rev-parse HEAD\") cat \"$dir/.fake-head\" 2>/dev/null || true ;;\n"
                "  \"rev-parse --short HEAD\") cat \"$dir/.fake-head-short\" 2>/dev/null || true ;;\n"
                "  \"status --porcelain\")\n"
                "    if [ -e \"$dir/.phase2-build-attempted\" ]; then echo '?? .phase2-build-attempted'; fi ;;\n"
                "  *) exit 1 ;;\n"
                "esac\n"
                "exit 0\n",
                encoding="utf-8",
            )
            for tool in ("sha256sum", "git", "ip"):
                (fakebin / tool).chmod(0o755)

            # Complete synthetic VM input tree for the real script.
            keys = [
                "X1E_SERIAL", "X1E_MLB", "X1E_ECID", "X1E_MAC_PREFIX", "X1E_ROOT_UUID",
                "X1E_BOOT_UUID", "X1E_APFS_CONTAINER_UUID", "X1E_NVME_SAFE_FIRST",
                "X1E_NVME_SAFE_LAST", "X1E_NVME_LOG_RING_LBA",
            ]
            write_file(root / "config/machine.env", ("\n".join(f"{k}=dummy" for k in keys) + "\n").encode())
            write_file(root / "build/26C62/kc-26C62-vma2.bin")
            write_file(root / "build/xnu-x1e/26C62/efi/kc-x1e.macho.trustcache")
            write_file(root / "build/usb4/x1e-usb4-uc.bin")
            write_file(root / "build/IONetworkingFamily-188/IOEthernetController.h")
            ref_dir = root / "refs/lenzhang_UniXNU-xiaomipad8pro"
            write_file(ref_dir / "tooling/k27/xhci-abi.py")
            write_file(ref_dir / "data/usb-xhci/abi-26C5035r-mac17j.json")
            write_file(ref_dir / ".git/HEAD", b"ref: refs/heads/main\n")
            write_file(ref_dir / ".fake-head", b"223b22cc92e5acff648c715b906cb41df5c450a1\n")
            write_file(root / "build/ath12k/src/.ref-revision", b"61c3fac122ccfdc54c4adc70eae93c545918928c\n")
            (root / "build/ath12k/src/deps/linux").mkdir(parents=True)
            (root / "build/ath12k/src/deps/freebsd").mkdir(parents=True)
            write_file(root / "build/ath12k/src/deps/wpa_supplicant-2.12/wpa_supplicant/wpa_supplicant.c")
            write_file(root / "build/ath12k/src/out/source-identity.json")
            for idx in range(128):
                write_file(root / f"build/ath12k/obj/dummy-{idx:03d}.o")
            (root / ".git").mkdir()
            write_file(root / ".fake-head-short", b"e563c15\n")

            write_file(dvm / "out/k27/xnu/osfmk/kern/task.c")
            write_file(dvm / "out/k27/xnu/.git/HEAD", b"ref: refs/heads/main\n")
            write_file(dvm / "out/k27/xnu/.fake-head-short", b"2681bf7\n")
            write_file(dvm / "out/x12377/un/build/platform-12377-arm64e/ArmCpu/ArmCpu.cpp")
            write_file(dvm / "out/x12377/un/build/platform-12377-arm64e/ArmDTPlatform/ArmDTPlatform.cpp")
            write_file(dvm / "out/x12377/fakeroot/usr/local/lib/kernel-arm64e/libfirehose_kernel.a")
            write_file(dvm / "out/x12377/gunyah-linux.mk")
            (dvm / "k27/iig").mkdir(parents=True)
            (dvm / "out/x12377/kdk").mkdir(parents=True)
            write_file(dvm / "toolchains/linux/bin/linux-toolchain.json")
            write_file(dvm / "toolchains/linux/bin26/linux-toolchain.json")
            (dvm / "toolchains/linux/appleclang/apple-tools").mkdir(parents=True)
            write_file(dvm / "toolchains/sdks/MacOSX26.1.sdk/SDKSettings.json")
            write_file(dvm / "toolchains/sdks/ios-sdks/iPhoneOS26.5.sdk/SDKSettings.json")
            write_file(dvm / "out/kc/kc27.bin")

            write_file(linux / "drivers/media/i2c/ov02c10.c")
            write_file(linux / "drivers/media/platform/qcom/camss/camss-csiphy-3ph-1-0.c")
            write_file(linux / "Makefile", b"VERSION = 7\nPATCHLEVEL = 3\nSUBLEVEL = 8\n")

            for rel in (
                "ath12k/WCN7850/hw2.0/amss.bin",
                "ath12k/WCN7850/hw2.0/m3.bin",
                "ath12k/WCN7850/hw2.0/board-2.bin",
                "qca/hmtbtfw20.tlv",
                "qcom/x1e80100/LENOVO/83ED/qcdxkmsuc8380.mbn",
                "qcom/gen70500_gmu.bin",
                "qcom/gen70500_sqe.fw",
            ):
                write_file(fw / rel)

            def run_script():
                env = dict(os.environ)
                env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
                env["DVM_DIR"] = str(dvm)
                env["X1E_CAMERA_LINUX"] = str(linux)
                env["MACOS_SDK"] = str(dvm / "toolchains/sdks/MacOSX26.1.sdk")
                env["FIRMWARE_ROOT"] = str(fw)
                return subprocess.run(
                    ["/bin/bash", str(script), str(root)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )

            def counts(stdout: str):
                lines = stdout.splitlines()
                passed = sum(1 for line in lines if line.startswith("PASS     "))
                blocked = sum(1 for line in lines if line.startswith("BLOCKED  "))
                results = [line for line in lines if line.startswith("RESULT:")]
                return lines, passed, blocked, (results[-1] if results else "")

            success = run_script()
            self.assertEqual(success.returncode, 0, success.stdout + success.stderr)
            lines, passed, blocked, result_line = counts(success.stdout)
            self.assertEqual((passed, blocked), (40, 0))
            self.assertEqual(result_line, "RESULT: 40 passed, 0 blocked")
            self.assertIn("PASS     DVM out/k27/xnu baseline tree (2681bf7)", lines)

            # Feed the REAL script output (with temp paths sanitized) into the
            # verifier section parser; any script/table mismatch fails here.
            source_commit = "e563c15" + "a" * 33
            artifacts = {
                "package/kernel/kc-x1e.macho": {"sha256": "a" * 64},
                "package/kernel/kc-x1e.macho.adt": {"sha256": "b" * 64},
                "package/kernel/kc-x1e.macho.gpuaddon": {"sha256": "c" * 64},
                "package/kernel/kc-x1e.macho.trustcache": {"sha256": FROZEN_TRUSTCACHE_SHA256},
            }
            sanitized_preflight = [
                line.replace(str(tmp), "<VM_HOME>") for line in lines
            ]
            marker_lines = [
                f"PHASE2_EVIDENCE frozen_head={source_commit}",
                "PHASE2_EVIDENCE build_count=1",
                "PHASE2_EVIDENCE build_attempted=true",
                "PHASE2_EVIDENCE source_tree_clean=true",
                "PHASE2_EVIDENCE preflight_result=RESULT: 40 passed, 0 blocked",
                "PHASE2_EVIDENCE prepare_tree_exit=0",
                "PHASE2_EVIDENCE build_kc_exit=0",
                f"PHASE2_EVIDENCE staged_trustcache_before={FROZEN_TRUSTCACHE_SHA256}",
                f"PHASE2_EVIDENCE staged_trustcache_after={FROZEN_TRUSTCACHE_SHA256}",
                f"PHASE2_EVIDENCE kc_sha256={artifacts['package/kernel/kc-x1e.macho']['sha256']}",
                f"PHASE2_EVIDENCE adt_sha256={artifacts['package/kernel/kc-x1e.macho.adt']['sha256']}",
                f"PHASE2_EVIDENCE gpuaddon_sha256={artifacts['package/kernel/kc-x1e.macho.gpuaddon']['sha256']}",
                f"PHASE2_EVIDENCE trustcache_sha256={FROZEN_TRUSTCACHE_SHA256}",
                "PHASE2_EVIDENCE attempt_marker=2026-12-28T00:00:00Z",
            ]
            base_log_tail = [
                "PHASE2_END preflight rc=0",
                "PHASE2_BEGIN prepare-tree",
                "  xnu  <- patches/xnu-x1e/0001-test.patch",
                "  plat <- ArmCpu-test.patch",
                "ready: <VM_HOME>/build/xnu-x1e/xnu (2681bf7 + 1 patches), <VM_HOME>/build/xnu-x1e/platform",
                "PHASE2_END prepare-tree rc=0",
                "PHASE2_BEGIN build-kc",
                "96d4d0ca6f528aebf92d6ed4cd6c0abce454d044f85d0c89cb117187ff771c3c  <VM_HOME>/kc-26C62-vma2.bin: OK",
                "==> [1/5] Building standalone kernel-x1e.macho (with mockfs) to measure segment sizes...",
                "==> [2/5] Computing kc27 segment layout from kernel-x1e.macho...",
                "==> [3/5] Linking segmented KC kernel (XNU_NATIVE_TRUSTCACHE=1)...",
                "==> [4/5] Compiling clean-room X1ESoftwareAES and X1EPlatformStandIn native kexts...",
                "==> [5/5] Assembling MH_FILESET Kernel Collection in <VM_HOME>/efi...",
                "==> KC and ADT build complete!",
                "PHASE2_END build-kc rc=0",
                "PHASE2_BEGIN artifacts",
                f"{'a' * 64}  package/kernel/kc-x1e.macho",
                f"{'b' * 64}  package/kernel/kc-x1e.macho.adt",
                f"{'c' * 64}  package/kernel/kc-x1e.macho.gpuaddon",
                f"{FROZEN_TRUSTCACHE_SHA256}  package/kernel/kc-x1e.macho.trustcache",
                "PHASE2_END artifacts rc=0",
                *marker_lines,
            ]

            def validate_actual_output(actual_lines):
                packet = tmp / "packet"
                packet.mkdir(exist_ok=True)
                log = packet / "verification-build.log"
                log.write_text(
                    "\n".join(
                        ["PHASE2_BEGIN preflight", *actual_lines, *base_log_tail]
                    ) + "\n",
                    encoding="utf-8",
                )
                info = {
                    "source_commit": source_commit,
                    "build_log": "verification-build.log",
                    "build_log_sha256": sha256_file(log),
                    "artifacts": artifacts,
                }
                return vp.validate_build_log_evidence(packet, info)

            validated = validate_actual_output(sanitized_preflight)
            self.assertTrue(validated["actual_command_outputs_verified"])
            self.assertEqual(validated["preflight_pass_lines"], 40)

            # Branch 1: XNU .git exists but HEAD is wrong -> exactly 40 checks,
            # one BLOCKED, nonzero exit, and verifier rejects output.
            write_file(dvm / "out/k27/xnu/.fake-head-short", b"deadbee\n")
            wrong = run_script()
            lines_w, passed_w, blocked_w, result_w = counts(wrong.stdout)
            self.assertNotEqual(wrong.returncode, 0)
            self.assertEqual((passed_w, blocked_w), (39, 1))
            self.assertEqual(result_w, "RESULT: 39 passed, 1 blocked")
            self.assertTrue(any("DVM xnu HEAD deadbee != 2681bf7" in line for line in lines_w))
            self.assertNotIn("PASS     DVM out/k27/xnu baseline tree (2681bf7)", lines_w)
            wrong_sanitized = [line.replace(str(tmp), "<VM_HOME>") for line in lines_w]
            with self.assertRaises(Phase2Error):
                validate_actual_output(wrong_sanitized)
            write_file(dvm / "out/k27/xnu/.fake-head-short", b"2681bf7\n")

            # Branch 2: XNU .git directory missing -> same exact check count and block.
            xnu_git = dvm / "out/k27/xnu/.git"
            xnu_git_bak = dvm / "out/k27/xnu/.git.bak"
            xnu_git.rename(xnu_git_bak)
            missing_git = run_script()
            lines_g, passed_g, blocked_g, result_g = counts(missing_git.stdout)
            self.assertNotEqual(missing_git.returncode, 0)
            self.assertEqual((passed_g, blocked_g), (39, 1))
            self.assertEqual(result_g, "RESULT: 39 passed, 1 blocked")
            self.assertTrue(any("requires source + .git HEAD=2681bf7" in line for line in lines_g))
            xnu_git_bak.rename(xnu_git)

            # Branch 3: lenzhang .git metadata missing -> deterministic BLOCKED count.
            len_git = ref_dir / ".git"
            len_git_bak = ref_dir / ".git.bak"
            len_git.rename(len_git_bak)
            missing_ref = run_script()
            lines_l, passed_l, blocked_l, result_l = counts(missing_ref.stdout)
            self.assertNotEqual(missing_ref.returncode, 0)
            self.assertEqual((passed_l, blocked_l), (39, 1))
            self.assertEqual(result_l, "RESULT: 39 passed, 1 blocked")
            self.assertTrue(any("lenzhang ref git metadata missing" in line for line in lines_l))
            len_git_bak.rename(len_git)

            # Real reviewed build-capture wrapper: generate a complete log
            # from stub prepare/build scripts in the fake fresh tree, then
            # feed that actual captured log into the verifier.
            source_commit = "e563c15" + "a" * 33
            write_file(root / ".fake-head", (source_commit + "\n").encode())
            write_file(root / "tools/phase2/preflight-v2-inputs.sh", script.read_bytes())
            write_file(
                root / "tools/stage1-kernel/prepare-tree.sh",
                (
                    "#!/bin/sh\n"
                    "set -e\n"
                    "echo '  xnu  <- patches/xnu-x1e/0001-test.patch'\n"
                    "echo '  plat <- ArmCpu-test.patch'\n"
                    "echo \"ready: $PWD/build/xnu-x1e/xnu (2681bf7 + 1 patches), $PWD/build/xnu-x1e/platform\"\n"
                ).encode(),
            )
            write_file(
                root / "tools/stage1-kc/build-kc-x1e.sh",
                (
                    "#!/bin/sh\n"
                    "set -e\n"
                    "OUT=\"$PWD/build/xnu-x1e/26C62/efi\"\n"
                    "mkdir -p \"$OUT\"\n"
                    "printf 'KC-DUMMY' > \"$OUT/kc-x1e.macho\"\n"
                    "printf 'ADT-DUMMY' > \"$OUT/kc-x1e.macho.adt\"\n"
                    "printf 'GPU-DUMMY' > \"$OUT/kc-x1e.macho.gpuaddon\"\n"
                    "echo '96d4d0ca6f528aebf92d6ed4cd6c0abce454d044f85d0c89cb117187ff771c3c  build/26C62/kc-26C62-vma2.bin: OK'\n"
                    "for i in 1 2 3 4 5; do echo \"==> [$i/5] stub stage $i\"; done\n"
                    "echo '==> KC and ADT build complete!'\n"
                ).encode(),
            )
            capture_env = dict(os.environ)
            capture_env["PATH"] = str(fakebin) + os.pathsep + capture_env.get("PATH", "")
            capture_env["DVM_DIR"] = str(dvm)
            capture_env["X1E_CAMERA_LINUX"] = str(linux)
            capture_env["FIRMWARE_ROOT"] = str(fw)
            build_log = tmp / "verification-build.log"
            private_log = tmp / "preflight.private.log"
            # Reachable non-loopback route in a non-main routing table must
            # block before marker/log (covers all tables policy).
            blocked_env = dict(capture_env)
            blocked_env["FAKE_IP_TABLE_ROUTE"] = "10.9.0.0/24 dev eth0 table 100 scope link"
            blocked = subprocess.run(
                [
                    "/bin/bash", str(HERE / "phase2-build-capture.sh"),
                    "--fresh-root", str(root),
                    "--expected-head", source_commit,
                    "--build-log", str(build_log),
                    "--private-preflight-log", str(private_log),
                ],
                env=blocked_env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(blocked.returncode, 7)
            self.assertIn("IPv4 route", blocked.stderr)
            self.assertFalse((root / ".phase2-build-attempted").exists())
            self.assertFalse(build_log.exists())
            capture = subprocess.run(
                [
                    "/bin/bash", str(HERE / "phase2-build-capture.sh"),
                    "--fresh-root", str(root),
                    "--expected-head", source_commit,
                    "--build-log", str(build_log),
                    "--private-preflight-log", str(private_log),
                ],
                env=capture_env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(capture.returncode, 0, capture.stdout + capture.stderr)
            self.assertTrue(build_log.is_file())
            self.assertTrue(private_log.is_file())
            out_efi = root / "build/xnu-x1e/26C62/efi"
            capture_artifacts = {
                "package/kernel/kc-x1e.macho": {"sha256": sha256_file(out_efi / "kc-x1e.macho")},
                "package/kernel/kc-x1e.macho.adt": {"sha256": sha256_file(out_efi / "kc-x1e.macho.adt")},
                "package/kernel/kc-x1e.macho.gpuaddon": {"sha256": sha256_file(out_efi / "kc-x1e.macho.gpuaddon")},
                "package/kernel/kc-x1e.macho.trustcache": {"sha256": FROZEN_TRUSTCACHE_SHA256},
            }
            capture_packet = tmp / "capture-packet"
            capture_packet.mkdir()
            shutil.copy2(build_log, capture_packet / "verification-build.log")
            capture_info = {
                "source_commit": source_commit,
                "build_log": "verification-build.log",
                "build_log_sha256": sha256_file(capture_packet / "verification-build.log"),
                "artifacts": capture_artifacts,
            }
            captured_details = vp.validate_build_log_evidence(capture_packet, capture_info)
            self.assertTrue(captured_details["actual_command_outputs_verified"])
            self.assertEqual(captured_details["preflight_pass_lines"], 40)
            self.assertIn("PHASE2_BEGIN preflight", build_log.read_text(encoding="utf-8"))
            self.assertEqual(build_log.read_text(encoding="utf-8").count("PHASE2_BEGIN "), 4)
            # Second invocation must stop on the persistent attempt marker.
            capture2 = subprocess.run(
                [
                    "/bin/bash", str(HERE / "phase2-build-capture.sh"),
                    "--fresh-root", str(root),
                    "--expected-head", source_commit,
                    "--build-log", str(build_log),
                    "--private-preflight-log", str(private_log),
                ],
                env=capture_env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(capture2.returncode, 90)
            self.assertIn("build attempted before", capture2.stderr)

    def test_negative_fixtures_gate_and_sealed_evidence_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            packet = tmp / "packet"
            stage = packet / "stage-deploy"
            stage.mkdir(parents=True)
            for name in vp.TOOLING_FILES:
                shutil.copy2(HERE / name, stage / name)
            runner = stage / "test_phase2_tools.py"

            def raw_runner(extra_args, env_overrides=None):
                env = dict(os.environ)
                env["PYTHONDONTWRITEBYTECODE"] = "1"
                if env_overrides:
                    env.update(env_overrides)
                proc = subprocess.run(
                    [sys.executable, "-B", str(runner), "--json", *extra_args],
                    cwd=stage,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                return proc, json.loads(proc.stdout)

            pass_args = ["--select", "TrustcachePolicyTests.test_valid_synthetic_policy"]
            pass_proc, pass_data = raw_runner(pass_args)
            self.assertEqual(pass_proc.returncode, 0, pass_proc.stdout + pass_proc.stderr)
            self.assertTrue(pass_data["ok"])
            self.assertEqual((pass_data["total"], pass_data["passed"], pass_data["failed"], pass_data["skipped"]), (1, 1, 0, 0))
            gate = vp.run_negative_fixtures(packet, extra_args=pass_args)
            self.assertEqual(gate["status"], "PASS", gate)
            self.assertEqual(gate["observed"], "1/1 fixtures passed (0 skipped)")

            def evidence_packet(name: str, raw_negative_json: str, gate_obj: dict[str, Any]):
                root = tmp / name
                records = []
                for ident in list(vp.REQUIRED_MANDATORY_GATES) + list(vp.REQUIRED_MANUAL_GATES):
                    rel = f"evidence/{ident}.json"
                    if ident == "negative-fixtures":
                        # Write the REAL runner stdout verbatim, no hand-built fields.
                        _write_under(root, rel, raw_negative_json.encode())
                    else:
                        _write_under(root, rel, b"{}")
                    record = {
                        "id": ident,
                        "expected": "x",
                        "observed": "x",
                        "status": "PASS" if ident not in vp.REQUIRED_MANUAL_GATES else "BLOCKED",
                        "required_for_release": ident not in vp.REQUIRED_MANUAL_GATES,
                        "verification_kind": "AUTOMATED" if ident not in vp.REQUIRED_MANUAL_GATES else "MANUAL_STAGE_B_REQUIRED",
                        "evidence": rel,
                        "evidence_sha256": sha256_file(root / rel),
                    }
                    if ident in vp.REQUIRED_MANUAL_GATES:
                        record["human_confirmation_required"] = True
                    records.append(record)
                _write_under(root, "gates.json", json.dumps(records).encode())
                results = vp.check_release_evidence(
                    root,
                    {"source_commit": "a" * 40},
                    None,
                    [gate_obj],
                    "b" * 40,
                    None,
                )
                return {r["id"]: r for r in results}

            ok_results = evidence_packet("ev-ok", pass_proc.stdout, gate)
            self.assertEqual(ok_results["evidence-negative-fixtures"]["status"], "PASS", ok_results)
            self.assertIn("0 skipped", ok_results["evidence-negative-fixtures"]["observed"])

            # Real skipped result captured from the real runner (hide codesign
            # from PATH); its verbatim JSON and live gate must both be rejected.
            skip_args = [
                "--select",
                "TrustcacheExecutableMappingTests.test_signature_integrity_rejects_tampered_signed_binary",
            ]
            skip_proc, skip_data = raw_runner(skip_args, env_overrides={"PATH": ""})
            self.assertNotEqual(skip_proc.returncode, 0)
            self.assertFalse(skip_data["ok"])
            self.assertEqual((skip_data["total"], skip_data["passed"], skip_data["skipped"]), (1, 0, 1))
            skip_gate = vp.run_negative_fixtures(
                packet, extra_args=skip_args, env_overrides={"PATH": ""}
            )
            self.assertEqual(skip_gate["status"], "FAIL")
            skip_results = evidence_packet("ev-skip", skip_proc.stdout, skip_gate)
            self.assertEqual(skip_results["evidence-negative-fixtures"]["status"], "FAIL")

    def test_build_info_cross_checks(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = PacketFixture(tmp)
            fx.deployment["artifact_dir"] = fx.packet.name
            fx.save_deployment()
            stage = fx.packet / "stage-deploy"
            for name in vp.TOOLING_FILES:
                shutil.copy2(HERE / name, stage / name)
            artifacts = {}
            for path in sorted((fx.packet / "package").rglob("*")):
                if path.is_file():
                    rel = path.relative_to(fx.packet).as_posix()
                    artifacts[rel] = {"sha256": sha256_file(path), "bytes": path.stat().st_size}
            tooling = {
                name: {"sha256": sha256_file(stage / name), "bytes": (stage / name).stat().st_size}
                for name in vp.TOOLING_FILES
            }
            tooling_commit = "b" * 40
            manual_attestations = self._manual_attestations()
            preflight_labels = []
            for pattern in vp.PREFLIGHT_EXPECTED_CHECKS:
                if pattern == vp.PREFLIGHT_EXPECTED_CHECKS[13]:
                    preflight_labels.append("ath12k objects built (128 .o)")
                else:
                    preflight_labels.append(
                        pattern.replace(r"\.", ".").replace(r"\(", "(").replace(r"\)", ")")
                    )
            self.assertEqual(len(preflight_labels), 40)
            marker_lines = [
                f"PHASE2_EVIDENCE frozen_head={fx.deployment['source_commit']}",
                "PHASE2_EVIDENCE build_count=1",
                "PHASE2_EVIDENCE build_attempted=true",
                "PHASE2_EVIDENCE source_tree_clean=true",
                "PHASE2_EVIDENCE preflight_result=RESULT: 40 passed, 0 blocked",
                "PHASE2_EVIDENCE prepare_tree_exit=0",
                "PHASE2_EVIDENCE build_kc_exit=0",
                f"PHASE2_EVIDENCE staged_trustcache_before={FROZEN_TRUSTCACHE_SHA256}",
                f"PHASE2_EVIDENCE staged_trustcache_after={FROZEN_TRUSTCACHE_SHA256}",
                f"PHASE2_EVIDENCE kc_sha256={artifacts['package/kernel/kc-x1e.macho']['sha256']}",
                f"PHASE2_EVIDENCE adt_sha256={artifacts['package/kernel/kc-x1e.macho.adt']['sha256']}",
                f"PHASE2_EVIDENCE gpuaddon_sha256={artifacts['package/kernel/kc-x1e.macho.gpuaddon']['sha256']}",
                f"PHASE2_EVIDENCE trustcache_sha256={FROZEN_TRUSTCACHE_SHA256}",
                "PHASE2_EVIDENCE attempt_marker=2026-12-28T00:00:00Z",
            ]
            source_short = fx.deployment["source_commit"][:7]
            section_lines = [
                "PHASE2_BEGIN preflight",
                "== V2 input preflight ==",
                "repo=<VM_HOME>/Snapdragon-Hackintosh",
                "DVM_DIR=<VM_HOME>/Documents/Github/xnulinux-dvm",
                "X1E_CAMERA_LINUX=<VM_HOME>/src/linux-7.3.8",
                "MACOS_SDK=<VM_HOME>/Documents/Github/xnulinux-dvm/toolchains/sdks/MacOSX26.1.sdk",
                *[f"PASS     {label}" for label in preflight_labels],
                f"INFO     repo HEAD={source_short} dirty_lines=0",
                "RESULT: 40 passed, 0 blocked",
                "PHASE2_END preflight rc=0",
                "PHASE2_BEGIN prepare-tree",
                "  xnu  <- patches/xnu-x1e/0001-test.patch",
                "  plat <- ArmCpu-test.patch",
                f"ready: <VM_HOME>/Snapdragon-Hackintosh/build/xnu-x1e/xnu (2681bf7 + 1 patches), <VM_HOME>/Snapdragon-Hackintosh/build/xnu-x1e/platform",
                "PHASE2_END prepare-tree rc=0",
                "PHASE2_BEGIN build-kc",
                "96d4d0ca6f528aebf92d6ed4cd6c0abce454d044f85d0c89cb117187ff771c3c  <VM_HOME>/build/26C62/kc-26C62-vma2.bin: OK",
                "==> [1/5] Building standalone kernel-x1e.macho (with mockfs) to measure segment sizes...",
                "==> [2/5] Computing kc27 segment layout from kernel-x1e.macho...",
                "==> [3/5] Linking segmented KC kernel (XNU_NATIVE_TRUSTCACHE=1)...",
                "==> [4/5] Compiling clean-room X1ESoftwareAES and X1EPlatformStandIn native kexts...",
                "==> [5/5] Assembling MH_FILESET Kernel Collection in <VM_HOME>/build/xnu-x1e/26C62/efi...",
                "==> KC and ADT build complete!",
                "PHASE2_END build-kc rc=0",
                "PHASE2_BEGIN artifacts",
                f"{artifacts['package/kernel/kc-x1e.macho']['sha256']}  package/kernel/kc-x1e.macho",
                f"{artifacts['package/kernel/kc-x1e.macho.adt']['sha256']}  package/kernel/kc-x1e.macho.adt",
                f"{artifacts['package/kernel/kc-x1e.macho.gpuaddon']['sha256']}  package/kernel/kc-x1e.macho.gpuaddon",
                f"{artifacts['package/kernel/kc-x1e.macho.trustcache']['sha256']}  package/kernel/kc-x1e.macho.trustcache",
                "PHASE2_END artifacts rc=0",
            ]
            build_log_lines = section_lines + marker_lines
            _write_under(fx.packet, "verification-build.log", ("\n".join(build_log_lines) + "\n").encode())
            build_log_sha = sha256_file(fx.packet / "verification-build.log")
            info = {
                "format": "x1e-phase2-build-info-v1",
                "release_id": fx.deployment["release_id"],
                "source_commit": fx.deployment["source_commit"],
                "source_clean": True,
                "build_count": 1,
                "build_attempted": True,
                "tooling_source_commit": tooling_commit,
                "staged_trustcache_sha256_before": FROZEN_TRUSTCACHE_SHA256,
                "staged_trustcache_sha256_after": FROZEN_TRUSTCACHE_SHA256,
                "inputs": {
                    "staged_trustcache_sha256": FROZEN_TRUSTCACHE_SHA256,
                    "frozen_phase1_manifest_sha256": FROZEN_PHASE1_MANIFEST_SHA256,
                },
                "build_vm": {"name": "x1e-build"},
                "build_command": "tools/stage1-kc/build-kc-x1e.sh",
                "prepare_tree_exit": 0,
                "build_kc_exit": 0,
                "build_log": "verification-build.log",
                "build_log_sha256": build_log_sha,
                "v1_test_count": 106,
                "g0_baseline_head": G0_BASELINE_HEAD,
                "artifacts": artifacts,
                "tooling": tooling,
                "manual_attestations": manual_attestations,
            }
            deployment = json.loads(json.dumps(fx.deployment))
            _write_under(fx.packet, "build-info.json", json.dumps(info).encode())
            build_gate = vp.check_build_info(fx.packet, deployment, tooling_commit)
            self.assertEqual(build_gate["status"], "PASS")
            self.assertIn("UNVERIFIED", build_gate["observed"])
            log_details = vp.validate_build_log_evidence(fx.packet, info)
            self.assertEqual(log_details["markers"], 14)
            self.assertEqual(log_details["preflight_pass_lines"], 40)
            self.assertTrue(log_details["actual_command_outputs_verified"])
            self.assertEqual(log_details["manual_attestations_status"], "UNVERIFIED_HUMAN_CONFIRMATION_REQUIRED")
            _write_under(
                fx.packet,
                "verification-build.log",
                ("\n".join(build_log_lines + ["PHASE2_EVIDENCE kc_sha256=" + "0" * 64]) + "\n").encode(),
            )
            tampered_info = json.loads(json.dumps(info))
            tampered_info["build_log_sha256"] = sha256_file(fx.packet / "verification-build.log")
            with self.assertRaises(Phase2Error):
                vp.validate_build_log_evidence(fx.packet, tampered_info)

            def assert_bad_log(text):
                _write_under(fx.packet, "verification-build.log", text.encode())
                payload = json.loads(json.dumps(info))
                payload["build_log_sha256"] = sha256_file(fx.packet / "verification-build.log")
                with self.assertRaises(Phase2Error):
                    vp.validate_build_log_evidence(fx.packet, payload)

            # Markers alone must never pass; real preflight/prepare/build/sha256sum
            # command output sections are mandatory.
            assert_bad_log("\n".join(marker_lines) + "\n")
            arbitrary_labels_log = [
                "PHASE2_BEGIN preflight",
                "== V2 input preflight ==",
                *[f"PASS     preflight item {i:02d}" for i in range(1, 41)],
                f"INFO     repo HEAD={source_short} dirty_lines=0",
                "RESULT: 40 passed, 0 blocked",
                "PHASE2_END preflight rc=0",
                "PHASE2_BEGIN prepare-tree",
                "  xnu  <- patches/xnu-x1e/0001-test.patch",
                "  plat <- ArmCpu-test.patch",
                "ready: <VM_HOME>/Snapdragon-Hackintosh/build/xnu-x1e/xnu (2681bf7 + 1 patches), <VM_HOME>/Snapdragon-Hackintosh/build/xnu-x1e/platform",
                "PHASE2_END prepare-tree rc=0",
                "PHASE2_BEGIN build-kc",
                "96d4d0ca6f528aebf92d6ed4cd6c0abce454d044f85d0c89cb117187ff771c3c  <VM_HOME>/build/26C62/kc-26C62-vma2.bin: OK",
                "==> [1/5] Building standalone kernel-x1e.macho (with mockfs) to measure segment sizes...",
                "==> [2/5] Computing kc27 segment layout from kernel-x1e.macho...",
                "==> [3/5] Linking segmented KC kernel (XNU_NATIVE_TRUSTCACHE=1)...",
                "==> [4/5] Compiling clean-room X1ESoftwareAES and X1EPlatformStandIn native kexts...",
                "==> [5/5] Assembling MH_FILESET Kernel Collection in <VM_HOME>/build/xnu-x1e/26C62/efi...",
                "==> KC and ADT build complete!",
                "PHASE2_END build-kc rc=0",
                "PHASE2_BEGIN artifacts",
                f"{artifacts['package/kernel/kc-x1e.macho']['sha256']}  package/kernel/kc-x1e.macho",
                f"{artifacts['package/kernel/kc-x1e.macho.adt']['sha256']}  package/kernel/kc-x1e.macho.adt",
                f"{artifacts['package/kernel/kc-x1e.macho.gpuaddon']['sha256']}  package/kernel/kc-x1e.macho.gpuaddon",
                f"{artifacts['package/kernel/kc-x1e.macho.trustcache']['sha256']}  package/kernel/kc-x1e.macho.trustcache",
                "PHASE2_END artifacts rc=0",
                *marker_lines,
            ]
            assert_bad_log("\n".join(arbitrary_labels_log) + "\n")
            assert_bad_log("\n".join(build_log_lines).replace(
                f"PASS     {preflight_labels[-1]}", f"PASS     {preflight_labels[-2]}"
            ) + "\n")
            assert_bad_log("\n".join(build_log_lines).replace(
                f"PASS     {preflight_labels[-1]}\n", ""
            ) + "\n")
            assert_bad_log("\n".join(build_log_lines).replace(
                preflight_labels[1], preflight_labels[1].replace("96d4d0ca", "00000000")
            ) + "\n")
            assert_bad_log("\n".join(build_log_lines).replace(
                "ath12k objects built (128 .o)", "ath12k objects built (99 .o)"
            ) + "\n")
            assert_bad_log("\n".join(build_log_lines).replace(
                preflight_labels[15], "DVM out/k27/xnu baseline tree"
            ) + "\n")
            assert_bad_log("\n".join(build_log_lines).replace(
                "== V2 input preflight ==", "== V2 input preflight ==\nBLOCKED  fake"
            ) + "\n")
            assert_bad_log("\n".join(build_log_lines).replace(
                "INFO     repo HEAD=" + source_short, "INFO     repo HEAD=" + source_short,
            ).replace("dirty_lines=0", "dirty_lines=1") + "\n")
            assert_bad_log("\n".join(build_log_lines).replace(
                "2681bf7 + 1 patches", "deadbee + 1 patches"
            ) + "\n")
            assert_bad_log("\n".join(build_log_lines).replace(
                "==> [4/5] Compiling clean-room X1ESoftwareAES and X1EPlatformStandIn native kexts...\n", ""
            ) + "\n")
            assert_bad_log("\n".join(build_log_lines).replace(
                "PHASE2_END build-kc rc=0", "PHASE2_END build-kc rc=1"
            ) + "\n")
            assert_bad_log("\n".join(build_log_lines).replace(
                f"{artifacts['package/kernel/kc-x1e.macho.trustcache']['sha256']}  package/kernel/kc-x1e.macho.trustcache",
                f"{'0' * 64}  package/kernel/kc-x1e.macho.trustcache",
            ) + "\n")
            assert_bad_log("\n".join(build_log_lines).replace(
                "repo=<VM_HOME>/Snapdragon-Hackintosh", "repo=/home/alice/Snapdragon-Hackintosh"
            ) + "\n")
            _write_under(fx.packet, "verification-build.log", ("\n".join(build_log_lines) + "\n").encode())

            def check_with(mutator, *, dep=None, arg= tooling_commit):
                payload = json.loads(json.dumps(info))
                mutator(payload)
                _write_under(fx.packet, "build-info.json", json.dumps(payload).encode())
                return vp.check_build_info(fx.packet, dep or deployment, arg)

            self.assertEqual(
                check_with(lambda d: d.pop("tooling_source_commit"))["status"], "FAIL"
            )
            self.assertEqual(
                check_with(lambda d: d.__setitem__("release_id", "other-release"))["status"], "FAIL"
            )
            self.assertEqual(
                check_with(lambda d: d.__setitem__("source_commit", "c" * 40))["status"], "FAIL"
            )
            self.assertEqual(
                check_with(lambda d: d.__setitem__("tooling_source_commit", "c" * 40))["status"], "FAIL"
            )
            self.assertEqual(
                check_with(lambda d: d["tooling"]["phase2_common.py"].__setitem__("sha256", "0" * 64))["status"],
                "FAIL",
            )
            self.assertEqual(
                check_with(lambda d: d["artifacts"]["package/kernel/kc-x1e.macho"].__setitem__("sha256", "0" * 64))["status"],
                "FAIL",
            )
            self.assertEqual(
                check_with(lambda d: d["inputs"].__setitem__("staged_trustcache_sha256", "1" * 64))["status"],
                "FAIL",
            )
            self.assertEqual(
                check_with(lambda d: d.pop("manual_attestations"))["status"],
                "FAIL",
            )
            self.assertEqual(
                check_with(lambda d: d["manual_attestations"].__setitem__("status", "PASS"))["status"],
                "FAIL",
            )
            claim_name = vp.MANUAL_ATTESTATION_CLAIMS[0]
            self.assertEqual(
                check_with(lambda d: d["manual_attestations"]["claims"][claim_name].__setitem__("automated_pass", True))["status"],
                "FAIL",
            )
            self.assertEqual(
                check_with(lambda d: d["manual_attestations"]["claims"].pop(claim_name))["status"],
                "FAIL",
            )
            bad_dep = json.loads(json.dumps(deployment))
            bad_dep["artifact_dir"] = "wrong-dir"
            self.assertEqual(
                check_with(lambda d: None, dep=bad_dep)["status"], "FAIL"
            )

    def _write_approval_files(
        self,
        tmp: Path,
        commit: str,
        *,
        round_num: int = 1,
        raw_first: str = "VERDICT: APPROVED",
        status_review: str = "APPROVED",
        status_closure: str = "CLOSED_STAGE_A",
    ):
        tmp.mkdir(parents=True, exist_ok=True)
        status = tmp / "status.md"
        review = tmp / "review"
        review.mkdir(parents=True, exist_ok=True)
        status.write_text(
            "| # | ID | Wave | 研发 | 研究 | 证据 | Codex 审查 | 轮次 | Commit / 被审 SHA | 闭合 | 记录 | 下一步 |\n"
            "|---|---|---|---|---|---|---|---|---|---|---|---|\n"
            f"| 1 | P2-00 | 0 | `FIX_READY` | `DONE` | `MIXED` | `{status_review}` | {round_num} | `{commit}` | `{status_closure}` | fix · review | next |\n",
            encoding="utf-8",
        )
        raw = review / f"{round_num:03d}-codex-review.raw.txt"
        raw.write_text(raw_first + "\n\nBLOCKERS\n", encoding="utf-8")
        raw_sha = sha256_file(raw)
        (review / f"{round_num:03d}-codex-review.md").write_text(
            f"- verdict: {raw_first}\n- raw_sha256: {raw_sha}\n- commit: {commit}\n",
            encoding="utf-8",
        )
        (review / f"{round_num:03d}-fix-README.md").write_text(
            f"- 被审 commit: `{commit}`\n", encoding="utf-8"
        )
        return status, review

    def test_approval_binding_requires_exact_commit_and_raw_verdict(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            commit = "a" * 40
            status, review = self._write_approval_files(tmp, commit)
            details = vp.verify_p2_00_approval(status, review, commit)
            self.assertEqual(details["commit"], commit)
            self.assertEqual(details["review_round"], 1)
            self.assertEqual(details["verdict"], "APPROVED")
            self.assertEqual(vp.check_p2_00_approval(status, review, commit)[0]["status"], "PASS")
            # Arbitrary other commit with matching P2-00 style is not approved.
            with self.assertRaises(Phase2Error):
                vp.verify_p2_00_approval(status, review, "b" * 40)
            self.assertEqual(vp.check_p2_00_approval(status, review, "b" * 40)[0]["status"], "FAIL")
            # Raw review must be APPROVED.
            status2, review2 = self._write_approval_files(
                tmp / "bad_raw", commit, raw_first="VERDICT: CHANGES_REQUESTED"
            )
            with self.assertRaises(Phase2Error):
                vp.verify_p2_00_approval(status2, review2, commit)
            # status.md review/closure must be APPROVED/CLOSED_STAGE_A.
            status3, review3 = self._write_approval_files(
                tmp / "bad_status", commit, status_review="CHANGES_REQUESTED"
            )
            with self.assertRaises(Phase2Error):
                vp.verify_p2_00_approval(status3, review3, commit)
            status4, review4 = self._write_approval_files(
                tmp / "bad_closure", commit, status_closure="OPEN"
            )
            with self.assertRaises(Phase2Error):
                vp.verify_p2_00_approval(status4, review4, commit)
            # Missing review file fails.
            (review / "001-fix-README.md").unlink()
            with self.assertRaises(Phase2Error):
                vp.verify_p2_00_approval(status, review, commit)
            gate, _details = vp.check_p2_00_approval(None, None, commit)
            self.assertEqual(gate["status"], "BLOCKED")
            # User-authorized remediation after the fatal 3-round stop has a
            # bounded ceiling of round 16; round 17 remains out of range.
            status15ok, review15ok = self._write_approval_files(
                tmp / "round15", commit, round_num=15
            )
            self.assertEqual(
                vp.verify_p2_00_approval(status15ok, review15ok, commit)["review_round"], 15
            )
            status16, review16 = self._write_approval_files(
                tmp / "round16", commit, round_num=16
            )
            self.assertEqual(
                vp.verify_p2_00_approval(status16, review16, commit)["review_round"], 16
            )
            status17, review17 = self._write_approval_files(
                tmp / "round17", commit, round_num=17
            )
            self.assertEqual(
                vp.verify_p2_00_approval(status17, review17, commit)["review_round"], 17
            )
            status18, review18 = self._write_approval_files(
                tmp / "round18", commit, round_num=18
            )
            self.assertEqual(
                vp.verify_p2_00_approval(status18, review18, commit)["review_round"], 18
            )
            status19, review19 = self._write_approval_files(
                tmp / "round19", commit, round_num=19
            )
            with self.assertRaises(Phase2Error):
                vp.verify_p2_00_approval(status19, review19, commit)

    def test_v1_evidence_validation(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            results = [{"id": f"t-{i}", "status": "passed", "returncode": 0} for i in range(105)]
            base = {
                "format": "x1e-v1-host-tests-v1",
                "source_commit": G0_BASELINE_HEAD,
                "command": "uv run --offline python3 tools/run-host-tests.py --all --json",
                "exit_code": 0,
                "ok": True,
                "total": 105,
                "passed": 105,
                "failed": 0,
                "skipped": 0,
                "results": results,
            }
            path = tmp / "baseline.json"
            path.write_text(json.dumps(base), encoding="utf-8")
            summary = vp.validate_v1_host_tests_evidence(
                path, expected_commit=G0_BASELINE_HEAD, baseline=True
            )
            self.assertEqual(summary["total"], 105)
            for mutate in (
                lambda d: d.__setitem__("ok", False),
                lambda d: d.__setitem__("source_commit", "c" * 40),
                lambda d: d.__setitem__("skipped", 1),
                lambda d: d["results"][0].__setitem__("status", "skipped"),
                lambda d: d["results"].pop(),
                lambda d: d.__setitem__("total", 104),
            ):
                bad = json.loads(json.dumps(base))
                mutate(bad)
                path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(Phase2Error):
                    vp.validate_v1_host_tests_evidence(
                        path, expected_commit=G0_BASELINE_HEAD, baseline=True
                    )
            bad = json.loads(json.dumps(base))
            bad["results"] = [dict(r, status="passed") for r in results]
            bad["results"][1]["id"] = bad["results"][0]["id"]
            path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises(Phase2Error):
                vp.validate_v1_host_tests_evidence(path, expected_commit=G0_BASELINE_HEAD, baseline=True)

    def test_frozen_package_validation_and_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "frozen"
            _write_under(root, "package/a.bin", b"a")
            _write_under(root, "package/b.bin", b"b")
            manifest = {
                "package/a.bin": sha256_file(root / "package/a.bin"),
                "package/b.bin": sha256_file(root / "package/b.bin"),
            }
            write_manifest_file(root / "manifest.sha256", manifest)
            manifest_sha = sha256_file(root / "manifest.sha256")
            build_info = {"inputs": {"frozen_phase1_manifest_sha256": manifest_sha}}
            gate = vp.check_frozen_package(
                root, build_info, expected_manifest_sha256=manifest_sha, expected_files=2
            )
            self.assertEqual(gate["status"], "PASS", gate)
            _write_under(root, "package/b.bin", b"tampered")
            gate = vp.check_frozen_package(
                root, build_info, expected_manifest_sha256=manifest_sha, expected_files=2
            )
            self.assertEqual(gate["status"], "FAIL")
            self.assertEqual(vp.check_frozen_package(None, build_info)["status"], "BLOCKED")
            self.assertEqual(
                vp.check_frozen_package(root, {"inputs": {"frozen_phase1_manifest_sha256": "0" * 64}},
                                        expected_manifest_sha256=manifest_sha, expected_files=2)["status"],
                "FAIL",
            )

    def test_tooling_commit_subject_and_approval_separation(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            packet = tmp / "packet"
            (repo / "tools/phase2").mkdir(parents=True)
            (packet / "stage-deploy").mkdir(parents=True)
            for name in vp.TOOLING_FILES:
                shutil.copy2(HERE / name, repo / "tools/phase2" / name)
                shutil.copy2(HERE / name, packet / "stage-deploy" / name)
            git_env = dict(os.environ, GIT_AUTHOR_NAME="test", GIT_AUTHOR_EMAIL="t@example.invalid",
                           GIT_COMMITTER_NAME="test", GIT_COMMITTER_EMAIL="t@example.invalid")
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, env=git_env)
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, env=git_env)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-q", "-m", "fix(x1e): [P2-00] approved fixture"],
                check=True, env=git_env,
            )
            approved = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            status, review = self._write_approval_files(tmp, approved)
            self.assertEqual(vp.check_tooling_commit(packet, repo, approved)["status"], "PASS")
            self.assertEqual(vp.verify_p2_00_approval(status, review, approved)["verdict"], "APPROVED")
            # A P2-00-subject ancestor commit that was never approved must not pass approval.
            (repo / "other.txt").write_text("x\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "other.txt"], check=True, env=git_env)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-q", "-m", "fix(x1e): [P2-00] unapproved subject"],
                check=True, env=git_env,
            )
            unapproved = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            self.assertEqual(vp.check_tooling_commit(packet, repo, unapproved)["status"], "PASS")
            with self.assertRaises(Phase2Error):
                vp.verify_p2_00_approval(status, review, unapproved)
            self.assertEqual(vp.check_p2_00_approval(status, review, unapproved)[0]["status"], "FAIL")
            self.assertEqual(vp.check_tooling_commit(packet, repo, "f" * 40)["status"], "FAIL")
            self.assertEqual(vp.check_tooling_commit(packet, repo, "not-a-sha")["status"], "FAIL")
            (packet / "stage-deploy" / "README.md").write_text("tampered\n", encoding="utf-8")
            self.assertEqual(vp.check_tooling_commit(packet, repo, approved)["status"], "FAIL")

    def test_cli_sealed_bypass_flags_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            packets = str(tmp)
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                rc = vp.main(
                    ["--mode", "sealed", "--skip-codesign", "--packet", packets,
                     "--repo", packets, "--tooling-commit", "b" * 40]
                )
            self.assertEqual(rc, 2)
            self.assertIn("skip-codesign", err.getvalue())
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                rc = vp.main(["--mode", "sealed", "--packet", packets])
            self.assertEqual(rc, 2)
            self.assertIn("--tooling-commit", err.getvalue())
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                rc = vp.main(
                    ["--mode", "sealed", "--packet", packets, "--repo", packets]
                )
            self.assertEqual(rc, 2)

    def test_tooling_syntax_requires_exact_reviewed_file_set(self):
        with tempfile.TemporaryDirectory() as td:
            packet = Path(td) / "packet"
            stage = packet / "stage-deploy"
            stage.mkdir(parents=True)
            for name in vp.TOOLING_FILES:
                shutil.copy2(HERE / name, stage / name)
            self.assertEqual(vp.check_tooling_syntax(packet, True)["status"], "PASS")
            (stage / "extra.py").write_text("x = 1\n", encoding="utf-8")
            self.assertEqual(vp.check_tooling_syntax(packet, True)["status"], "FAIL")
            (stage / "extra.py").unlink()
            (stage / "phase2_common.py").unlink()
            self.assertEqual(vp.check_tooling_syntax(packet, True)["status"], "FAIL")


class DeploymentAndInstallerTests(unittest.TestCase):
    def test_preflight_readonly_and_apply_success_trustcache_omitted(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = PacketFixture(tmp)
            plan = fx.load()
            host = FakeHost(esp_mnt=fx.esp)
            backup = tmp / "backup-ok"
            result = run_install(
                host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                efivars_dir=str(tmp / "efivars"), backup_dir=str(backup),
                apply=False, set_bootnext=False,
            )
            self.assertEqual(result["preflight"], "PASS")
            self.assertEqual(result["writes_performed"], 0)
            self.assertEqual(host.esp_writes, [])
            self.assertEqual(host.backup_calls, [])
            self.assertEqual(host.bootnext_writes, 0)
            self.assertFalse(backup.exists())

            host = FakeHost(esp_mnt=fx.esp)
            result = run_install(
                host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                efivars_dir=str(tmp / "efivars"), backup_dir=str(backup),
                apply=True, set_bootnext=True,
            )
            self.assertEqual(result["apply"], "PASS")
            self.assertEqual(result["writes_performed"], 3)
            self.assertEqual(
                sorted(host.esp_writes),
                sorted(w["esp_path"] for w in fx.deployment["writes"]),
            )
            self.assertNotIn(TRUSTCACHE_ESP, host.esp_writes)
            tc_path = fx.esp / TRUSTCACHE_ESP
            self.assertEqual(sha256_bytes(tc_path.read_bytes()), fx.expected_tc)
            self.assertEqual(host.bootnext_writes, 1)
            self.assertEqual(host.boot_state["boot_next"], "0001")
            self.assertEqual(host.boot_state["boot_order"], list(EXPECTED_BOOT_ORDER))
            # Protected files preserved.
            for rel in ("EFI/UniXNU/unixnu.toml", "EFI/UniXNU/UniXNU.efi", "EFI/UniXNU/Drivers/DarwinBoot.efi", "Persisted_Capsules.bin"):
                self.assertEqual((fx.esp / rel).read_bytes(), fx.old_files[rel])
            # Journal persisted before first ESP write, backup before journal.
            journal = json.loads((backup / "transaction-journal.json").read_text())
            self.assertEqual(journal["state"], "complete")
            self.assertEqual(len(host.backup_calls), 1)
            event_kinds = [e[0] for e in host.events]
            backup_idx = next(i for i, e in enumerate(host.events) if e[0] == "backup")
            journal_writes = [i for i, e in enumerate(host.events) if e[0] == "write" and "transaction-journal.json" in e[1]]
            esp_writes = [i for i, e in enumerate(host.events) if e[0] == "write" and "/esp/" in e[1]]
            self.assertTrue(journal_writes and esp_writes)
            self.assertLess(backup_idx, journal_writes[0])
            self.assertLess(journal_writes[0], esp_writes[0])

    def test_validation_negatives(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = PacketFixture(tmp)
            plan = fx.load()
            self.assertEqual(len(plan.writes), 3)

            # non-ready verdict
            fx.deployment["verification_status"] = "NO DEPLOYMENT NEEDED"
            fx.save_deployment()
            with self.assertRaises(Phase2Error):
                fx.load()
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            # empty admitted_changes
            fx.deployment["admitted_changes"] = []
            fx.save_deployment()
            with self.assertRaises(Phase2Error):
                fx.load()
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            # empty write set
            fx.deployment["writes"] = []
            fx.save_deployment()
            with self.assertRaises(Phase2Error):
                fx.load()
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            # unauthorized destination
            fx.deployment["writes"][0]["esp_path"] = "EFI/UniXNU/unixnu.toml"
            fx.save_deployment()
            with self.assertRaises(Phase2Error):
                fx.load()
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            # traversal / absolute destination
            fx.deployment["writes"][0]["esp_path"] = "../EFI/UniXNU/Payloads/kc-x1e.macho"
            fx.save_deployment()
            with self.assertRaises(Phase2Error):
                fx.load()
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            fx.deployment["writes"][0]["esp_path"] = "/EFI/UniXNU/Payloads/kc-x1e.macho"
            fx.save_deployment()
            with self.assertRaises(Phase2Error):
                fx.load()
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            # duplicate destination
            fx.deployment["writes"].append(dict(fx.deployment["writes"][0]))
            fx.save_deployment()
            with self.assertRaises(Phase2Error):
                fx.load()
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            # unchanged file listed
            fx.deployment["writes"][0]["old_sha256"] = fx.deployment["writes"][0]["new_sha256"]
            fx.save_deployment()
            with self.assertRaises(Phase2Error):
                fx.load()
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            # wrong base hash
            fx.deployment["writes"][0]["old_sha256"] = "b" * 64
            fx.save_deployment()
            with self.assertRaises(Phase2Error):
                fx.load()
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            # trustcache byte difference in baseline (default frozen expectation)
            fx.deployment["baseline"]["esp"][TRUSTCACHE_ESP] = "c" * 64
            fx.save_deployment()
            with self.assertRaises(Phase2Error):
                load_plan(
                    fx.packet, fx.digest,
                    baseline_constants=dict(fx.baseline_constants, **{TRUSTCACHE_ESP: "c" * 64}),
                    expected_trustcache_sha256=FROZEN_TRUSTCACHE_SHA256,
                )
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            # trustcache staged bytes differ
            _write_under(fx.packet, "package/kernel/kc-x1e.macho.trustcache", b"DIFFERENT-TC")
            fx.save_deployment()
            with self.assertRaises(Phase2Error):
                fx.load()
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            # Mac-only prerequisite mismatch
            fx.deployment["baseline"]["macos_only_prerequisites"]["NativeMetal"] = "d" * 64
            fx.save_deployment()
            with self.assertRaises(Phase2Error):
                fx.load()
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            # manifest missing entry: remove one line
            lines = (fx.packet / "manifest-payload.sha256").read_text().splitlines()
            (fx.packet / "manifest-payload.sha256").write_text("\n".join(lines[:-1]) + "\n")
            with self.assertRaises(Phase2Error):
                fx.load()
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            # extra unmanifested file
            _write_under(fx.packet, "package/kernel/extra.bin", b"extra")
            with self.assertRaises(Phase2Error):
                fx.load()
            fx = PacketFixture(Path(tempfile.mkdtemp(dir=tmp)))
            # wrong outer digest confirmation
            with self.assertRaises(Phase2Error):
                load_plan(fx.packet, "0" * 64, baseline_constants=fx.baseline_constants, expected_trustcache_sha256=fx.expected_tc)

    def test_installer_negative_host_conditions(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = PacketFixture(tmp)
            plan = fx.load()
            # volatile backup destination
            host = FakeHost(esp_mnt=fx.esp)
            with self.assertRaises(Phase2Error):
                run_install(
                    host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), backup_dir="/tmp/x1e-phase2-volatile-test",
                    apply=False, set_bootnext=False,
                )
            self.assertEqual(host.mount_calls, [])
            self.assertEqual(host.esp_writes, [])
            # insufficient space
            host = FakeHost(esp_mnt=fx.esp, free_space=1024)
            with self.assertRaises(Phase2Error):
                run_install(
                    host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), backup_dir=str(tmp / "bk1"),
                    apply=False, set_bootnext=False,
                )
            self.assertEqual(host.esp_writes, [])
            # wrong Boot0001
            bad_boot = {
                "boot_order": list(EXPECTED_BOOT_ORDER), "boot_next": None,
                "boot0001_unixnu": False, "boot_order_present": True,
                "boot_next_present": False, "boot0001_present": True,
            }
            host = FakeHost(esp_mnt=fx.esp, boot_vars=bad_boot)
            with self.assertRaises(Phase2Error):
                run_install(
                    host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), backup_dir=str(tmp / "bk2"),
                    apply=False, set_bootnext=False,
                )
            self.assertEqual(host.esp_writes, [])

    def test_changed_precondition_between_preflight_and_apply_zero_writes(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = PacketFixture(tmp)
            plan = fx.load()

            def mutate(host):
                path = fx.esp / "EFI/UniXNU/unixnu.toml"
                path.write_bytes(path.read_bytes() + b"changed")

            host = FakeHost(esp_mnt=fx.esp, on_rw_mount=mutate)
            backup = tmp / "backup-precond"
            with self.assertRaises(Phase2Error):
                run_install(
                    host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), backup_dir=str(backup),
                    apply=True, set_bootnext=True,
                )
            self.assertEqual(host.esp_writes, [])
            self.assertEqual(host.bootnext_writes, 0)
            self.assertTrue((backup / "transaction-journal.json").is_file())
            journal = json.loads((backup / "transaction-journal.json").read_text())
            self.assertEqual(journal["state"], "failed")

    def test_interrupted_write_and_partial_set_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = PacketFixture(tmp)
            plan = fx.load()
            backup = tmp / "backup-partial"
            host = FakeHost(esp_mnt=fx.esp, fail_write_match=".adt", fail_write_mode="before")
            with self.assertRaises(Phase2Error):
                run_install(
                    host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), backup_dir=str(backup),
                    apply=True, set_bootnext=True,
                )
            self.assertEqual(host.bootnext_writes, 0)
            self.assertEqual(host.esp_writes, ["EFI/UniXNU/Payloads/kc-x1e.macho"])
            journal = json.loads((backup / "transaction-journal.json").read_text())
            self.assertEqual(journal["state"], "failed")
            self.assertEqual(journal["writes"][0]["status"], "completed")
            # Partial state: KC new, ADT/gpuaddon old.
            self.assertEqual(sha256_file(fx.esp / "EFI/UniXNU/Payloads/kc-x1e.macho"), sha256_bytes(fx.new_files["package/kernel/kc-x1e.macho"]))
            # Dry-run rollback reports only KC restore, no writes.
            host2 = FakeHost(esp_mnt=fx.esp)
            dry = run_rollback(
                host2, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                efivars_dir=str(tmp / "efivars"), apply=False,
            )
            self.assertEqual(dry["restore_paths"], ["EFI/UniXNU/Payloads/kc-x1e.macho"])
            self.assertEqual(host2.esp_writes, [])
            self.assertEqual(host2.bootnext_writes, 0)
            # Apply rollback restores only the changed payload; BootNext untouched by default.
            host2.boot_state["boot_next"] = "0001"
            res = run_rollback(
                host2, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                efivars_dir=str(tmp / "efivars"), apply=True,
            )
            self.assertEqual(res["apply"], "PASS")
            self.assertEqual(host2.esp_writes, ["EFI/UniXNU/Payloads/kc-x1e.macho"])
            self.assertEqual(host2.bootnext_clears, 0)
            self.assertEqual(host2.boot_state["boot_next"], "0001")
            self.assertEqual((fx.esp / "EFI/UniXNU/Payloads/kc-x1e.macho").read_bytes(), fx.old_files["EFI/UniXNU/Payloads/kc-x1e.macho"])
            # Explicit clear with mismatching expected value is refused before writes.
            host3 = FakeHost(esp_mnt=fx.esp)
            host3.boot_state["boot_next"] = "0002"
            with self.assertRaises(Phase2Error):
                run_rollback(
                    host3, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), apply=True, clear_bootnext="0001",
                )
            # Explicit matching clear is allowed.
            host3.boot_state["boot_next"] = "0001"
            res = run_rollback(
                host3, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                efivars_dir=str(tmp / "efivars"), apply=True, clear_bootnext="0001",
            )
            self.assertEqual(res["apply"], "PASS")
            self.assertEqual(host3.boot_state["boot_next"], None)

    def test_partial_write_requires_explicit_journal_backed_recovery(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = PacketFixture(tmp)
            plan = fx.load()
            backup = tmp / "backup-partial-write"
            # KC completes, ADT is truncated mid-write and raises.
            host = FakeHost(esp_mnt=fx.esp, fail_write_match=".adt", fail_write_mode="partial")
            with self.assertRaises(Phase2Error):
                run_install(
                    host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), backup_dir=str(backup),
                    apply=True, set_bootnext=True,
                )
            self.assertEqual(host.bootnext_writes, 0)
            journal = json.loads((backup / "transaction-journal.json").read_text())
            self.assertEqual(journal["state"], "failed")
            self.assertEqual(journal["writes"][0]["status"], "completed")
            self.assertEqual(journal["writes"][1]["status"], "interrupted")
            adt_path = fx.esp / "EFI/UniXNU/Payloads/kc-x1e.macho.adt"
            self.assertNotEqual(adt_path.read_bytes(), fx.old_files["EFI/UniXNU/Payloads/kc-x1e.macho.adt"])
            # Without explicit recovery authorization, unknown partial content stays protected.
            host2 = FakeHost(esp_mnt=fx.esp)
            with self.assertRaises(Phase2Error):
                run_rollback(
                    host2, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), apply=True,
                )
            self.assertEqual(host2.esp_writes, [])
            # Journal + backup authorize partial recovery only with explicit flag.
            host3 = FakeHost(esp_mnt=fx.esp)
            dry = run_rollback(
                host3, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                efivars_dir=str(tmp / "efivars"), apply=False, recover_interrupted=True,
            )
            self.assertEqual(
                sorted(dry["restore_paths"]),
                sorted([
                    "EFI/UniXNU/Payloads/kc-x1e.macho",
                    "EFI/UniXNU/Payloads/kc-x1e.macho.adt",
                ]),
            )
            self.assertEqual(dry["interrupted_recovery_paths"], ["EFI/UniXNU/Payloads/kc-x1e.macho.adt"])
            self.assertEqual(host3.esp_writes, [])
            res = run_rollback(
                host3, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                efivars_dir=str(tmp / "efivars"), apply=True, recover_interrupted=True,
            )
            self.assertEqual(res["apply"], "PASS")
            for rel in (
                "EFI/UniXNU/Payloads/kc-x1e.macho",
                "EFI/UniXNU/Payloads/kc-x1e.macho.adt",
                "EFI/UniXNU/Payloads/kc-x1e.macho.gpuaddon",
            ):
                self.assertEqual((fx.esp / rel).read_bytes(), fx.old_files[rel])
            self.assertEqual(host3.bootnext_writes, 0)
            # Tampering the journal/backup hash binding is rejected.
            journal["writes"][0]["new_sha256"] = "0" * 64
            (backup / "transaction-journal.json").write_text(json.dumps(journal), encoding="utf-8")
            host4 = FakeHost(esp_mnt=fx.esp)
            with self.assertRaises(Phase2Error):
                run_rollback(
                    host4, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), apply=False, recover_interrupted=True,
                )

    def test_interrupted_rollback_is_resumable_from_rollback_journal(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = PacketFixture(tmp)
            plan = fx.load()
            backup = tmp / "backup-rollback-interrupted"
            host = FakeHost(esp_mnt=fx.esp)
            res = run_install(
                host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                efivars_dir=str(tmp / "efivars"), backup_dir=str(backup),
                apply=True, set_bootnext=True,
            )
            self.assertEqual(res["apply"], "PASS")
            # Installation is complete; interrupt rollback mid-write of ADT.
            host_rb = FakeHost(esp_mnt=fx.esp, fail_write_match=".adt", fail_write_mode="partial")
            with self.assertRaises(Phase2Error):
                run_rollback(
                    host_rb, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), apply=True,
                )
            rb_journal = json.loads((backup / "rollback-journal.json").read_text())
            self.assertEqual(rb_journal["state"], "failed")
            adt_step = next(s for s in rb_journal["steps"] if s["esp_path"].endswith(".adt"))
            self.assertEqual(adt_step["status"], "writing")
            adt_path = fx.esp / "EFI/UniXNU/Payloads/kc-x1e.macho.adt"
            self.assertNotEqual(adt_path.read_bytes(), fx.old_files["EFI/UniXNU/Payloads/kc-x1e.macho.adt"])
            # Without --recover-interrupted, unknown partial content is refused.
            host_no = FakeHost(esp_mnt=fx.esp)
            with self.assertRaises(Phase2Error):
                run_rollback(
                    host_no, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), apply=True,
                )
            self.assertEqual(host_no.esp_writes, [])
            # Retry with explicit recovery recognizes the rollback journal and restores all old files.
            host_yes = FakeHost(esp_mnt=fx.esp)
            dry = run_rollback(
                host_yes, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                efivars_dir=str(tmp / "efivars"), apply=False, recover_interrupted=True,
            )
            self.assertEqual(
                dry["restore_paths"],
                [
                    "EFI/UniXNU/Payloads/kc-x1e.macho.adt",
                    "EFI/UniXNU/Payloads/kc-x1e.macho.gpuaddon",
                ],
            )
            self.assertEqual(dry["interrupted_recovery_paths"], ["EFI/UniXNU/Payloads/kc-x1e.macho.adt"])
            self.assertEqual(dry["rollback_journal_state"], "failed")
            # A retry that itself fails before restoring the previously
            # partial path must keep that path's recovery authorization.
            host_retry_fail = FakeHost(esp_mnt=fx.esp, fail_journal_contains="writing")
            with self.assertRaises(Phase2Error):
                run_rollback(
                    host_retry_fail, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), apply=True, recover_interrupted=True,
                )
            rb_journal2 = json.loads((backup / "rollback-journal.json").read_text())
            adt_step2 = next(s for s in rb_journal2["steps"] if s["esp_path"].endswith(".adt"))
            self.assertEqual(adt_step2["status"], "interrupted")
            # Authorization survived the failed retry; a later retry succeeds.
            host_yes = FakeHost(esp_mnt=fx.esp)
            res = run_rollback(
                host_yes, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                efivars_dir=str(tmp / "efivars"), apply=True, recover_interrupted=True,
            )
            self.assertEqual(res["apply"], "PASS")
            for rel in (
                "EFI/UniXNU/Payloads/kc-x1e.macho",
                "EFI/UniXNU/Payloads/kc-x1e.macho.adt",
                "EFI/UniXNU/Payloads/kc-x1e.macho.gpuaddon",
            ):
                self.assertEqual((fx.esp / rel).read_bytes(), fx.old_files[rel])
            self.assertEqual(
                json.loads((backup / "rollback-journal.json").read_text())["state"], "complete"
            )

    def test_journal_update_interruption_keeps_prior_atomic_journal(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = PacketFixture(tmp)
            plan = fx.load()
            backup = tmp / "backup-journal-crash"
            host = FakeHost(
                esp_mnt=fx.esp,
                fail_write_match=".adt",
                fail_write_mode="partial",
                fail_journal_contains="interrupted",
            )
            with self.assertRaises(Phase2Error):
                run_install(
                    host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), backup_dir=str(backup),
                    apply=True, set_bootnext=True,
                )
            self.assertEqual(host.bootnext_writes, 0)
            journal_path = backup / "transaction-journal.json"
            # Atomic update failed before replace: the prior complete journal must remain parseable.
            journal = json.loads(journal_path.read_text(encoding="utf-8"))
            self.assertEqual(journal["state"], "planned")
            self.assertEqual(journal["writes"][0]["status"], "completed")
            self.assertEqual(journal["writes"][1]["status"], "writing")
            self.assertTrue((backup / "transaction-journal.json.tmp").is_file())
            host2 = FakeHost(esp_mnt=fx.esp)
            dry = run_rollback(
                host2, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                efivars_dir=str(tmp / "efivars"), apply=False, recover_interrupted=True,
            )
            self.assertEqual(
                sorted(dry["restore_paths"]),
                sorted([
                    "EFI/UniXNU/Payloads/kc-x1e.macho",
                    "EFI/UniXNU/Payloads/kc-x1e.macho.adt",
                ]),
            )
            self.assertEqual(
                dry["interrupted_recovery_paths"],
                ["EFI/UniXNU/Payloads/kc-x1e.macho.adt"],
            )
            res = run_rollback(
                host2, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                efivars_dir=str(tmp / "efivars"), apply=True, recover_interrupted=True,
            )
            self.assertEqual(res["apply"], "PASS")
            for rel in (
                "EFI/UniXNU/Payloads/kc-x1e.macho",
                "EFI/UniXNU/Payloads/kc-x1e.macho.adt",
                "EFI/UniXNU/Payloads/kc-x1e.macho.gpuaddon",
            ):
                self.assertEqual((fx.esp / rel).read_bytes(), fx.old_files[rel])

    def test_rollback_refuses_unknown_current_payload(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = PacketFixture(tmp)
            plan = fx.load()
            backup = tmp / "backup-unknown"
            host = FakeHost(esp_mnt=fx.esp, fail_write_match=".adt", fail_write_mode="before")
            with self.assertRaises(Phase2Error):
                run_install(
                    host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), backup_dir=str(backup),
                    apply=True, set_bootnext=True,
                )
            # Corrupt current KC content to an unknown hash.
            (fx.esp / "EFI/UniXNU/Payloads/kc-x1e.macho").write_bytes(b"UNKNOWN-CONTENT")
            host2 = FakeHost(esp_mnt=fx.esp)
            with self.assertRaises(Phase2Error):
                run_rollback(
                    host2, str(backup), esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), apply=True,
                )
            self.assertEqual(host2.esp_writes, [])
            self.assertEqual(host2.mount_calls[-1][2], True)  # unmounted cleanly

    def test_failed_readback_zero_bootnext(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = PacketFixture(tmp)
            plan = fx.load()
            backup = tmp / "backup-readback"

            def corrupt(host):
                path = fx.esp / "EFI/UniXNU/Payloads/kc-x1e.macho"
                path.write_bytes(path.read_bytes() + b"corrupt")

            host = FakeHost(esp_mnt=fx.esp, on_ro_mount=corrupt)
            with self.assertRaises(Phase2Error):
                run_install(
                    host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), backup_dir=str(backup),
                    apply=True, set_bootnext=True,
                )
            self.assertEqual(host.bootnext_writes, 0)
            self.assertEqual(host.boot_state["boot_next"], None)
            journal = json.loads((backup / "transaction-journal.json").read_text())
            self.assertEqual(journal["state"], "failed")

    def test_unexpected_delta_zero_bootnext(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = PacketFixture(tmp)
            plan = fx.load()
            backup = tmp / "backup-delta"
            host = FakeHost(esp_mnt=fx.esp, extra_file_on_write=True)
            with self.assertRaises(Phase2Error):
                run_install(
                    host, plan, esp_dev="/dev/fake", esp_mnt=str(fx.esp),
                    efivars_dir=str(tmp / "efivars"), backup_dir=str(backup),
                    apply=True, set_bootnext=True,
                )
            self.assertEqual(host.bootnext_writes, 0)
            self.assertEqual(host.boot_state["boot_next"], None)
            journal = json.loads((backup / "transaction-journal.json").read_text())
            self.assertEqual(journal["state"], "failed")

    def test_tooling_syntax(self):
        for name in (
            "verify-build.sh", "install-phase2-live.sh",
            "rollback-phase2-live.sh", "verify-on-device.sh",
            "preflight-v2-inputs.sh", "phase2-build-capture.sh",
        ):
            result = subprocess.run(["bash", "-n", str(HERE / name)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, f"{name}: {result.stderr}")
        for name in (
            "phase2_common.py", "phase2_host.py", "verify_packet.py",
            "install_phase2_live.py", "rollback_phase2_live.py",
            "verify_on_device.py", "test_phase2_tools.py",
        ):
            compile((HERE / name).read_text(encoding="utf-8"), str(HERE / name), "exec")


class JsonTestResult(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.records: list[dict[str, Any]] = []
        self._current = ""

    def startTest(self, test):
        super().startTest(test)
        self._current = test.id().split(".", 1)[-1]

    def addSuccess(self, test):
        super().addSuccess(test)
        self.records.append({"id": self._current, "status": "passed", "detail": ""})

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.records.append({"id": self._current, "status": "failed", "detail": str(err[1])[:300]})

    def addError(self, test, err):
        super().addError(test, err)
        self.records.append({"id": self._current, "status": "error", "detail": str(err[1])[:300]})

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.records.append({"id": self._current, "status": "skipped", "detail": str(reason)[:300]})


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    select = None
    if "--select" in args:
        idx = args.index("--select")
        if idx + 1 >= len(args):
            print("--select requires a test id substring", file=sys.stderr)
            return 2
        select = args[idx + 1]
        del args[idx : idx + 2]
    if "--json" in args:
        suite = unittest.defaultTestLoader.discover(str(HERE), pattern="test_phase2_tools.py")
        if select:
            selected = unittest.TestSuite()

            def collect(item):
                if isinstance(item, unittest.TestSuite):
                    for child in item:
                        collect(child)
                elif select in item.id():
                    selected.addTest(item)

            collect(suite)
            suite = selected
            if suite.countTestCases() == 0:
                print(f"no tests match --select {select!r}", file=sys.stderr)
                return 2
        result = JsonTestResult()
        suite.run(result)
        total = len(result.records)
        passed = sum(1 for r in result.records if r["status"] == "passed")
        skipped = sum(1 for r in result.records if r["status"] == "skipped")
        failed = total - passed - skipped
        payload = {
            "ok": failed == 0 and skipped == 0 and total > 0 and passed == total,
            "total": total,
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "fixtures": result.records,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0 if payload["ok"] else 1
    unittest.main(argv=[sys.argv[0]] + args, verbosity=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
