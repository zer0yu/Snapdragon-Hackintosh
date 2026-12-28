#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Shared offline helpers for the YOGA 83ED Phase-2 release gates.

Pure-stdlib code used by the P2-00 verifier, manifest-driven installer and
rollback tooling. Nothing in this module mounts filesystems, touches EFI
variables, builds kernels or talks to the target device; callers inject a
Host object for those operations.
"""
from __future__ import annotations

import hashlib
import os
import re
import struct
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence


class Phase2Error(RuntimeError):
    """Fail-closed gate/validation error."""


# ---------------------------------------------------------------------------
# Frozen 2026-12-28 baseline (runbook section 1; never silently relaxed)
# ---------------------------------------------------------------------------

FROZEN_PHASE1_MANIFEST_SHA256 = "eb534ee708606ab37648d76a204a92cffd4a2cb3759cc54b4a4692e14f01aec1"
FROZEN_PHASE1_MANIFEST_FILES = 56
G0_BASELINE_HEAD = "df8a69f95265de1234f82abe1f7c418105cc43ac"
FROZEN_TRUSTCACHE_SHA256 = "e005bbf6e4fe079e357487b28767e1aec0c6384d075c0e51e40a98f2f99d9d25"
FROZEN_TRUSTCACHE_BYTES = 451556
FROZEN_TRUSTCACHE_MODULES = 4
FROZEN_TRUSTCACHE_ENTRIES = 18810
FROZEN_TRUSTCACHE_WRONG_SHA256 = "36f222602c346149fbc83910224ce425ebf54a46b8a2dcda30b8cb91c37dc7e2"
CUSTOM_TRUSTCACHE_MODULE_UUID = "ac29caa8d63c47159a9e30d169240cbc"
CUSTOM_TRUSTCACHE_MODULE_SHA256 = "c9a367b3ef29eb8edcdc33ac97db1676be1f2bedfe65955a6793335537d0734b"
CUSTOM_TRUSTCACHE_CDHASHES = (
    "37ed48e10105c2842cda0cdcce9259e41348626f",
    "6b7bd6deec55557d176243db975a086b73f2e114",
)
MENUBAR_CDHASH = "6b7bd6deec55557d176243db975a086b73f2e114"

NATIVE_METAL_BINARY_REL = (
    "package/userland/native-metal/NativeAdrenoMetalV2.bundle/Contents/MacOS/NativeAdrenoMetalV2"
)
NATIVE_METAL_SHA256 = "115dd68c60a427267aa1a030b0f3bc490e8a27e4ecf2d3355d1e0cb915afc7f0"
NATIVE_METAL_SELECTOR = "supportsExtendedXR10Formats"

# ESP-scope live baseline from runbook section 1 (paths relative to ESP root).
LIVE_BASELINE_ESP = {
    "EFI/UniXNU/Payloads/kc-x1e.macho": "29b6fea40fed1530365b9c6fc132d0cc0f93d578e807b70061616e49a1b1d958",
    "EFI/UniXNU/Payloads/kc-x1e.macho.adt": "1c6677bf237ed4594e18e344859261b8f085b8f13e2bf225a1636c5ddaba8397",
    "EFI/UniXNU/Payloads/kc-x1e.macho.gpuaddon": "a79a79b60f6781bfc6c9a6d7fbcfc34c4a94cc80bba086e1cc59857231aa62f6",
    "EFI/UniXNU/Payloads/kc-x1e.macho.trustcache": FROZEN_TRUSTCACHE_SHA256,
    "EFI/UniXNU/unixnu.toml": "64911d4710de94fd872a1f073267ef41a336157f6eeacfd5c7a77b5140c14638",
    "EFI/UniXNU/UniXNU.efi": "33ea3f5bb7a8707b00ad229c766c6bcd839633885d535574185a8bfd5c1db2ac",
    "EFI/UniXNU/Drivers/DarwinBoot.efi": "d3b47179e9f135a64577f993fc67d1071edb6a326121bf43ae67ca2d7b11e1bc",
    "Persisted_Capsules.bin": "7741cdcb5be1c53e41c2c981aded1ae9d3844756faa06fb16dbb321a86820857",
}

MACAO_ONLY_PREREQUISITES = {
    "NativeMetal": NATIVE_METAL_SHA256,
}

EXPECTED_BOOT_ORDER = ["0001", "0002", "0000"]
EXPECTED_BOOTNEXT_ONCE = "0001"
REQUIRED_BOOT0001_PATH = "\\EFI\\UniXNU\\UniXNU.efi"

PAYLOAD_ALLOWLIST = (
    "EFI/UniXNU/Payloads/kc-x1e.macho",
    "EFI/UniXNU/Payloads/kc-x1e.macho.adt",
    "EFI/UniXNU/Payloads/kc-x1e.macho.gpuaddon",
    "EFI/UniXNU/Payloads/kc-x1e.macho.trustcache",
)
PROTECTED_ESP_PATHS = (
    "EFI/UniXNU/unixnu.toml",
    "EFI/UniXNU/UniXNU.efi",
    "EFI/UniXNU/Drivers/DarwinBoot.efi",
    "Persisted_Capsules.bin",
)
EXPECTED_KC_KEEP = (
    "com.apple.driver.AppleUSBAudio",
    "com.apple.iokit.IOUSBHostFamily",
    "com.apple.iokit.IOAudioFamily",
    "com.apple.kpi.bsd",
    "com.apple.kpi.mach",
    "com.apple.kpi.iokit",
)


# ---------------------------------------------------------------------------
# Hashing / manifests / safe paths
# ---------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_relpath(rel: str) -> str:
    """Reject absolute paths, traversal, backslashes, NULs and empty segments."""
    if not isinstance(rel, str) or not rel:
        raise Phase2Error("empty relative path")
    if "\x00" in rel or "\\" in rel:
        raise Phase2Error(f"invalid path characters: {rel!r}")
    if rel.startswith("/") or rel.endswith("/") or rel.startswith("./"):
        raise Phase2Error(f"invalid path form: {rel!r}")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise Phase2Error(f"invalid/traversal path: {rel!r}")
    return rel


def resolve_under(root: Path | str, rel: str, *, must_exist: bool = True) -> Path:
    """Resolve rel below root, refusing symlinks in any component."""
    validate_relpath(rel)
    root_path = Path(root).resolve()
    current = root_path
    for part in rel.split("/"):
        current = current / part
        if current.is_symlink():
            raise Phase2Error(f"symlink refused: {rel}")
    try:
        resolved = current.resolve(strict=must_exist)
    except FileNotFoundError as error:
        raise Phase2Error(f"missing path: {rel}") from error
    if os.path.commonpath([str(root_path), str(resolved)]) != str(root_path):
        raise Phase2Error(f"path escapes root: {rel}")
    return current


_SHA_LINE = re.compile(r"^([0-9a-f]{64})  (.+)$")


def parse_sha256_manifest(text: str, label: str = "manifest") -> dict[str, str]:
    if not isinstance(text, str) or not text.strip():
        raise Phase2Error(f"{label}: empty manifest")
    entries: dict[str, str] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line:
            raise Phase2Error(f"{label}:{lineno}: blank line not allowed")
        match = _SHA_LINE.match(line)
        if not match:
            raise Phase2Error(f"{label}:{lineno}: malformed sha256 line")
        digest, rel = match.groups()
        validate_relpath(rel)
        if rel in entries:
            raise Phase2Error(f"{label}:{lineno}: duplicate entry {rel}")
        entries[rel] = digest
    if not entries:
        raise Phase2Error(f"{label}: no entries")
    return entries


def load_manifest(path: Path | str, label: str = "manifest") -> dict[str, str]:
    try:
        raw = Path(path).read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise Phase2Error(f"{label}: cannot read: {error}") from error
    return parse_sha256_manifest(raw, label)


def walk_regular_files(root: Path | str, prefixes: Sequence[str] = ("",)) -> list[str]:
    root_path = Path(root)
    found: list[str] = []
    if not root_path.is_dir():
        raise Phase2Error(f"not a directory: {root}")
    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for name in list(dirnames):
            if (Path(dirpath) / name).is_symlink():
                raise Phase2Error(f"symlink directory refused: {Path(dirpath) / name}")
        for name in filenames:
            full = Path(dirpath) / name
            if full.is_symlink():
                raise Phase2Error(f"symlink file refused: {full}")
            rel = full.relative_to(root_path).as_posix()
            if prefixes and not any(rel.startswith(p) for p in prefixes):
                continue
            found.append(rel)
    return sorted(found)


def verify_manifest_tree(
    root: Path | str,
    manifest_rel: str,
    *,
    label: str,
    scope_prefixes: Sequence[str] | None = None,
    exclude: Iterable[str] = (),
    exact_files: bool = True,
) -> dict[str, str]:
    """Verify every manifest entry and (optionally) the exact file set in scope."""
    root_path = Path(root).resolve()
    manifest_path = resolve_under(root_path, manifest_rel)
    entries = load_manifest(manifest_path, label)
    for rel, digest in entries.items():
        path = resolve_under(root_path, rel)
        if not path.is_file():
            raise Phase2Error(f"{label}: missing file {rel}")
        actual = sha256_file(path)
        if actual != digest:
            raise Phase2Error(f"{label}: hash mismatch for {rel}: {actual} != {digest}")
    if exact_files and scope_prefixes is not None:
        excluded = set(exclude) | {manifest_rel}
        actual_files = [
            rel for rel in walk_regular_files(root_path, scope_prefixes) if rel not in excluded
        ]
        missing_manifest = sorted(set(actual_files) - set(entries))
        missing_disk = sorted(set(entries) - set(actual_files))
        if missing_manifest:
            raise Phase2Error(f"{label}: files not covered by manifest: {missing_manifest}")
        if missing_disk:
            raise Phase2Error(f"{label}: manifest entries outside scope/missing: {missing_disk}")
    return entries


# ---------------------------------------------------------------------------
# Trust cache verification (v2, 4 modules, both custom CDHashes)
# ---------------------------------------------------------------------------

def parse_trustcache(data: bytes, label: str = "trustcache") -> list[dict[str, Any]]:
    if len(data) < 8:
        raise Phase2Error(f"{label}: too small")
    (count,) = struct.unpack_from("<I", data, 0)
    if count == 0 or count > 64:
        raise Phase2Error(f"{label}: invalid module count {count}")
    header = 4 + 4 * count
    if len(data) < header:
        raise Phase2Error(f"{label}: truncated offset table")
    offsets = struct.unpack_from(f"<{count}I", data, 4)
    if offsets[0] < header:
        raise Phase2Error(f"{label}: first module overlaps header")
    for left, right in zip(offsets, offsets[1:]):
        if right <= left:
            raise Phase2Error(f"{label}: module offsets not ascending")
    if offsets[-1] >= len(data):
        raise Phase2Error(f"{label}: last module offset out of range")
    modules: list[dict[str, Any]] = []
    for idx, start in enumerate(offsets):
        end = offsets[idx + 1] if idx + 1 < count else len(data)
        module = data[start:end]
        if len(module) < 24:
            raise Phase2Error(f"{label}: module {idx} shorter than header")
        version, uuid_bytes, num_entries = struct.unpack_from("<I16sI", module, 0)
        if version != 2:
            raise Phase2Error(f"{label}: module {idx} not v2 (version={version})")
        expected_len = 24 + num_entries * 24
        if len(module) != expected_len:
            raise Phase2Error(
                f"{label}: module {idx} length {len(module)} != expected {expected_len}"
            )
        entries = []
        previous = None
        for e in range(num_entries):
            raw = module[24 + e * 24 : 24 + (e + 1) * 24]
            cdhash = raw[:20]
            hash_type, flags = raw[20], raw[21]
            (pad,) = struct.unpack_from("<H", raw, 22)
            if previous is not None and cdhash <= previous:
                raise Phase2Error(f"{label}: module {idx} hashes not strictly ascending at {e}")
            previous = cdhash
            entries.append(
                {
                    "cdhash": cdhash.hex(),
                    "hash_type": hash_type,
                    "flags": flags,
                    "pad": pad,
                }
            )
        modules.append(
            {
                "index": idx,
                "offset": start,
                "length": len(module),
                "version": version,
                "uuid": uuid_bytes.hex(),
                "entries": entries,
            }
        )
    return modules


def verify_trustcache_policy(
    data: bytes,
    *,
    expected_sha256: str | None = None,
    expected_bytes: int | None = None,
    expected_modules: int | None = None,
    expected_entries: int | None = None,
    expected_custom_module_sha256: str | None = None,
    label: str = "trustcache",
) -> dict[str, Any]:
    """Enforce trustcache module/CDHash mapping policy, optionally exact frozen layout."""
    actual_sha = sha256_bytes(data)
    if expected_sha256 is not None and actual_sha != expected_sha256:
        raise Phase2Error(
            f"{label}: SHA-256 {actual_sha} does not match required {expected_sha256}"
        )
    if expected_bytes is not None and len(data) != expected_bytes:
        raise Phase2Error(f"{label}: size {len(data)} != {expected_bytes}")
    modules = parse_trustcache(data, label)
    if expected_modules is not None and len(modules) != expected_modules:
        raise Phase2Error(f"{label}: module count {len(modules)} != {expected_modules}")
    total = sum(len(m["entries"]) for m in modules)
    if expected_entries is not None and total != expected_entries:
        raise Phase2Error(f"{label}: entry count {total} != {expected_entries}")
    custom = modules[0]
    if custom["uuid"] != CUSTOM_TRUSTCACHE_MODULE_UUID:
        raise Phase2Error(f"{label}: custom module UUID mismatch")
    if expected_custom_module_sha256 is not None:
        starts = struct.unpack_from(f"<{len(modules)}I", data, 4)
        custom_bytes = data[starts[0] : starts[1]]
        if sha256_bytes(custom_bytes) != expected_custom_module_sha256:
            raise Phase2Error(f"{label}: custom module bytes digest mismatch")
    custom_entries = custom["entries"]
    if len(custom_entries) != 2:
        raise Phase2Error(f"{label}: custom module must contain exactly 2 CDHashes")
    got_hashes = tuple(sorted(e["cdhash"] for e in custom_entries))
    if got_hashes != tuple(sorted(CUSTOM_TRUSTCACHE_CDHASHES)):
        raise Phase2Error(
            f"{label}: custom CDHashes {got_hashes} != expected {CUSTOM_TRUSTCACHE_CDHASHES}"
        )
    for entry in custom_entries:
        if entry["hash_type"] != 2 or entry["flags"] != 0 or entry["pad"] != 0:
            raise Phase2Error(
                f"{label}: custom CDHash {entry['cdhash']} has invalid type/flags/padding"
            )
    if MENUBAR_CDHASH not in got_hashes:
        raise Phase2Error(f"{label}: MenuBarAgent CDHash missing")
    all_hashes = [e["cdhash"] for m in modules for e in m["entries"]]
    for custom_hash in CUSTOM_TRUSTCACHE_CDHASHES:
        if all_hashes.count(custom_hash) != 1:
            raise Phase2Error(f"{label}: custom CDHash {custom_hash} not unique/mapped")
    for entry in custom_entries:
        if not re.fullmatch(r"[0-9a-f]{40}", entry["cdhash"]):
            raise Phase2Error(f"{label}: invalid CDHash encoding")
    return {
        "sha256": actual_sha,
        "bytes": len(data),
        "modules": len(modules),
        "entries": total,
        "custom_cdhashes": [e["cdhash"] for e in custom_entries],
    }


def verify_frozen_trustcache(
    data: bytes,
    *,
    expected_sha256: str = FROZEN_TRUSTCACHE_SHA256,
    label: str = "trustcache",
) -> dict[str, Any]:
    return verify_trustcache_policy(
        data,
        expected_sha256=expected_sha256,
        expected_bytes=FROZEN_TRUSTCACHE_BYTES,
        expected_modules=FROZEN_TRUSTCACHE_MODULES,
        expected_entries=FROZEN_TRUSTCACHE_ENTRIES,
        expected_custom_module_sha256=CUSTOM_TRUSTCACHE_MODULE_SHA256,
        label=label,
    )


def _default_codesign_runner(args: list[str]) -> tuple[int, str]:
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=120)
        return result.returncode, (result.stdout + result.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as error:
        return 127, str(error)


def verify_bundle_signature_integrity(
    bundle_dir: Path | str,
    *,
    codesign_runner: Callable[[list[str]], tuple[int, str]] | None = None,
    arches: Sequence[str] = ("arm64e", "arm64e.x1"),
    label: str = "bundle",
) -> dict[str, Any]:
    """Verify signed code pages/resources for all required architectures."""
    runner = codesign_runner or _default_codesign_runner
    bundle = Path(bundle_dir)
    if not bundle.is_dir() or bundle.is_symlink():
        raise Phase2Error(f"{label}: bundle directory missing/symlink: {bundle_dir}")
    rc, output = runner(
        ["/usr/bin/codesign", "--verify", "--strict", "--all-architectures", str(bundle)]
    )
    if rc != 0:
        raise Phase2Error(f"{label}: codesign --verify --strict --all-architectures failed: {output[:200]}")
    for arch in arches:
        rc, output = runner(
            ["/usr/bin/codesign", "--verify", "--strict", "--arch", arch, str(bundle)]
        )
        if rc != 0:
            raise Phase2Error(f"{label}: codesign --verify --strict --arch {arch} failed: {output[:200]}")
    return {"verified_arches": list(arches), "all_architectures": True}


def compute_bundle_cdhashes(
    bundle_dir: Path | str,
    *,
    codesign_runner: Callable[[list[str]], tuple[int, str]] | None = None,
    arches: Sequence[str] = ("arm64e", "arm64e.x1"),
    label: str = "bundle",
) -> list[str]:
    """Verify integrity and compute actual SHA-256 bundle CDHashes per architecture."""
    runner = codesign_runner or _default_codesign_runner
    bundle = Path(bundle_dir)
    if not bundle.is_dir() or bundle.is_symlink():
        raise Phase2Error(f"{label}: bundle directory missing/symlink: {bundle_dir}")
    verify_bundle_signature_integrity(
        bundle, codesign_runner=runner, arches=arches, label=label
    )
    hashes: list[str] = []
    for arch in arches:
        rc, output = runner(
            ["/usr/bin/codesign", "-d", "--verbose=4", "--arch", arch, str(bundle)]
        )
        if rc != 0:
            raise Phase2Error(f"{label}: codesign -d failed for {arch}: {output[:200]}")
        text = output or ""
        if "Hash type=sha256 size=32" not in text or "Info.plist entries=" not in text:
            raise Phase2Error(f"{label}: codesign output for {arch} lacks sha256/Info.plist binding")
        if "Identifier=com.apple.MenuBarAgent" not in text:
            raise Phase2Error(f"{label}: bundle identifier is not com.apple.MenuBarAgent")
        matches = re.findall(r"^CDHash=([0-9a-f]{40})$", text, re.MULTILINE)
        if len(matches) != 1:
            raise Phase2Error(f"{label}: expected exactly one CDHash for {arch}, got {len(matches)}")
        hashes.append(matches[0])
    if len(set(hashes)) != len(hashes):
        raise Phase2Error(f"{label}: architecture CDHashes are not distinct")
    return sorted(hashes)


def verify_trustcache_executable_mapping(
    trustcache_data: bytes,
    bundle_dir: Path | str,
    *,
    codesign_runner: Callable[[list[str]], tuple[int, str]] | None = None,
    label: str = "trustcache-mapping",
) -> dict[str, Any]:
    """Bind both custom trustcache CDHashes to a real signed executable bundle."""
    policy = verify_trustcache_policy(trustcache_data, label=label)
    computed = compute_bundle_cdhashes(
        bundle_dir, codesign_runner=codesign_runner, label=label
    )
    custom = sorted(policy["custom_cdhashes"])
    if computed != custom:
        raise Phase2Error(
            f"{label}: computed bundle CDHashes {computed} != trustcache custom CDHashes {custom}"
        )
    return {
        "trustcache_custom_cdhashes": custom,
        "bundle_cdhashes": computed,
        "matched": True,
        "signature_integrity": "verified-all-arches",
    }


# ---------------------------------------------------------------------------
# Mach-O / Objective-C selector implementation checks
# ---------------------------------------------------------------------------

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_BUNDLE = 8
MH_DYLIB = 6
MH_EXECUTE = 2
LC_SEGMENT_64 = 0x19
S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400
S_ATTR_EXEC_MASK = S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
S_ZEROFILL = 0x1


def parse_macho64_sections(data: bytes, label: str = "macho") -> list[dict[str, Any]]:
    if len(data) < 32:
        raise Phase2Error(f"{label}: too small for Mach-O header")
    magic, cputype, _cpusubtype, filetype, ncmds, sizeofcmds, _flags, _reserved = struct.unpack_from(
        "<8I", data, 0
    )
    if magic != MH_MAGIC_64 or cputype != CPU_TYPE_ARM64:
        raise Phase2Error(f"{label}: expected arm64 Mach-O 64-bit")
    if filetype not in (MH_BUNDLE, MH_DYLIB, MH_EXECUTE):
        raise Phase2Error(f"{label}: unexpected Mach-O filetype {filetype}")
    if 32 + sizeofcmds > len(data):
        raise Phase2Error(f"{label}: load commands exceed file")
    sections: list[dict[str, Any]] = []
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            raise Phase2Error(f"{label}: truncated load command")
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            raise Phase2Error(f"{label}: invalid load command size")
        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise Phase2Error(f"{label}: truncated LC_SEGMENT_64")
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            if 72 + nsects * 80 > cmdsize:
                raise Phase2Error(f"{label}: segment sections exceed command")
            so = off + 72
            for _ in range(nsects):
                sectname = data[so : so + 16].split(b"\0", 1)[0].decode("utf-8", "replace")
                segname = data[so + 16 : so + 32].split(b"\0", 1)[0].decode("utf-8", "replace")
                addr, size = struct.unpack_from("<QQ", data, so + 32)
                offset, _align, _reloff, _nreloc, flags = struct.unpack_from("<IIIII", data, so + 48)
                if not (flags & S_ZEROFILL) and offset and size:
                    if offset + size > len(data):
                        raise Phase2Error(f"{label}: section {sectname} exceeds file")
                sections.append(
                    {
                        "sectname": sectname,
                        "segname": segname,
                        "addr": addr,
                        "size": size,
                        "offset": offset,
                        "flags": flags,
                    }
                )
                so += 80
        off += cmdsize
    if not sections:
        raise Phase2Error(f"{label}: no sections")
    return sections


def _section_by_name(sections: list[dict[str, Any]], name: str, label: str) -> dict[str, Any]:
    matches = [s for s in sections if s["sectname"] == name]
    if not matches:
        raise Phase2Error(f"{label}: missing section {name}")
    return matches[0]


def _section_containing(sections: list[dict[str, Any]], addr: int) -> dict[str, Any] | None:
    for section in sections:
        if section["offset"] and section["size"]:
            if section["addr"] <= addr < section["addr"] + section["size"]:
                return section
    return None


def verify_objc_selector_implementation(
    data: bytes, selector: str = NATIVE_METAL_SELECTOR, label: str = "macho"
) -> dict[str, Any]:
    """Confirm selector exists in __objc_methlist with an executable imp, not just a string."""
    sections = parse_macho64_sections(data, label)
    methlist = _section_by_name(sections, "__objc_methlist", label)
    methname = _section_by_name(sections, "__objc_methname", label)
    base = methlist["offset"]
    size = methlist["size"]
    pos = 0
    implementations: list[dict[str, Any]] = []
    lists = 0
    target = selector.encode("utf-8") + b"\0"
    while pos < size:
        if pos + 4 <= size and data[base + pos : base + pos + 4] == b"\0\0\0\0":
            pos += 4
            continue
        if pos + 8 > size:
            raise Phase2Error(f"{label}: truncated method list header")
        flags, count = struct.unpack_from("<II", data, base + pos)
        entsize = flags & 0xFFFF
        if not (flags & 0x80000000) or entsize != 12 or count == 0 or count > 4096:
            raise Phase2Error(
                f"{label}: unsupported method list at {methlist['addr'] + pos:#x} "
                f"(flags={flags:#x}, count={count})"
            )
        if pos + 8 + count * 12 > size:
            raise Phase2Error(f"{label}: method list overruns section")
        lists += 1
        for k in range(count):
            entry_addr = methlist["addr"] + pos + 8 + k * 12
            entry_off = base + pos + 8 + k * 12
            name_off, _types_off, imp_off = struct.unpack_from("<iii", data, entry_off)
            slot_addr = entry_addr + name_off
            slot = _section_containing(sections, slot_addr)
            if slot is None:
                raise Phase2Error(f"{label}: method selector slot out of range")
            slot_off = slot["offset"] + (slot_addr - slot["addr"])
            if slot_off + 8 > len(data):
                raise Phase2Error(f"{label}: truncated selector reference")
            (raw_pointer,) = struct.unpack_from("<Q", data, slot_off)
            target_addr = raw_pointer & 0xFFFFFFFFF
            name_section = _section_containing(sections, target_addr)
            if name_section is None or name_section["sectname"] != "__objc_methname":
                raise Phase2Error(f"{label}: selector target outside __objc_methname")
            name_off_file = name_section["offset"] + (target_addr - name_section["addr"])
            end = data.find(b"\0", name_off_file, name_section["offset"] + name_section["size"])
            if end < 0:
                raise Phase2Error(f"{label}: unterminated selector name")
            name = data[name_off_file:end] + b"\0"
            if name == target:
                impl_addr = entry_addr + 8 + imp_off
                impl_section = _section_containing(sections, impl_addr)
                if impl_section is None or not (
                    impl_section["sectname"] == "__text" or (impl_section["flags"] & S_ATTR_EXEC_MASK)
                ):
                    raise Phase2Error(
                        f"{label}: selector {selector} implementation {impl_addr:#x} is not executable"
                    )
                impl_off = impl_section["offset"] + (impl_addr - impl_section["addr"])
                if impl_off + 4 > len(data) or data[impl_off : impl_off + 4] == b"\0\0\0\0":
                    raise Phase2Error(f"{label}: selector {selector} has empty implementation body")
                implementations.append({"entry_addr": entry_addr, "imp_addr": impl_addr})
        pos += 8 + count * 12
    if not implementations:
        raise Phase2Error(f"{label}: selector {selector} has no ObjC method implementation")
    return {
        "selector": selector,
        "method_lists": lists,
        "method_count": len(implementations),
        "implementations": [hex(x["imp_addr"]) for x in implementations],
    }


def verify_native_metal_bundle(
    bundle_dir: Path | str,
    *,
    expected_sha256: str | None = NATIVE_METAL_SHA256,
    require_codesign: bool = True,
    codesign_runner: Any = None,
    label: str = "NativeMetal",
) -> dict[str, Any]:
    bundle = Path(bundle_dir)
    binary = bundle / "Contents/MacOS/NativeAdrenoMetalV2"
    if not binary.is_file() or binary.is_symlink():
        raise Phase2Error(f"{label}: missing executable")
    data = binary.read_bytes()
    if expected_sha256 is not None:
        actual = sha256_bytes(data)
        if actual != expected_sha256:
            raise Phase2Error(f"{label}: binary SHA-256 {actual} != {expected_sha256}")
    selector = verify_objc_selector_implementation(data, NATIVE_METAL_SELECTOR, label)
    if require_codesign:
        if codesign_runner is None:
            import subprocess

            def codesign_runner(args: list[str]) -> tuple[int, str]:
                try:
                    result = subprocess.run(args, capture_output=True, text=True, timeout=120)
                    return result.returncode, (result.stdout + result.stderr).strip()
                except OSError as error:
                    return 127, str(error)

        rc, output = codesign_runner(["/usr/bin/codesign", "--verify", "--strict", str(bundle)])
        if rc != 0:
            raise Phase2Error(f"{label}: codesign verification failed: {output[:200]}")
    return {
        "sha256": sha256_bytes(data),
        "selector": selector["selector"],
        "selector_implementation": selector,
        "codesign_verified": bool(require_codesign),
    }


# ---------------------------------------------------------------------------
# KC / prelink metadata helpers (pure logic)
# ---------------------------------------------------------------------------

def prelink_dependency_errors(
    prelink_entries: dict[str, dict[str, Any]], kc_entry_names: Iterable[str]
) -> list[str]:
    known = set(kc_entry_names)
    errors: list[str] = []
    for bundle_id, entry in sorted(prelink_entries.items()):
        libraries = entry.get("OSBundleLibraries") if isinstance(entry, dict) else None
        if not isinstance(libraries, dict):
            continue
        for library in sorted(libraries):
            if library not in prelink_entries and library not in known:
                errors.append(f"{bundle_id} -> {library}")
    return errors


def check_i2chid_personality(prelink_entries: dict[str, dict[str, Any]]) -> str:
    i2c = (prelink_entries.get("com.x1e.driver.I2CHID") or {}).get("IOKitPersonalities", {})
    if not isinstance(i2c, dict):
        raise Phase2Error("I2CHID personalities missing")
    expected = {
        "CFBundleIdentifier": "com.apple.iokit.IOHIDFamily",
        "IOClass": "IOHIDEventDriver",
        "IOProviderClass": "IOHIDInterface",
        "IOProbeScore": 3000,
        "VendorID": 10182,
        "ProductID": 291,
        "DigitizerCollectionDispatch": True,
        "DisplayIntegrated": True,
    }
    if "SnapI2CHIDBus" not in i2c or "X1EI2CHIDTouchEventDriver" not in i2c:
        raise Phase2Error("I2CHID personalities missing expected entries")
    personality = i2c["X1EI2CHIDTouchEventDriver"]
    if not isinstance(personality, dict):
        raise Phase2Error("I2CHID touch personality malformed")
    for key, value in expected.items():
        if personality.get(key) != value:
            raise Phase2Error(f"I2CHID touch personality mismatch on {key}")
    if i2c["SnapI2CHIDBus"].get("IOClass") != "SnapI2CHIDBus":
        raise Phase2Error("SnapI2CHIDBus personality mismatch")
    owners: list[tuple[str, str]] = []
    for bundle_id, entry in prelink_entries.items():
        personalities = entry.get("IOKitPersonalities") if isinstance(entry, dict) else None
        if not isinstance(personalities, dict):
            continue
        for pname, personality in personalities.items():
            if isinstance(personality, dict) and personality.get("VendorID") == 10182 and personality.get("ProductID") == 291:
                owners.append((bundle_id, pname))
    if len(owners) != 1:
        raise Phase2Error(f"touch personality match not unique: {len(owners)}")
    return "unique codeless touch personality verified"


# ---------------------------------------------------------------------------
# Secret / forbidden material scanning (metadata + reports, not tool source)
# ---------------------------------------------------------------------------

SECRET_SCAN_SUFFIXES = (".md", ".json", ".log", ".txt", ".toml", ".yaml", ".yml", ".plist")
_SECRET_PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("password-assignment", re.compile(r"(?i)\b(?:password|passwd)\s*[:=]\s*[A-Za-z0-9!@#$%^&*._-]{4,}")),
    ("ssid-bssid-assignment", re.compile(r"(?i)\b(?:ssid|bssid)\s*[:=]\s*[A-Za-z0-9:._-]{2,}")),
    ("serial-assignment", re.compile(r"(?i)\bserial(?:number)?\s*[:=]\s*[A-Z0-9]{8,}")),
    ("personal-user-path", re.compile(r"/Users/[A-Za-z][A-Za-z0-9._-]*")),
]


def scan_text_for_secrets(text: str) -> list[str]:
    hits: list[str] = []
    for name, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            hits.append(name)
    return hits


def scan_packet_for_secrets(packet_root: Path | str) -> list[str]:
    root = Path(packet_root)
    problems: list[str] = []
    for rel in walk_regular_files(root, ("",)):
        if rel.startswith("stage-deploy/"):
            continue
        if not rel.endswith(SECRET_SCAN_SUFFIXES):
            continue
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        hits = scan_text_for_secrets(text)
        if hits:
            problems.append(f"{rel}: {','.join(hits)}")
    return problems


def find_join_txt(root: Path | str, package_prefix: str = "package") -> list[str]:
    root_path = Path(root)
    scope = root_path / package_prefix if package_prefix else root_path
    if not scope.exists():
        return []
    hits = []
    for rel in walk_regular_files(root_path, (package_prefix + "/" if package_prefix else "",)):
        if Path(rel).name == "join.txt":
            hits.append(rel)
    return hits


# ---------------------------------------------------------------------------
# Shared small helpers for deployment validation
# ---------------------------------------------------------------------------

def is_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{64}", value))


# ---------------------------------------------------------------------------
# EFI Boot#### load option / device path parsing (Boot0001 target binding)
# ---------------------------------------------------------------------------

def efi_guid_canonical(raw: bytes) -> str:
    if len(raw) != 16:
        raise Phase2Error("EFI GUID must be 16 bytes")
    return str(uuid.UUID(bytes_le=raw)).lower()


def parse_efi_load_option(raw_variable: bytes) -> dict[str, Any]:
    """Parse an efivarfs Boot#### variable (4-byte attributes prefix + EFI_LOAD_OPTION)."""
    if not isinstance(raw_variable, (bytes, bytearray)) or len(raw_variable) < 10:
        raise Phase2Error("Boot#### variable too small")
    data = bytes(raw_variable[4:])
    attrs, path_len = struct.unpack_from("<IH", data, 0)
    pos = 6
    terminator = None
    while pos + 1 < len(data):
        if data[pos : pos + 2] == b"\x00\x00":
            terminator = pos
            break
        pos += 2
    if terminator is None:
        raise Phase2Error("Boot#### description missing UTF-16 NUL terminator")
    try:
        description = data[6:terminator].decode("utf-16le")
    except UnicodeDecodeError as error:
        raise Phase2Error(f"Boot#### description invalid UTF-16LE: {error}") from error
    dp_start = terminator + 2
    if dp_start + path_len > len(data):
        raise Phase2Error("Boot#### FilePathListLength exceeds variable size")
    device_path = data[dp_start : dp_start + path_len]
    optional_data = data[dp_start + path_len :]
    return {
        "attributes": attrs,
        "description": description,
        "device_path": device_path,
        "optional_data": optional_data,
    }


def parse_efi_device_path(device_path: bytes) -> list[dict[str, Any]]:
    if not device_path:
        raise Phase2Error("empty EFI device path")
    nodes: list[dict[str, Any]] = []
    pos = 0
    ended = False
    while pos + 4 <= len(device_path):
        node_type, sub_type = device_path[pos], device_path[pos + 1]
        (length,) = struct.unpack_from("<H", device_path, pos + 2)
        if length < 4 or pos + length > len(device_path):
            raise Phase2Error("malformed EFI device path node length")
        raw = device_path[pos : pos + length]
        nodes.append({"type": node_type, "subtype": sub_type, "length": length, "raw": raw})
        pos += length
        if node_type == 0x7F and sub_type == 0xFF:
            if length != 4:
                raise Phase2Error("malformed EFI device path end node")
            ended = True
            break
    if not ended:
        raise Phase2Error("EFI device path missing end node")
    if pos != len(device_path):
        raise Phase2Error("trailing bytes after EFI device path end node")
    return nodes


def verify_boot0001(
    raw_variable: bytes,
    partition_info: dict[str, Any],
    *,
    expected_file_path: str = REQUIRED_BOOT0001_PATH,
) -> dict[str, Any]:
    """Verify Boot0001 targets UniXNU on the specified ESP partition.

    The load-option description and optional data are never trusted for target
    identity: only the FilePath Media Device Path node and a Hard Drive Media
    Device Path node matching the target ESP's GPT partition UUID/number count.
    """
    if not isinstance(partition_info, dict):
        raise Phase2Error("target ESP partition identity missing")
    want_number = partition_info.get("partition_number")
    want_uuid = partition_info.get("partition_uuid")
    if not isinstance(want_number, int) or want_number <= 0:
        raise Phase2Error("target ESP partition number unavailable")
    if not isinstance(want_uuid, str) or not re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", want_uuid.lower()
    ):
        raise Phase2Error("target ESP partition UUID unavailable")
    load = parse_efi_load_option(raw_variable)
    nodes = parse_efi_device_path(load["device_path"])
    hd_nodes = [n for n in nodes if n["type"] == 4 and n["subtype"] == 1]
    fp_nodes = [n for n in nodes if n["type"] == 4 and n["subtype"] == 4]
    if len(hd_nodes) != 1:
        raise Phase2Error(f"expected exactly one Hard Drive device path node, got {len(hd_nodes)}")
    if len(fp_nodes) != 1:
        raise Phase2Error(f"expected exactly one FilePath device path node, got {len(fp_nodes)}")
    fp_raw = fp_nodes[0]["raw"]
    if len(fp_raw) < 8 or (len(fp_raw) - 4) % 2:
        raise Phase2Error("malformed FilePath device path node")
    try:
        file_text = fp_raw[4:].decode("utf-16le")
    except UnicodeDecodeError as error:
        raise Phase2Error(f"FilePath node invalid UTF-16LE: {error}") from error
    file_text = file_text.split("\x00", 1)[0].replace("/", "\\")
    expected_norm = expected_file_path.replace("/", "\\")
    if file_text.upper() != expected_norm.upper():
        raise Phase2Error(f"Boot0001 FilePath {file_text!r} != {expected_norm!r}")

    hd_raw = hd_nodes[0]["raw"]
    if len(hd_raw) < 42:
        raise Phase2Error("malformed Hard Drive device path node")
    part_number, part_start, part_size = struct.unpack_from("<IQQ", hd_raw, 4)
    signature = hd_raw[24:40]
    partition_format = hd_raw[40]
    signature_type = hd_raw[41]
    if partition_format != 2 or signature_type != 2:
        raise Phase2Error(
            f"Boot0001 Hard Drive node is not GPT GUID (format={partition_format}, signature_type={signature_type})"
        )
    if part_number != want_number:
        raise Phase2Error(f"Boot0001 partition number {part_number} != target {want_number}")
    got_uuid = efi_guid_canonical(signature)
    if got_uuid != want_uuid.lower():
        raise Phase2Error(f"Boot0001 partition GUID {got_uuid} != target {want_uuid.lower()}")
    return {
        "partition_number": part_number,
        "partition_uuid": got_uuid,
        "partition_start_lba": part_start,
        "partition_size_lba": part_size,
        "file_path": file_text,
    }


def check_allowed_relative(rel: str) -> str:
    validate_relpath(rel)
    return rel


def path_allowed_for_write(rel: str) -> bool:
    return rel in PAYLOAD_ALLOWLIST
