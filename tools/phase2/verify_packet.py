#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Phase-2 offline verifier (V2 artifacts + sealed packet contract).

Read-only and device-free. In v2 mode it validates the packaged artifacts
(trustcache, NativeMetal selector implementation, KC keep/membership, addon
directory, bootargs template, secret/join scans). In sealed mode it
additionally validates the payload/outer manifest layering, deployment
contract, build-info and gates, tooling copies and negative fixtures.
"""
from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
from pathlib import Path
from typing import Any, Callable

from phase2_common import (
    FROZEN_PHASE1_MANIFEST_FILES,
    FROZEN_PHASE1_MANIFEST_SHA256,
    FROZEN_TRUSTCACHE_SHA256,
    G0_BASELINE_HEAD,
    LIVE_BASELINE_ESP,
    NATIVE_METAL_BINARY_REL,
    NATIVE_METAL_SHA256,
    PAYLOAD_ALLOWLIST,
    Phase2Error,
    check_i2chid_personality,
    find_join_txt,
    is_sha256_hex,
    load_manifest,
    parse_trustcache,
    prelink_dependency_errors,
    resolve_under,
    scan_packet_for_secrets,
    sha256_file,
    sha256_bytes,
    validate_relpath,
    verify_frozen_trustcache,
    verify_manifest_tree,
    verify_native_metal_bundle,
    verify_trustcache_executable_mapping,
    walk_regular_files,
)

REQUIRED_PACKAGE_FILES = (
    "package/config/unixnu.toml",
    "package/efi/UniXNU.efi",
    "package/efi/DarwinBoot.efi",
    "package/kernel/kc-x1e.macho",
    "package/kernel/kc-x1e.macho.adt",
    "package/kernel/kc-x1e.macho.gpuaddon",
    "package/kernel/kc-x1e.macho.trustcache",
    "package/kernel/kernel-x1e-kc.macho",
    "package/userland/native-metal/NativeAdrenoMetalV2.bundle/Contents/MacOS/NativeAdrenoMetalV2",
    "package/userland/ane/x1e-aned",
    "package/userland/ane/x1e-npud",
    "package/userland/ane/x1e-ane-stat",
    "package/userland/ane/libcdsprpc.dylib",
    "package/userland/ane/live-text",
    "package/userland/ane/install-aned.sh",
    "package/userland/ane/rollback-aned.sh",
    "package/userland/ane/x1e-ane-bootstrap.sh",
    "package/userland/ane/x1e-npud-start.sh",
    "package/userland/ane/com.x1e.aned.plist",
    "package/userland/ane/com.x1e.npud.plist",
    "package/userland/audio/X1EAudio.driver/Contents/Info.plist",
    "package/userland/audio/X1EAudio.driver/Contents/MacOS/X1EAudio",
    "package/userland/video/x1e-vt-encoderd",
    "package/userland/rounded-corners/X1ERoundedCorners.app/Contents/MacOS/X1ERoundedCorners",
    "package/userland/clock-floor/x1e-clock-floor.sh",
    "package/userland/macos-prefs/x1e-airplay-defaults.py",
    "package/userland/macos-prefs/x1e-disabled-jobs.py",
)

TOOLING_FILES = (
    "phase2_common.py",
    "phase2_host.py",
    "verify_packet.py",
    "verify-build.sh",
    "install_phase2_live.py",
    "install-phase2-live.sh",
    "rollback_phase2_live.py",
    "rollback-phase2-live.sh",
    "verify_on_device.py",
    "verify-on-device.sh",
    "test_phase2_tools.py",
    "preflight-v2-inputs.sh",
    "phase2-build-capture.sh",
    "README.md",
    "HUMAN-DIAGNOSTICS.md",
)

REQUIRED_MANDATORY_GATES = (
    "frozen-phase1-manifest",
    "baseline-host-tests",
    "v1-full",
    "bootargs-template",
    "pins-audit",
    "single-clean-build",
    "v2-artifacts",
    "trustcache-executable-mapping",
    "negative-fixtures",
    "tooling-hashes",
    "manifest-seal",
    "deployment-contract",
    "source-state",
    "secret-scan",
    "p2-00-approval",
)

# Claims that cannot be proven by an offline artifact/log verifier are kept
# explicitly outside automated PASS gates.  The human reviewer must confirm
# them before authorizing deployment.
REQUIRED_MANUAL_GATES = ("manual-build-provenance",)
MANUAL_ATTESTATION_CLAIMS = (
    "fresh_vm_tree_at_frozen_head",
    "same_vm_shell_context_for_preflight_and_build",
    "offline_no_default_route_before_preflight_and_build",
    "single_attempt_marker_created_once_before_prepare_tree",
    "build_count_one_and_command_exit_codes_zero",
    "vm_identity_toolchain_and_command_environment",
)
BUILD_LOG_SECTIONS = ("preflight", "prepare-tree", "build-kc", "artifacts")
BUILD_LOG_REQUIRED_ARTIFACTS = {
    "kc-x1e.macho": "package/kernel/kc-x1e.macho",
    "kc-x1e.macho.adt": "package/kernel/kc-x1e.macho.adt",
    "kc-x1e.macho.gpuaddon": "package/kernel/kc-x1e.macho.gpuaddon",
    "kc-x1e.macho.trustcache": "package/kernel/kc-x1e.macho.trustcache",
}
# Exact PASS labels/values emitted by the reviewed
# local-recovery/26c62/v2-env-20261228/preflight-v2-inputs.sh, in output order.
# The dynamic ath12k object count must be an integer >= 100.
PREFLIGHT_EXPECTED_CHECKS = (
    r"config/machine\.env all 10 fields populated \(values not printed\)",
    r"Apple 27\.3 vma2 kernelcache \(build/26C62/kc-26C62-vma2\.bin\) \(96d4d0ca6f528aebf92d6ed4cd6c0abce454d044f85d0c89cb117187ff771c3c\)",
    r"27\.3 trustcache generated from IPSW",
    r"USB4 firmware \(build/usb4/x1e-usb4-uc\.bin\) \(cd4f5929b51f2dbb0b583693ff8d024521c87f0d2e45c7adc142fed976650b99\)",
    r"IONetworkingFamily-188 headers \(no implicit clone\)",
    r"pinned lenzhang xhci-abi\.py",
    r"pinned lenzhang xHCI ABI JSON",
    r"lenzhang ref pinned at 223b22c",
    r"ath12k src base 61c3fac",
    r"ath12k locked Linux sources",
    r"ath12k locked FreeBSD sources",
    r"ath12k locked wpa_supplicant sources",
    r"ath12k source-lock verification output",
    r"ath12k objects built \((\d+) \.o\)",
    r"no build/stage5-wifi/join\.txt",
    r"DVM out/k27/xnu baseline tree \(2681bf7\)",
    r"DVM platform ArmCpu source",
    r"DVM platform ArmDTPlatform source",
    r"DVM fakeroot/libfirehose_kernel",
    r"DVM gunyah-linux\.mk",
    r"DVM k27/iig present",
    r"DVM KDK headers",
    r"DVM Linux toolchain config",
    r"DVM bin26 kernel compiler adapters",
    r"DVM AppleClang tools",
    r"DVM MacOSX26\.1\.sdk",
    r"iPhoneOS26\.5 SDK \(kernel adapter\)",
    r"DVM out/kc/kc27\.bin",
    r"MACOS_SDK points at DVM SDK",
    r"Linux v7\.3\.8 ov02c10\.c \(dad178adde33b0c5f5e179830187e2a42bddb7fa40686ce1a7b906caf14346d3\)",
    r"Linux v7\.3\.8 camss-csiphy-3ph-1-0\.c \(7b1fc8f45d02bd861455ab90ca509e3a688e1714290121e6f7319c8a10091d71\)",
    r"Linux source root identifies as 7\.3\.8",
    r"WCN7850 amss\.bin",
    r"WCN7850 m3\.bin",
    r"WCN7850 board-2\.bin",
    r"QCA BT firmware dir",
    r"QCA hmtbtfw20\.tlv",
    r"83ED GPU zap firmware",
    r"GPU GMU firmware",
    r"GPU SQE firmware",
)
# Rounds 001-003 were the original cap; user-authorized remediation reopened
# P2-00 for block-by-block fixes with explicit re-review (bounded ceiling).
MAX_APPROVAL_REVIEW_ROUND = 18

R1C_SYMBOLS = {
    "_x1e_gpu_dcvs_kick",
    "_x1e_get_cpu_busy_idle",
    "_x1e_gpu_thermal_max_opp",
    "_x1e_cpu_peak_update_ns",
    "_x1e_protect_boost_allowed",
    "_x1e_protect_experiment_stopped",
    "_x1e_protect_generation",
}


def _gate(
    gate_id: str,
    expected: str,
    observed: str,
    status: str,
    *,
    required: bool = True,
    evidence: str = "",
) -> dict[str, Any]:
    return {
        "id": gate_id,
        "expected": expected,
        "observed": observed,
        "status": status,
        "required_for_release": required,
        "evidence": evidence,
    }


def _run(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None, timeout: int = 300) -> tuple[int, str]:
    try:
        result = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.returncode, (result.stdout + result.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as error:
        return 127, str(error)


def check_required_files(packet: Path) -> dict[str, Any]:
    missing = [rel for rel in REQUIRED_PACKAGE_FILES if not (packet / rel).is_file()]
    if missing:
        return _gate("required-files", "all required package files present", f"missing: {missing}", "FAIL")
    return _gate("required-files", "all required package files present", f"{len(REQUIRED_PACKAGE_FILES)} files present", "PASS")


def check_trustcache(packet: Path) -> dict[str, Any]:
    path = packet / "package/kernel/kc-x1e.macho.trustcache"
    try:
        data = path.read_bytes()
        summary = verify_frozen_trustcache(data)
        return _gate(
            "trustcache",
            "byte-identical e005bbf6..., 4 modules, 18810 entries, both custom CDHashes mapped",
            json.dumps(summary, sort_keys=True),
            "PASS",
            evidence="package/kernel/kc-x1e.macho.trustcache",
        )
    except Exception as error:
        return _gate(
            "trustcache",
            "byte-identical e005bbf6..., 4 modules, 18810 entries, both custom CDHashes mapped",
            str(error),
            "FAIL",
        )


def check_trustcache_mapping(
    packet: Path,
    menubar_app: str | None,
    *,
    codesign_runner: Callable[[list[str]], tuple[int, str]] | None = None,
) -> dict[str, Any]:
    if not menubar_app:
        return _gate(
            "trustcache-executable-mapping",
            "both custom trustcache CDHashes match a real signed MenuBarAgent executable mapping",
            "BLOCKED: --menubar-app mapping executable not supplied",
            "BLOCKED",
            evidence="provide patched 27.3 MenuBarAgent.app generated from local System volume",
        )
    try:
        tc_data = (packet / "package/kernel/kc-x1e.macho.trustcache").read_bytes()
        summary = verify_trustcache_executable_mapping(
            tc_data, menubar_app, codesign_runner=codesign_runner
        )
        return _gate(
            "trustcache-executable-mapping",
            "both custom trustcache CDHashes match a real signed MenuBarAgent executable mapping",
            json.dumps(summary, sort_keys=True),
            "PASS",
            evidence="--menubar-app codesign -d --arch arm64e/arm64e.x1",
        )
    except Exception as error:
        return _gate(
            "trustcache-executable-mapping",
            "both custom trustcache CDHashes match a real signed MenuBarAgent executable mapping",
            str(error),
            "FAIL",
        )


def check_native_metal(
    packet: Path,
    *,
    require_codesign: bool = True,
    codesign_runner: Callable[[list[str]], tuple[int, str]] | None = None,
) -> dict[str, Any]:
    bundle = packet / "package/userland/native-metal/NativeAdrenoMetalV2.bundle"
    try:
        summary = verify_native_metal_bundle(
            bundle,
            expected_sha256=NATIVE_METAL_SHA256,
            require_codesign=require_codesign,
            codesign_runner=codesign_runner,
        )
        return _gate(
            "native-metal",
            "binary 115dd68c..., codesign strict, ObjC selector supportsExtendedXR10Formats with executable implementation",
            json.dumps(summary, sort_keys=True),
            "PASS",
            evidence=NATIVE_METAL_BINARY_REL,
        )
    except Exception as error:
        return _gate(
            "native-metal",
            "binary 115dd68c..., codesign strict, ObjC selector supportsExtendedXR10Formats with executable implementation",
            str(error),
            "FAIL",
        )


def _find_dvm_dir(repo: Path | None, dvm_dir: str | None) -> Path | None:
    candidates = []
    if dvm_dir:
        candidates.append(Path(dvm_dir))
    if repo:
        candidates.append(repo.parent / "macOS-DroidVM")
        candidates.append(repo / ".." / "macOS-DroidVM")
    for candidate in candidates:
        if (candidate / "scripts/fileset_kc.py").is_file():
            return candidate.resolve()
    return None


def _apple_kc_path(repo: Path | None, apple_kc: str | None) -> Path | None:
    if apple_kc:
        p = Path(apple_kc)
        return p if p.is_file() else None
    if repo:
        p = repo / "build/26C62/kc-26C62-vma2.bin"
        if p.is_file():
            return p
    return None


def inspect_kc(
    packet: Path,
    *,
    repo: Path | None,
    dvm_dir: str | None = None,
    apple_kc: str | None = None,
) -> dict[str, Any]:
    kc_path = packet / "package/kernel/kc-x1e.macho"
    if not kc_path.is_file():
        return _gate("kc-metadata", "KC keep/membership/dependency/personality/R1c checks", "missing KC", "FAIL")
    dvm = _find_dvm_dir(repo, dvm_dir)
    if dvm is None:
        return _gate("kc-metadata", "KC keep/membership/dependency/personality/R1c checks", "DVM fileset_kc.py unavailable", "BLOCKED")
    sys.path.insert(0, str(dvm / "scripts"))
    try:
        from fileset_kc import Kernelcache  # type: ignore

        data = kc_path.read_bytes()
        kc = Kernelcache(data)
        entries = set(kc.entries)
        keep_errors: list[str] = []
        if repo and (repo / "tools/stage1-kc/kc-keep-x1e.txt").is_file():
            keep = [
                line.strip()
                for line in (repo / "tools/stage1-kc/kc-keep-x1e.txt").read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
            keep_errors = [name for name in keep if name not in entries]
        section = next((s for s in kc.segments if s["name"] == "__PRELINK_INFO"), None)
        if not section or not section.get("sections"):
            raise Phase2Error("__PRELINK_INFO missing")
        plist_section = section["sections"][0]
        plist_bytes = kc.data[plist_section["fileoff"] : plist_section["fileoff"] + plist_section["size"]].split(b"\0", 1)[0]
        prelink = {
            e.get("CFBundleIdentifier", ""): e
            for e in plistlib.loads(plist_bytes).get("_PrelinkInfoDictionary", [])
        }
        required_entries = [
            "com.apple.driver.AppleUSBAudio",
            "com.apple.iokit.IOUSBHostFamily",
            "com.apple.iokit.IOAudioFamily",
            "com.apple.driver.AppleAudioClockLibs",
            "com.apple.driver.usb.AppleUSBHostDeviceSupport",
            "com.x1e.driver.Camera",
            "com.x1e.driver.I2CHID",
            "com.x1e.driver.Wifi",
            "com.x1e.driver.Usb4",
            "com.apple.filesystems.smbfs",
            "com.apple.filesystems.nfs",
        ]
        missing_entries = [name for name in required_entries if name not in entries]
        dependency_errors = prelink_dependency_errors(prelink, entries)
        check_i2chid_personality(prelink)
        kernel = kc.macho("com.apple.kernel")
        symbols = {name for name, _, section_name, _, value in kc.symbols(kernel) if section_name and value}
        missing_r1c = sorted(R1C_SYMBOLS - symbols)
        if keep_errors or missing_entries or dependency_errors or missing_r1c:
            return _gate(
                "kc-metadata",
                "KC keep list, required USB audio/camera/SMB/NFS entries, dependency closure, I2CHID personality, R1c symbols",
                f"keep_missing={keep_errors} entries_missing={missing_entries} deps={dependency_errors[:5]} r1c_missing={missing_r1c}",
                "FAIL",
            )
        summary = {
            "entries": len(entries),
            "keep": len(keep) if repo and (repo / "tools/stage1-kc/kc-keep-x1e.txt").is_file() else "n/a",
            "prelink": len(prelink),
            "r1c_symbols": len(R1C_SYMBOLS),
            "smb_nfs_closure": "ok",
            "i2chid_personality": "unique",
        }
        return _gate(
            "kc-metadata",
            "KC keep list, required USB audio/camera/SMB/NFS entries, dependency closure, I2CHID personality, R1c symbols",
            json.dumps(summary, sort_keys=True),
            "PASS",
            evidence=str(kc_path.relative_to(packet)),
        )
    except Exception as error:
        return _gate(
            "kc-metadata",
            "KC keep list, required USB audio/camera/SMB/NFS entries, dependency closure, I2CHID personality, R1c symbols",
            str(error),
            "FAIL",
        )


def check_verify_26c60(
    packet: Path,
    *,
    repo: Path | None,
    dvm_dir: str | None = None,
    apple_kc: str | None = None,
) -> dict[str, Any]:
    if repo is None or not (repo / "tools/stage1-kc/verify_26c60.py").is_file():
        return _gate("verify_26c60", "repo verify_26c60.py passes on packaged KC", "repo unavailable", "BLOCKED")
    dvm = _find_dvm_dir(repo, dvm_dir)
    if dvm is None:
        return _gate("verify_26c60", "repo verify_26c60.py passes on packaged KC", "DVM unavailable", "BLOCKED")
    kc = packet / "package/kernel/kc-x1e.macho"
    source = _apple_kc_path(repo, apple_kc)
    cmd = [sys.executable, "-B", str(repo / "tools/stage1-kc/verify_26c60.py"), str(kc), "--usb4-u1"]
    if source is not None:
        cmd += ["--apple-kc", str(source)]
    env = dict(os.environ)
    env["DVM_DIR"] = str(dvm)
    rc, output = _run(cmd, env=env)
    if rc == 0:
        return _gate(
            "verify_26c60",
            "repo verify_26c60.py passes on packaged KC",
            "rc=0; " + output.splitlines()[-1][:200] if output else "rc=0",
            "PASS",
        )
    return _gate("verify_26c60", "repo verify_26c60.py passes on packaged KC", f"rc={rc}: {output[-300:]}", "FAIL")


def check_addon(packet: Path) -> dict[str, Any]:
    path = packet / "package/kernel/kc-x1e.macho.gpuaddon"
    try:
        data = path.read_bytes()
        if len(data) < 28 or data[:8] != b"NGPUADD2" or data[8:12] != b"X1EW":
            raise Phase2Error("bad NGPUADD2 header")
        count, total = struct.unpack_from("<IQ", data, 12)
        if count == 0 or count > 64:
            raise Phase2Error(f"unexpected addon count {count}")
        at = 24
        names = []
        for _ in range(count):
            if at + 64 > len(data):
                raise Phase2Error("truncated addon directory")
            name = data[at : at + 48].split(b"\0", 1)[0].decode("utf-8", "replace")
            off, size = struct.unpack_from("<QQ", data, at + 48)
            if off + size > len(data):
                raise Phase2Error("addon entry outside file")
            names.append(name)
            at += 64
        if "join.txt" in names:
            raise Phase2Error("join.txt entry present in gpuaddon")
        return _gate(
            "addon-directory",
            "NGPUADD2 directory valid and contains no join.txt",
            f"addon_count={count} total={total} join_txt=absent",
            "PASS",
        )
    except Exception as error:
        return _gate("addon-directory", "NGPUADD2 directory valid and contains no join.txt", str(error), "FAIL")


def check_bootargs(packet: Path, repo: Path | None) -> dict[str, Any]:
    template = packet / "package/config/unixnu.toml"
    if repo is None or not (repo / "tools/check-bootargs-len.py").is_file():
        return _gate("bootargs-template", "bootargs template <= 1023 bytes", "repo check tool unavailable", "BLOCKED")
    rc, output = _run([sys.executable, str(repo / "tools/check-bootargs-len.py"), str(template)], cwd=repo)
    if rc == 0:
        return _gate("bootargs-template", "bootargs template <= 1023 bytes", output[:200], "PASS")
    return _gate("bootargs-template", "bootargs template <= 1023 bytes", f"rc={rc}: {output[:200]}", "FAIL")


def check_hygiene(packet: Path) -> list[dict[str, Any]]:
    gates: list[dict[str, Any]] = []
    joins = find_join_txt(packet, "package")
    gates.append(
        _gate(
            "no-join-txt",
            "no join.txt under package/",
            "none" if not joins else f"present: {joins}",
            "PASS" if not joins else "FAIL",
        )
    )
    leaks = scan_packet_for_secrets(packet)
    gates.append(
        _gate(
            "secret-scan",
            "no credential/SSID/BSSID/serial/personal-path leak pattern in packet metadata",
            "clean" if not leaks else "; ".join(leaks[:5]),
            "PASS" if not leaks else "FAIL",
        )
    )
    return gates


def check_tooling_syntax(packet: Path, require_present: bool) -> dict[str, Any]:
    stage = packet / "stage-deploy"
    missing = [name for name in TOOLING_FILES if not (stage / name).is_file()]
    if missing:
        status = "FAIL" if require_present else "BLOCKED"
        return _gate("tooling-files", "reviewed Phase-2 tooling copies present", f"missing: {missing}", status)
    extra = []
    if require_present:
        actual = set()
        for dirpath, dirnames, filenames in os.walk(stage, followlinks=False):
            for dirname in dirnames:
                if (Path(dirpath) / dirname).is_symlink():
                    return _gate("tooling-files", "reviewed Phase-2 tooling copies present", f"symlink dir: {dirname}", "FAIL")
            for filename in filenames:
                full = Path(dirpath) / filename
                if full.is_symlink():
                    return _gate("tooling-files", "reviewed Phase-2 tooling copies present", f"symlink file: {filename}", "FAIL")
                actual.add(full.relative_to(stage).as_posix())
        extra = sorted(actual - set(TOOLING_FILES))
        if extra:
            return _gate("tooling-files", "reviewed Phase-2 tooling copies present", f"unexpected extra files: {extra}", "FAIL")
    errors: list[str] = []
    for name in TOOLING_FILES:
        path = stage / name
        if name.endswith(".py"):
            try:
                compile(path.read_text(encoding="utf-8"), str(path), "exec")
            except Exception as error:
                errors.append(f"{name}: {error}")
        elif name.endswith(".sh"):
            rc, out = _run(["bash", "-n", str(path)])
            if rc != 0:
                errors.append(f"{name}: {out[:120]}")
    if errors:
        return _gate("tooling-files", "reviewed Phase-2 tooling copies present", "; ".join(errors), "FAIL")
    return _gate("tooling-files", "reviewed Phase-2 tooling copies present", f"{len(TOOLING_FILES)} files syntax OK", "PASS")


def check_tooling_commit(packet: Path, repo: Path, commit: str) -> dict[str, Any]:
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        return _gate(
            "tooling-hashes",
            "stage-deploy copies match reviewed P2-00 commit bytes",
            f"malformed tooling commit {commit!r}",
            "FAIL",
        )
    rc, kind = _run(["git", "-C", str(repo), "cat-file", "-t", commit], timeout=30)
    if rc != 0 or kind.strip() != "commit":
        return _gate(
            "tooling-hashes",
            "stage-deploy copies match reviewed P2-00 commit bytes",
            f"tooling commit {commit} not found in repo",
            "FAIL",
        )
    rc, subject = _run(["git", "-C", str(repo), "log", "-1", "--format=%s", commit], timeout=30)
    if rc != 0 or not subject.strip().startswith("fix(x1e): [P2-00] "):
        return _gate(
            "tooling-hashes",
            "stage-deploy copies match reviewed P2-00 commit bytes",
            f"tooling commit {commit} is not a P2-00 fix commit: {subject[:120]!r}",
            "FAIL",
        )
    rc, _anc = _run(["git", "-C", str(repo), "merge-base", "--is-ancestor", commit, "HEAD"], timeout=30)
    if rc != 0:
        return _gate(
            "tooling-hashes",
            "stage-deploy copies match reviewed P2-00 commit bytes",
            f"tooling commit {commit} is not an ancestor of HEAD",
            "FAIL",
        )
    stage = packet / "stage-deploy"
    mismatches: list[str] = []
    for name in TOOLING_FILES:
        proc = subprocess.run(
            ["git", "-C", str(repo), "show", f"{commit}:tools/phase2/{name}"],
            capture_output=True,
            timeout=60,
        )
        if proc.returncode != 0:
            mismatches.append(f"{name}: not in commit")
            continue
        local = stage / name
        if not local.is_file():
            mismatches.append(f"{name}: missing copy")
            continue
        if local.read_bytes() != proc.stdout:
            mismatches.append(f"{name}: differs from reviewed commit")
    if mismatches:
        return _gate("tooling-hashes", "stage-deploy copies match reviewed P2-00 commit bytes", "; ".join(mismatches), "FAIL")
    return _gate(
        "tooling-hashes",
        "stage-deploy copies match reviewed P2-00 commit bytes",
        f"{len(TOOLING_FILES)} files byte-identical at reviewed P2-00 commit {commit}",
        "PASS",
    )


def check_source_state(repo: Path, expected_commit: str | None) -> dict[str, Any]:
    rc, head = _run(["git", "-C", str(repo), "rev-parse", "HEAD"])
    if rc != 0:
        return _gate("source-state", "clean frozen HEAD with only [P2-xx] commits", "git rev-parse failed", "FAIL")
    head = head.strip()
    if not isinstance(expected_commit, str) or not re.fullmatch(r"[0-9a-f]{40}", expected_commit):
        return _gate("source-state", "clean frozen HEAD with only [P2-xx] commits", "missing/malformed source_commit in build-info", "FAIL")
    if head != expected_commit:
        return _gate("source-state", "clean frozen HEAD with only [P2-xx] commits", f"HEAD {head} != {expected_commit}", "FAIL")
    rc, status = _run(["git", "-C", str(repo), "status", "--porcelain=v1"])
    if rc != 0 or status.strip():
        return _gate("source-state", "clean frozen HEAD with only [P2-xx] commits", f"worktree dirty: {status[:200]}", "FAIL")
    for ancestor in (
        "58707bfdbc8dfa29648021209bf24f65d5ea3d59",
        "da55b5cdbea65f74ef35663b34361dd8e0fed033",
        "1ed5488f39319d79c08238d4ddcdf43acda2d70c",
        "118c510b201d54331855e520e7b528ac19b7fdf8",
        "df8a69f95265de1234f82abe1f7c418105cc43ac",
    ):
        rc, _ = _run(["git", "-C", str(repo), "merge-base", "--is-ancestor", ancestor, "HEAD"])
        if rc != 0:
            return _gate("source-state", "clean frozen HEAD with only [P2-xx] commits", f"missing ancestor {ancestor[:8]}", "FAIL")
    rc, log = _run(["git", "-C", str(repo), "log", "--format=%H %s", "df8a69f95265de1234f82abe1f7c418105cc43ac..HEAD"])
    if rc != 0:
        return _gate("source-state", "clean frozen HEAD with only [P2-xx] commits", "git log failed", "FAIL")
    lines = [ln for ln in log.splitlines() if ln.strip()]
    if not lines:
        return _gate("source-state", "clean frozen HEAD with only [P2-xx] commits", "no item commits after df8a69f", "FAIL")
    bad = [ln for ln in lines if not re.match(r"^[0-9a-f]{40} fix\(x1e\): \[P2-\d\d\] ", ln)]
    if bad:
        return _gate("source-state", "clean frozen HEAD with only [P2-xx] commits", f"unowned commits: {bad[:3]}", "FAIL")
    rc, diffcheck = _run(["git", "-C", str(repo), "diff", "--check", "da55b5cdbea65f74ef35663b34361dd8e0fed033..HEAD"])
    if rc != 0:
        return _gate("source-state", "clean frozen HEAD with only [P2-xx] commits", f"git diff --check failed: {diffcheck[:200]}", "FAIL")
    return _gate(
        "source-state",
        "clean frozen HEAD with only [P2-xx] commits",
        f"HEAD={head} commits={len(lines)} clean diff-check=OK",
        "PASS",
    )


def check_payload_manifest(packet: Path) -> dict[str, Any]:
    try:
        entries = verify_manifest_tree(
            packet,
            "manifest-payload.sha256",
            label="manifest-payload",
            scope_prefixes=("package/",),
            exact_files=True,
        )
        return _gate(
            "payload-manifest",
            "manifest-payload.sha256 covers exact package/ files and hashes match",
            f"{len(entries)} payload files verified",
            "PASS",
        )
    except Exception as error:
        return _gate(
            "payload-manifest",
            "manifest-payload.sha256 covers exact package/ files and hashes match",
            str(error),
            "FAIL",
        )


def check_outer_manifest(packet: Path) -> dict[str, Any]:
    try:
        entries = verify_manifest_tree(
            packet,
            "manifest-packet.sha256",
            label="manifest-packet",
            scope_prefixes=("",),
            exact_files=True,
        )
        required = {"manifest-payload.sha256", "deployment.json", "build-info.json", "gates.json"}
        missing = sorted(required - set(entries))
        if missing:
            raise Phase2Error(f"outer manifest missing required files: {missing}")
        if not any(rel.startswith("stage-deploy/") for rel in entries):
            raise Phase2Error("outer manifest has no stage-deploy tooling")
        digest = sha256_file(packet / "manifest-packet.sha256")
        return _gate(
            "outer-manifest",
            "manifest-packet.sha256 covers exact packet files and hashes match",
            f"{len(entries)} files verified; digest={digest}",
            "PASS",
            evidence="manifest-packet.sha256",
        )
    except Exception as error:
        return _gate(
            "outer-manifest",
            "manifest-packet.sha256 covers exact packet files and hashes match",
            str(error),
            "FAIL",
        )


def check_deployment_contract(packet: Path) -> dict[str, Any]:
    try:
        from install_phase2_live import load_plan

        outer_digest = sha256_file(packet / "manifest-packet.sha256")
        plan = load_plan(packet, outer_digest)
        return _gate(
            "deployment-contract",
            "sealed deployment.json validated (READY, writes/baseline/trustcache/preserve)",
            f"release={plan.deployment.get('release_id')} writes={[w['esp_path'] for w in plan.writes]}",
            "PASS",
        )
    except Exception as error:
        return _gate(
            "deployment-contract",
            "sealed deployment.json validated (READY, writes/baseline/trustcache/preserve)",
            str(error),
            "FAIL",
        )


def check_build_info(
    packet: Path,
    deployment: dict[str, Any] | None = None,
    tooling_commit: str | None = None,
) -> dict[str, Any]:
    try:
        info = json.loads((packet / "build-info.json").read_text(encoding="utf-8"))
        if not isinstance(info, dict):
            raise Phase2Error("build-info.json not an object")
        if info.get("format") != "x1e-phase2-build-info-v1":
            raise Phase2Error("build-info format must be x1e-phase2-build-info-v1")
        required = (
            "release_id",
            "source_commit",
            "source_clean",
            "build_count",
            "build_attempted",
            "tooling_source_commit",
            "staged_trustcache_sha256_before",
            "staged_trustcache_sha256_after",
            "inputs",
            "build_vm",
            "build_command",
            "prepare_tree_exit",
            "build_kc_exit",
            "build_log",
            "build_log_sha256",
            "v1_test_count",
            "g0_baseline_head",
            "artifacts",
            "tooling",
            "manual_attestations",
        )
        missing = [key for key in required if key not in info]
        if missing:
            raise Phase2Error(f"missing keys: {missing}")
        if not isinstance(info["release_id"], str) or not info["release_id"].strip():
            raise Phase2Error("release_id must be non-empty")
        if not isinstance(info["source_commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", info["source_commit"]):
            raise Phase2Error("source_commit must be a full 40-hex commit")
        if not isinstance(info["tooling_source_commit"], str) or not re.fullmatch(
            r"[0-9a-f]{40}", info["tooling_source_commit"]
        ):
            raise Phase2Error("tooling_source_commit must be a full 40-hex commit")
        if tooling_commit is not None and info["tooling_source_commit"] != tooling_commit:
            raise Phase2Error("tooling_source_commit != explicit reviewed P2-00 commit")
        if info["build_count"] != 1 or isinstance(info["build_count"], bool):
            raise Phase2Error("build_count must be exactly 1")
        if info["build_attempted"] is not True:
            raise Phase2Error("build_attempted must be true")
        if info["source_clean"] is not True:
            raise Phase2Error("source_clean must be true")
        if info["prepare_tree_exit"] != 0 or info["build_kc_exit"] != 0:
            raise Phase2Error("build exit codes must both be 0")
        if not isinstance(info["build_command"], str) or not info["build_command"].strip():
            raise Phase2Error("build_command must be non-empty")
        if not isinstance(info["build_vm"], dict) or not info["build_vm"]:
            raise Phase2Error("build_vm identity must be non-empty object")
        for key in ("staged_trustcache_sha256_before", "staged_trustcache_sha256_after"):
            if info[key] != FROZEN_TRUSTCACHE_SHA256:
                raise Phase2Error(f"{key} != frozen trustcache hash")
        inputs = info["inputs"]
        if not isinstance(inputs, dict) or not inputs:
            raise Phase2Error("inputs inventory must be non-empty object")
        if inputs.get("staged_trustcache_sha256") != FROZEN_TRUSTCACHE_SHA256:
            raise Phase2Error("inputs.staged_trustcache_sha256 != frozen trustcache hash")
        if inputs.get("frozen_phase1_manifest_sha256") != FROZEN_PHASE1_MANIFEST_SHA256:
            raise Phase2Error("inputs.frozen_phase1_manifest_sha256 mismatch")
        if info["g0_baseline_head"] != G0_BASELINE_HEAD:
            raise Phase2Error("g0_baseline_head mismatch")
        if not isinstance(info["v1_test_count"], int) or isinstance(info["v1_test_count"], bool) or info["v1_test_count"] < 106:
            raise Phase2Error("v1_test_count must be an integer >= 106")
        if not is_sha256_hex(info["build_log_sha256"]):
            raise Phase2Error("build_log_sha256 malformed")
        log_path = resolve_under(packet, info["build_log"])
        if not log_path.is_file() or sha256_file(log_path) != info["build_log_sha256"]:
            raise Phase2Error("build_log missing or sha256 mismatch")
        if deployment is not None:
            if deployment.get("release_id") != info["release_id"]:
                raise Phase2Error("build-info release_id != deployment release_id")
            if deployment.get("source_commit") != info["source_commit"]:
                raise Phase2Error("build-info source_commit != deployment source_commit")
            if deployment.get("artifact_dir") != packet.name:
                raise Phase2Error(
                    f"deployment artifact_dir {deployment.get('artifact_dir')!r} != packet directory {packet.name!r}"
                )
        artifacts = info["artifacts"]
        if not isinstance(artifacts, dict) or not artifacts:
            raise Phase2Error("artifacts must be a non-empty object")
        for rel in (
            "package/kernel/kc-x1e.macho",
            "package/kernel/kc-x1e.macho.adt",
            "package/kernel/kc-x1e.macho.gpuaddon",
            "package/kernel/kc-x1e.macho.trustcache",
        ):
            if rel not in artifacts:
                raise Phase2Error(f"artifacts missing {rel}")
        for rel, entry in artifacts.items():
            if not isinstance(entry, dict) or not is_sha256_hex(entry.get("sha256")):
                raise Phase2Error(f"malformed artifact record: {rel}")
            path = resolve_under(packet, rel)
            if sha256_file(path) != entry["sha256"] or path.stat().st_size != entry.get("bytes"):
                raise Phase2Error(f"artifact hash/size mismatch in build-info: {rel}")
        if deployment is not None:
            for write in deployment.get("writes", []):
                rel = write.get("staged_path")
                entry = artifacts.get(rel)
                if not isinstance(entry, dict) or entry.get("sha256") != write.get("new_sha256") or entry.get("bytes") != write.get("bytes"):
                    raise Phase2Error(f"build-info artifact does not match deployment write: {rel}")
        tooling = info["tooling"]
        if not isinstance(tooling, dict) or set(tooling) != set(TOOLING_FILES):
            raise Phase2Error("build-info tooling must list exactly all reviewed tooling files")
        for name, entry in tooling.items():
            if not isinstance(entry, dict) or not is_sha256_hex(entry.get("sha256")):
                raise Phase2Error(f"malformed tooling record: {name}")
            path = packet / "stage-deploy" / name
            if not path.is_file() or sha256_file(path) != entry["sha256"] or path.stat().st_size != entry.get("bytes"):
                raise Phase2Error(f"tooling hash/size mismatch in build-info: {name}")
        manual = info["manual_attestations"]
        if not isinstance(manual, dict):
            raise Phase2Error("manual_attestations must be an object")
        if manual.get("verification_kind") != "MANUAL_STAGE_B_REQUIRED":
            raise Phase2Error("manual_attestations.verification_kind mismatch")
        if manual.get("human_confirmation_required") is not True:
            raise Phase2Error("manual_attestations.human_confirmation_required must be true")
        if manual.get("status") != "UNVERIFIED_HUMAN_CONFIRMATION_REQUIRED":
            raise Phase2Error("manual_attestations.status must be UNVERIFIED_HUMAN_CONFIRMATION_REQUIRED")
        claims = manual.get("claims")
        if not isinstance(claims, dict) or set(claims) != set(MANUAL_ATTESTATION_CLAIMS):
            raise Phase2Error("manual_attestations.claims must contain exactly the required claims")
        for name in MANUAL_ATTESTATION_CLAIMS:
            claim = claims.get(name)
            if not isinstance(claim, dict):
                raise Phase2Error(f"manual claim {name} malformed")
            if claim.get("verification_kind") != "MANUAL_STAGE_B_REQUIRED":
                raise Phase2Error(f"manual claim {name} verification_kind mismatch")
            if claim.get("status") != "UNVERIFIED_HUMAN_CONFIRMATION_REQUIRED":
                raise Phase2Error(f"manual claim {name} must not be marked automated/PASS")
            if claim.get("human_confirmation_required") is not True:
                raise Phase2Error(f"manual claim {name} human_confirmation_required must be true")
            if claim.get("automated_pass") is not False:
                raise Phase2Error(f"manual claim {name} automated_pass must be false")
            for field in ("worker_observation", "human_action"):
                if not isinstance(claim.get(field), str) or not claim[field].strip():
                    raise Phase2Error(f"manual claim {name} missing {field}")
        return _gate(
            "build-info",
            "build-info binds one clean build, frozen trustcache, deployment release/source, artifact, tooling, build-log hashes and UNVERIFIED manual provenance claims",
            f"release={info['release_id']} source={info['source_commit'][:12]} tooling={info['tooling_source_commit'][:12]} build_count=1 manual={len(MANUAL_ATTESTATION_CLAIMS)} UNVERIFIED",
            "PASS",
        )
    except Exception as error:
        return _gate(
            "build-info",
            "build-info binds one clean build, frozen trustcache, deployment release/source, artifact, tooling, build-log hashes and UNVERIFIED manual provenance claims",
            str(error),
            "FAIL",
        )


def validate_gate_records(gates: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(gates, list) or not gates:
        return ["gates must be a non-empty array"]
    seen: dict[str, tuple[str, bool]] = {}
    mandatory = set(REQUIRED_MANDATORY_GATES)
    manual = set(REQUIRED_MANUAL_GATES)
    allowed_kinds = {"AUTOMATED", "MANUAL_STAGE_B_REQUIRED"}
    for idx, record in enumerate(gates):
        if not isinstance(record, dict):
            errors.append(f"record[{idx}] not an object")
            continue
        ident = record.get("id")
        if not isinstance(ident, str) or not ident.strip():
            errors.append(f"record[{idx}] id must be non-empty string")
            continue
        if ident in seen:
            errors.append(f"duplicate gate id {ident}")
            continue
        status = record.get("status")
        if status not in ("PASS", "FAIL", "BLOCKED"):
            errors.append(f"{ident}: invalid status {status!r}")
        required = record.get("required_for_release")
        if type(required) is not bool:
            errors.append(f"{ident}: required_for_release must be boolean, got {type(required).__name__}")
            required = False
        kind = record.get("verification_kind")
        if kind not in allowed_kinds:
            errors.append(f"{ident}: verification_kind must be one of {sorted(allowed_kinds)}")
        for field in ("expected", "observed", "evidence"):
            value = record.get(field)
            if not isinstance(value, str) or not value.strip():
                errors.append(f"{ident}: {field} must be a non-empty string")
        seen[ident] = (status, required)
        stage = str(record.get("runtime_stage", "")).upper()
        if stage in ("V3", "V4", "V5") or record.get("runtime_stage") in ("V3", "V4", "V5"):
            if status == "PASS":
                errors.append(f"{ident}: deferred runtime stage {stage} must not be PASS")
            if required:
                errors.append(f"{ident}: deferred runtime stage {stage} must not be required_for_release")
            if kind != "MANUAL_STAGE_B_REQUIRED":
                errors.append(f"{ident}: deferred runtime stage {stage} must be MANUAL_STAGE_B_REQUIRED")
        if ident in mandatory:
            if kind != "AUTOMATED":
                errors.append(f"{ident}: mandatory gate verification_kind must be AUTOMATED")
            evidence = record.get("evidence")
            if not isinstance(evidence, str) or not evidence.startswith("evidence/"):
                errors.append(f"{ident}: mandatory gate evidence must be under evidence/")
            if not is_sha256_hex(record.get("evidence_sha256")):
                errors.append(f"{ident}: mandatory gate evidence_sha256 missing/malformed")
            if status != "PASS":
                errors.append(f"{ident}: mandatory gate status={status}")
            if required is not True:
                errors.append(f"{ident}: mandatory gate must be required_for_release=true")
        elif ident in manual:
            if kind != "MANUAL_STAGE_B_REQUIRED":
                errors.append(f"{ident}: manual gate verification_kind must be MANUAL_STAGE_B_REQUIRED")
            if required is not False:
                errors.append(f"{ident}: manual gate must be required_for_release=false")
            if status != "BLOCKED":
                errors.append(f"{ident}: manual gate status must be BLOCKED pending human confirmation")
            if record.get("human_confirmation_required") is not True:
                errors.append(f"{ident}: manual gate must set human_confirmation_required=true")
            evidence = record.get("evidence")
            if not isinstance(evidence, str) or not evidence.startswith("evidence/"):
                errors.append(f"{ident}: manual gate evidence must be under evidence/")
            if not is_sha256_hex(record.get("evidence_sha256")):
                errors.append(f"{ident}: manual gate evidence_sha256 missing/malformed")
        elif type(record.get("required_for_release")) is bool and required and status != "PASS":
            errors.append(f"{ident}: required gate status={status}")
    for needed in REQUIRED_MANDATORY_GATES:
        if needed not in seen:
            errors.append(f"missing mandatory gate {needed}")
    for needed in REQUIRED_MANUAL_GATES:
        if needed not in seen:
            errors.append(f"missing manual gate {needed}")
    return errors


def load_gate_records(packet: Path) -> list[dict[str, Any]]:
    data = json.loads((packet / "gates.json").read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("gates")
    if not isinstance(data, list):
        raise Phase2Error("gates.json must contain an array")
    return data


def check_gates(packet: Path) -> dict[str, Any]:
    try:
        data = load_gate_records(packet)
        errors = validate_gate_records(data)
        if errors:
            raise Phase2Error("; ".join(errors[:6]))
        required_evidence_ids = set(REQUIRED_MANDATORY_GATES) | set(REQUIRED_MANUAL_GATES)
        for record in data:
            if record.get("id") not in required_evidence_ids:
                continue
            rel = record["evidence"]
            validate_relpath(rel)
            path = resolve_under(packet, rel)
            if path.is_symlink() or not path.is_file():
                raise Phase2Error(f"{record['id']}: evidence file missing/symlink: {rel}")
            actual = sha256_file(path)
            if actual != record["evidence_sha256"]:
                raise Phase2Error(f"{record['id']}: evidence sha256 mismatch for {rel}")
        return _gate(
            "gates",
            "unique mandatory gates PASS with evidence files; manual provenance BLOCKED pending human confirmation; deferred V3/V4/V5 not PASS",
            f"{len(data)} gate records, {len(REQUIRED_MANDATORY_GATES)} mandatory + {len(REQUIRED_MANUAL_GATES)} manual evidence files checked",
            "PASS",
        )
    except Exception as error:
        return _gate(
            "gates",
            "unique mandatory gates PASS with evidence files; manual provenance BLOCKED pending human confirmation; deferred V3/V4/V5 not PASS",
            str(error),
            "FAIL",
        )


def validate_v1_host_tests_evidence(
    path: Path,
    *,
    expected_commit: str,
    expected_total: int | None = None,
    baseline: bool = False,
) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise Phase2Error(f"invalid host-test evidence: {error}") from error
    if not isinstance(data, dict) or data.get("format") != "x1e-v1-host-tests-v1":
        raise Phase2Error("host-test evidence format mismatch")
    if data.get("ok") is not True or data.get("exit_code") != 0:
        raise Phase2Error("host-test evidence did not record ok=true exit_code=0")
    if data.get("source_commit") != expected_commit:
        raise Phase2Error("host-test evidence source_commit mismatch")
    for field in ("total", "passed", "failed", "skipped"):
        value = data.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise Phase2Error(f"host-test evidence malformed {field}")
    if data["failed"] != 0 or data["skipped"] != 0 or data["passed"] != data["total"] or data["total"] <= 0:
        raise Phase2Error("host-test evidence is not an all-passed zero-skip run")
    if baseline and data["total"] != 105:
        raise Phase2Error(f"G0 baseline host-test count must be 105, got {data['total']}")
    if expected_total is not None and data["total"] != expected_total:
        raise Phase2Error(f"host-test total {data['total']} != expected {expected_total}")
    results = data.get("results")
    if not isinstance(results, list) or len(results) != data["total"]:
        raise Phase2Error("host-test evidence results length mismatch")
    seen: set[str] = set()
    for result in results:
        if not isinstance(result, dict):
            raise Phase2Error("host-test evidence result malformed")
        ident = result.get("id")
        if not isinstance(ident, str) or not ident or ident in seen:
            raise Phase2Error("host-test evidence duplicate/missing test id")
        seen.add(ident)
        if result.get("status") != "passed":
            raise Phase2Error(f"host-test evidence non-passed result: {ident}")
    return {"source_commit": expected_commit, "total": data["total"], "passed": data["passed"]}


def _parse_build_log_sections(text: str) -> dict[str, list[str]]:
    """Split the build log into actual command-output sections (never markers only)."""
    sections: dict[str, list[str]] = {}
    order: list[str] = []
    current: str | None = None
    buf: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.startswith("PHASE2_BEGIN "):
            if current is not None:
                raise Phase2Error(f"build log line {lineno}: nested PHASE2_BEGIN")
            name = line[len("PHASE2_BEGIN ") :].strip()
            if name not in BUILD_LOG_SECTIONS:
                raise Phase2Error(f"build log line {lineno}: unknown section {name!r}")
            if name in sections:
                raise Phase2Error(f"build log line {lineno}: duplicate section {name}")
            current = name
            buf = []
            order.append(name)
            continue
        if line.startswith("PHASE2_END "):
            if current is None:
                raise Phase2Error(f"build log line {lineno}: PHASE2_END without PHASE2_BEGIN")
            match = re.fullmatch(r"PHASE2_END (\S+) rc=(\d+)", line)
            if not match:
                raise Phase2Error(f"build log line {lineno}: malformed PHASE2_END")
            name, rc = match.group(1), int(match.group(2))
            if name != current:
                raise Phase2Error(f"build log line {lineno}: end {name} != begin {current}")
            if rc != 0:
                raise Phase2Error(f"build log line {lineno}: section {name} exit rc={rc}")
            sections[name] = buf
            current = None
            buf = []
            continue
        if current is not None:
            buf.append(raw)
    if current is not None:
        raise Phase2Error(f"build log: unclosed section {current}")
    if tuple(order) != BUILD_LOG_SECTIONS:
        raise Phase2Error(f"build log sections/order mismatch: {order} != {list(BUILD_LOG_SECTIONS)}")
    return sections


def validate_build_log_evidence(packet: Path, build_info: dict[str, Any]) -> dict[str, Any]:
    log_path = resolve_under(packet, build_info["build_log"])
    if not log_path.is_file() or log_path.is_symlink():
        raise Phase2Error("build log missing/symlink")
    text = log_path.read_text(encoding="utf-8", errors="replace")
    if sha256_file(log_path) != build_info["build_log_sha256"]:
        raise Phase2Error("build log sha256 mismatch")
    if re.search(r"/(?:Users|home)/[A-Za-z0-9._-]+", text):
        raise Phase2Error("build log contains an unsanitized personal home path")
    markers: dict[str, str] = {}
    for line in text.splitlines():
        if not line.startswith("PHASE2_EVIDENCE "):
            continue
        payload = line[len("PHASE2_EVIDENCE ") :].strip()
        if "=" not in payload:
            raise Phase2Error("malformed PHASE2_EVIDENCE line")
        key, value = payload.split("=", 1)
        if key in markers:
            raise Phase2Error(f"duplicate PHASE2_EVIDENCE key {key}")
        markers[key] = value
    artifacts = build_info["artifacts"]
    expected = {
        "frozen_head": build_info["source_commit"],
        "build_count": "1",
        "build_attempted": "true",
        "source_tree_clean": "true",
        "preflight_result": "RESULT: 40 passed, 0 blocked",
        "prepare_tree_exit": "0",
        "build_kc_exit": "0",
        "staged_trustcache_before": FROZEN_TRUSTCACHE_SHA256,
        "staged_trustcache_after": FROZEN_TRUSTCACHE_SHA256,
        "kc_sha256": artifacts["package/kernel/kc-x1e.macho"]["sha256"],
        "adt_sha256": artifacts["package/kernel/kc-x1e.macho.adt"]["sha256"],
        "gpuaddon_sha256": artifacts["package/kernel/kc-x1e.macho.gpuaddon"]["sha256"],
        "trustcache_sha256": FROZEN_TRUSTCACHE_SHA256,
    }
    for key, want in expected.items():
        if markers.get(key) != want:
            raise Phase2Error(f"build log marker {key} mismatch: {markers.get(key)!r} != {want!r}")
    if not markers.get("attempt_marker", "").strip():
        raise Phase2Error("build log missing attempt_marker")

    sections = _parse_build_log_sections(text)

    # 1) Real preflight script output: header, 40 unique PASS lines, zero
    # BLOCKED, matching repo short HEAD, exact final RESULT line.
    preflight = sections["preflight"]
    if not any(line.strip() == "== V2 input preflight ==" for line in preflight):
        raise Phase2Error("preflight section missing preflight script header")
    labels: list[str] = []
    for line in preflight:
        stripped = line.rstrip("\r")
        if stripped.startswith("BLOCKED"):
            raise Phase2Error("preflight section contains BLOCKED line")
        if stripped.startswith("PASS"):
            match = re.match(r"^PASS\s{2,}(.+)$", stripped)
            if not match:
                raise Phase2Error("preflight section contains malformed PASS line")
            labels.append(match.group(1).strip())
    if len(labels) != 40:
        raise Phase2Error(f"preflight section must contain 40 PASS lines, got {len(labels)}")
    if len(set(labels)) != 40:
        raise Phase2Error("preflight section contains duplicate PASS labels")
    if len(PREFLIGHT_EXPECTED_CHECKS) != 40:
        raise Phase2Error("internal preflight expectation table malformed")
    for check_index, (label, pattern) in enumerate(zip(labels, PREFLIGHT_EXPECTED_CHECKS), 1):
        matched = re.fullmatch(pattern, label)
        if not matched:
            raise Phase2Error(
                f"preflight PASS line {check_index} is not the expected preflight script check/value"
            )
        if check_index == 14 and int(matched.group(1)) < 100:
            raise Phase2Error("preflight ath12k object count must be >= 100")
    nonempty = [line.strip() for line in preflight if line.strip()]
    if nonempty.count("RESULT: 40 passed, 0 blocked") != 1 or not nonempty or nonempty[-1] != "RESULT: 40 passed, 0 blocked":
        raise Phase2Error("preflight section missing exact final RESULT: 40 passed, 0 blocked")
    info_matches = [
        re.fullmatch(r"INFO\s+repo HEAD=([0-9a-f]{7,40}) dirty_lines=0", line.strip())
        for line in preflight
    ]
    info_matches = [m for m in info_matches if m]
    if len(info_matches) != 1:
        raise Phase2Error("preflight section missing unique clean repo INFO line")
    short_head = info_matches[0].group(1)
    if not build_info["source_commit"].startswith(short_head):
        raise Phase2Error("preflight INFO repo HEAD does not match frozen source_commit")

    # 2) Actual prepare-tree.sh output: applied xnu/platform patches and exact ready line.
    prepare = sections["prepare-tree"]
    if not any(re.match(r"^\s*xnu\s+<-\s+\S+", line) for line in prepare):
        raise Phase2Error("prepare-tree section missing xnu patch application output")
    if not any(re.match(r"^\s*plat\s+<-\s+\S+", line) for line in prepare):
        raise Phase2Error("prepare-tree section missing platform patch application output")
    if any("warning: DroidVM" in line for line in prepare):
        raise Phase2Error("prepare-tree section reports DVM baseline warning")
    ready_matches = [
        re.fullmatch(r"ready: .+ \(([0-9a-f]{7,40}) \+ (\d+) patches\), .+", line.strip())
        for line in prepare
    ]
    ready_matches = [m for m in ready_matches if m]
    if len(ready_matches) != 1:
        raise Phase2Error("prepare-tree section missing unique ready line")
    if ready_matches[0].group(1) != "2681bf7":
        raise Phase2Error("prepare-tree ready line base != 2681bf7")
    if int(ready_matches[0].group(2)) <= 0:
        raise Phase2Error("prepare-tree ready line reports zero patches")

    # 3) Actual build-kc-x1e.sh output: input hash OK, [1/5]..[5/5], completion line.
    build_kc = sections["build-kc"]
    if not any("kc-26C62-vma2.bin: OK" in line for line in build_kc):
        raise Phase2Error("build-kc section missing KC27 sha256sum OK output")
    stage_positions: list[int] = []
    for stage in range(1, 6):
        hits = [
            idx
            for idx, line in enumerate(build_kc)
            if line.strip().startswith(f"==> [{stage}/5] ")
        ]
        if len(hits) != 1:
            raise Phase2Error(f"build-kc section missing unique ==> [{stage}/5] stage output")
        stage_positions.append(hits[0])
    if stage_positions != sorted(stage_positions):
        raise Phase2Error("build-kc section stages out of order")
    nonempty = [line.strip() for line in build_kc if line.strip()]
    if nonempty.count("==> KC and ADT build complete!") != 1 or nonempty[-1] != "==> KC and ADT build complete!":
        raise Phase2Error("build-kc section missing final build completion output")

    # 4) Actual sha256sum output for all deployed artifacts, cross-checked
    # against the package bytes recorded in build-info.
    artifacts_body = sections["artifacts"]
    sha_map: dict[str, str] = {}
    for line in artifacts_body:
        match = re.match(r"^([0-9a-f]{64})\s{2}(\S+)$", line.strip())
        if not match:
            continue
        digest, path = match.groups()
        base = Path(path).name
        if base in sha_map and sha_map[base] != digest:
            raise Phase2Error(f"artifacts section conflicting digest for {base}")
        sha_map[base] = digest
    for base, rel in BUILD_LOG_REQUIRED_ARTIFACTS.items():
        want = build_info["artifacts"].get(rel, {}).get("sha256")
        if not is_sha256_hex(want):
            raise Phase2Error(f"build-info missing artifact hash for {rel}")
        if sha_map.get(base) != want:
            raise Phase2Error(f"artifacts section sha256sum mismatch for {base}")
    # Trustcache bytes are separately pinned to FROZEN_TRUSTCACHE_SHA256 by
    # check_trustcache(); here the log output must match build-info/package bytes.

    return {
        "log_sha256": build_info["build_log_sha256"],
        "markers": len(markers),
        "attempt_marker": markers["attempt_marker"],
        "sections": list(BUILD_LOG_SECTIONS),
        "preflight_pass_lines": len(labels),
        "preflight_result": "RESULT: 40 passed, 0 blocked",
        "actual_command_outputs_verified": True,
        "manual_attestations_status": "UNVERIFIED_HUMAN_CONFIRMATION_REQUIRED",
    }


def verify_p2_00_approval(status_file: str | Path, review_dir: str | Path, commit: str) -> dict[str, Any]:
    status_path = Path(status_file)
    if not status_path.is_file():
        raise Phase2Error("status.md missing")
    rows: list[list[str]] = []
    for line in status_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
            continue
        cells = [c.strip().strip("`") for c in stripped.strip("|").split("|")]
        if len(cells) >= 12:
            rows.append(cells)
    row = next((r for r in rows if r[1] == "P2-00"), None)
    if row is None:
        raise Phase2Error("status.md has no P2-00 row")
    dev, review, round_text, commit_text, closure = row[3], row[6], row[7], row[8], row[9]
    if review != "APPROVED":
        raise Phase2Error(f"status.md P2-00 review is {review!r}, not APPROVED")
    if closure != "CLOSED_STAGE_A":
        raise Phase2Error(f"status.md P2-00 closure is {closure!r}, not CLOSED_STAGE_A")
    if commit_text != commit:
        raise Phase2Error(f"status.md P2-00 reviewed SHA {commit_text!r} != tooling commit {commit}")
    try:
        round_num = int(round_text)
    except ValueError as error:
        raise Phase2Error(f"status.md P2-00 round {round_text!r} is not an integer") from error
    if not 1 <= round_num <= MAX_APPROVAL_REVIEW_ROUND:
        raise Phase2Error(f"status.md P2-00 round {round_num} out of range")
    rdir = Path(review_dir)
    raw = rdir / f"{round_num:03d}-codex-review.raw.txt"
    summary = rdir / f"{round_num:03d}-codex-review.md"
    snapshot = rdir / f"{round_num:03d}-fix-README.md"
    for path in (raw, summary, snapshot):
        if not path.is_file() or path.is_symlink():
            raise Phase2Error(f"approval review file missing/symlink: {path.name}")
    raw_lines = raw.read_text(encoding="utf-8", errors="replace").splitlines()
    if not raw_lines or raw_lines[0].strip() != "VERDICT: APPROVED":
        raise Phase2Error("approved raw review first line is not VERDICT: APPROVED")
    raw_sha = sha256_file(raw)
    summary_text = summary.read_text(encoding="utf-8", errors="replace")
    if raw_sha not in summary_text:
        raise Phase2Error("review summary does not bind raw review SHA-256")
    if commit not in summary_text or "VERDICT: APPROVED" not in summary_text:
        raise Phase2Error("review summary does not bind commit/APPROVED verdict")
    if commit not in snapshot.read_text(encoding="utf-8", errors="replace"):
        raise Phase2Error("fix snapshot does not bind reviewed commit")
    return {
        "commit": commit,
        "review_round": round_num,
        "raw_sha256": raw_sha,
        "verdict": "APPROVED",
        "dev": dev,
    }


def check_p2_00_approval(
    status_file: str | Path | None, review_dir: str | Path | None, commit: str
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    if not status_file or not review_dir:
        return (
            _gate(
                "p2-00-approval",
                "external status.md APPROVED + reviewed P2-00 raw/summary/snapshot bind exact commit SHA",
                "BLOCKED: --status-file and --review-dir required in sealed mode",
                "BLOCKED",
            ),
            None,
        )
    try:
        details = verify_p2_00_approval(status_file, review_dir, commit)
        return (
            _gate(
                "p2-00-approval",
                "external status.md APPROVED + reviewed P2-00 raw/summary/snapshot bind exact commit SHA",
                f"APPROVED round={details['review_round']} commit={commit} raw={details['raw_sha256']}",
                "PASS",
                evidence=f"{Path(status_file).name} + review/{details['review_round']:03d}-codex-review.raw.txt",
            ),
            details,
        )
    except Exception as error:
        return (
            _gate(
                "p2-00-approval",
                "external status.md APPROVED + reviewed P2-00 raw/summary/snapshot bind exact commit SHA",
                str(error),
                "FAIL",
            ),
            None,
        )


def check_frozen_package(
    frozen_package: str | Path | None,
    build_info: dict[str, Any],
    *,
    expected_manifest_sha256: str = FROZEN_PHASE1_MANIFEST_SHA256,
    expected_files: int = FROZEN_PHASE1_MANIFEST_FILES,
) -> dict[str, Any]:
    if not frozen_package:
        return _gate(
            "frozen-phase1-manifest",
            "frozen Phase-1 package manifest 56/56 verified against constant digest",
            "BLOCKED: --frozen-package required in sealed mode",
            "BLOCKED",
        )
    try:
        fdir = Path(frozen_package).resolve()
        manifest = fdir / "manifest.sha256"
        if not manifest.is_file() or manifest.is_symlink():
            raise Phase2Error("frozen manifest missing/symlink")
        actual_manifest = sha256_file(manifest)
        if actual_manifest != expected_manifest_sha256:
            raise Phase2Error(f"frozen manifest SHA-256 {actual_manifest} != constant")
        entries = verify_manifest_tree(
            fdir,
            "manifest.sha256",
            label="frozen-phase1-manifest",
            scope_prefixes=("",),
            exact_files=True,
        )
        if len(entries) != expected_files:
            raise Phase2Error(f"frozen manifest entry count {len(entries)} != {expected_files}")
        if build_info.get("inputs", {}).get("frozen_phase1_manifest_sha256") != expected_manifest_sha256:
            raise Phase2Error("build-info frozen_phase1_manifest_sha256 mismatch")
        return _gate(
            "frozen-phase1-manifest",
            "frozen Phase-1 package manifest 56/56 verified against constant digest",
            f"manifest_sha256={actual_manifest} entries=56 verified",
            "PASS",
            evidence="x1e-artifacts-20261228/manifest.sha256 (read-only)",
        )
    except Exception as error:
        return _gate(
            "frozen-phase1-manifest",
            "frozen Phase-1 package manifest 56/56 verified against constant digest",
            str(error),
            "FAIL",
        )


def check_pins_audit_live(repo: Path | None) -> dict[str, Any]:
    if repo is None or not (repo / "tools/update/pins_audit.py").is_file():
        return _gate("pins-audit-live", "repo pins_audit.py --json passes", "repo/tool unavailable", "FAIL")
    try:
        proc = subprocess.run(
            [sys.executable, "-B", str(repo / "tools/update/pins_audit.py"), "--json"],
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return _gate("pins-audit-live", "repo pins_audit.py --json passes", str(error), "FAIL")
    if proc.returncode != 0:
        return _gate("pins-audit-live", "repo pins_audit.py --json passes", f"rc={proc.returncode}: {proc.stderr[:200]}", "FAIL")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as error:
        return _gate("pins-audit-live", "repo pins_audit.py --json passes", f"invalid json: {error}", "FAIL")
    if data.get("ok") is not True or data.get("errors") != []:
        return _gate("pins-audit-live", "repo pins_audit.py --json passes", f"ok/errors mismatch: {data}", "FAIL")
    return _gate(
        "pins-audit-live",
        "repo pins_audit.py --json passes",
        f"ok=true inputs={data.get('inputs')} errors=0",
        "PASS",
    )


def check_release_evidence(
    packet: Path,
    build_info: dict[str, Any],
    deployment: dict[str, Any] | None,
    live_gates: list[dict[str, Any]],
    tooling_commit: str,
    approval_details: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    try:
        records = {r["id"]: r for r in load_gate_records(packet)}
    except Exception as error:
        return [_gate("release-evidence", "mandatory gate evidence files verified semantically", str(error), "FAIL")]

    def evidence(gate_id: str) -> Path:
        record = records.get(gate_id)
        if not isinstance(record, dict):
            raise Phase2Error(f"missing gate record {gate_id}")
        rel = record.get("evidence")
        if not isinstance(rel, str) or not rel.startswith("evidence/"):
            raise Phase2Error(f"{gate_id}: evidence path not under evidence/")
        validate_relpath(rel)
        path = resolve_under(packet, rel)
        if not path.is_file() or path.is_symlink():
            raise Phase2Error(f"{gate_id}: evidence file missing/symlink")
        if sha256_file(path) != record.get("evidence_sha256"):
            raise Phase2Error(f"{gate_id}: evidence sha256 mismatch")
        return path

    def json_evidence(gate_id: str) -> dict[str, Any]:
        path = evidence(gate_id)
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise Phase2Error(f"{gate_id}: evidence JSON must be object")
        return data

    def gate_result(gate_id: str, fn) -> None:
        try:
            observed = fn()
            results.append(_gate(gate_id, f"{gate_id} evidence semantically verified", str(observed), "PASS"))
        except Exception as error:
            results.append(_gate(gate_id, f"{gate_id} evidence semantically verified", str(error), "FAIL"))

    live = {g["id"]: g for g in live_gates}

    def baseline_check():
        data = validate_v1_host_tests_evidence(
            evidence("baseline-host-tests"), expected_commit=G0_BASELINE_HEAD, baseline=True
        )
        return json.dumps(data, sort_keys=True)

    def v1_full_check():
        data = validate_v1_host_tests_evidence(
            evidence("v1-full"),
            expected_commit=build_info["source_commit"],
            expected_total=build_info["v1_test_count"],
        )
        return json.dumps(data, sort_keys=True)

    def build_log_check():
        details = validate_build_log_evidence(packet, build_info)
        data = json_evidence("single-clean-build")
        wanted = {
            "source_commit": build_info["source_commit"],
            "build_count": 1,
            "build_attempted": True,
            "preflight_result": "RESULT: 40 passed, 0 blocked",
            "prepare_tree_exit": 0,
            "build_kc_exit": 0,
            "staged_trustcache_sha256_before": FROZEN_TRUSTCACHE_SHA256,
            "staged_trustcache_sha256_after": FROZEN_TRUSTCACHE_SHA256,
            "kc_sha256": build_info["artifacts"]["package/kernel/kc-x1e.macho"]["sha256"],
            "adt_sha256": build_info["artifacts"]["package/kernel/kc-x1e.macho.adt"]["sha256"],
            "gpuaddon_sha256": build_info["artifacts"]["package/kernel/kc-x1e.macho.gpuaddon"]["sha256"],
            "trustcache_sha256": FROZEN_TRUSTCACHE_SHA256,
            "build_log_sha256": build_info["build_log_sha256"],
        }
        for key, value in wanted.items():
            if data.get(key) != value:
                raise Phase2Error(f"single-clean-build evidence {key} mismatch")
        if not isinstance(data.get("attempt_marker"), str) or not data["attempt_marker"].strip():
            raise Phase2Error("single-clean-build evidence missing attempt_marker")
        if data.get("actual_command_outputs_verified") is not True:
            raise Phase2Error("single-clean-build evidence did not verify actual build/preflight outputs")
        if data.get("preflight_pass_lines") != 40:
            raise Phase2Error("single-clean-build evidence preflight_pass_lines != 40")
        if data.get("manual_attestations_status") != "UNVERIFIED_HUMAN_CONFIRMATION_REQUIRED":
            raise Phase2Error("single-clean-build evidence must keep build provenance manual confirmation explicit")
        return json.dumps(details, sort_keys=True)

    def manual_provenance_check():
        data = json_evidence("manual-build-provenance")
        manual = build_info.get("manual_attestations")
        if not isinstance(manual, dict) or data != manual:
            raise Phase2Error("manual-build-provenance evidence differs from build-info manual_attestations")
        claims = manual.get("claims")
        if not isinstance(claims, dict) or set(claims) != set(MANUAL_ATTESTATION_CLAIMS):
            raise Phase2Error("manual-build-provenance claims mismatch")
        return f"{len(claims)} manual claims UNVERIFIED_HUMAN_CONFIRMATION_REQUIRED (not automated PASS)"

    def frozen_manifest_file_check():
        data = json_evidence("frozen-phase1-manifest")
        if data.get("manifest_sha256") != FROZEN_PHASE1_MANIFEST_SHA256:
            raise Phase2Error("frozen-phase1-manifest evidence digest mismatch")
        if data.get("verified_files") != FROZEN_PHASE1_MANIFEST_FILES or data.get("exit_code") != 0:
            raise Phase2Error("frozen-phase1-manifest evidence count/exit mismatch")
        return "manifest_sha256 + 56 files + exit 0"

    def pins_check():
        data = json_evidence("pins-audit")
        if data.get("ok") is not True or data.get("errors") != []:
            raise Phase2Error("pins-audit evidence not ok")
        if live.get("pins-audit-live", {}).get("status") != "PASS":
            raise Phase2Error("live pins-audit-live gate not PASS")
        return f"ok=true inputs={data.get('inputs')}"

    def bootargs_check():
        text = evidence("bootargs-template").read_text(encoding="utf-8").strip()
        live_gate = live.get("bootargs-template", {})
        if live_gate.get("status") != "PASS" or not text.startswith("OK:"):
            raise Phase2Error("bootargs-template evidence/live gate not OK")
        if text != str(live_gate.get("observed", "")).strip():
            raise Phase2Error("bootargs-template evidence differs from live result")
        return text[:120]

    def negative_check():
        data = json_evidence("negative-fixtures")
        if (
            data.get("ok") is not True
            or data.get("failed") != 0
            or data.get("skipped", 0) != 0
            or data.get("total") != data.get("passed")
            or not data.get("total")
        ):
            raise Phase2Error("negative-fixtures evidence not all-passed with zero skipped")
        observed = str(live.get("negative-fixtures", {}).get("observed", ""))
        match = re.fullmatch(r"(\d+)/(\d+) fixtures passed(?: \(0 skipped\))?", observed.strip())
        if not match:
            raise Phase2Error("live negative-fixtures gate missing/failed")
        passed, total = int(match.group(1)), int(match.group(2))
        if (passed, total) != (data.get("passed"), data.get("total")):
            raise Phase2Error("negative-fixtures evidence count differs from live run")
        return f"{passed}/{total} fixtures passed (0 skipped)"

    def secret_check():
        text = evidence("secret-scan").read_text(encoding="utf-8").strip()
        if text != "clean" or live.get("secret-scan", {}).get("status") != "PASS":
            raise Phase2Error("secret-scan evidence/live gate not clean")
        return "clean"

    def manifest_seal_check():
        data = json_evidence("manifest-seal")
        payload_sha = sha256_file(packet / "manifest-payload.sha256")
        outer_sha = sha256_file(packet / "manifest-packet.sha256")
        if data.get("payload_manifest_sha256") != payload_sha:
            raise Phase2Error("manifest-seal payload manifest digest mismatch")
        if data.get("outer_manifest_sha256") != outer_sha:
            raise Phase2Error("manifest-seal outer manifest digest mismatch")
        if data.get("verified") is not True:
            raise Phase2Error("manifest-seal verified flag missing")
        return f"payload={payload_sha[:12]} outer={outer_sha[:12]}"

    def deployment_check():
        if not isinstance(deployment, dict):
            raise Phase2Error("deployment.json unavailable")
        data = json_evidence("deployment-contract")
        if data.get("release_id") != deployment.get("release_id"):
            raise Phase2Error("deployment-contract release_id mismatch")
        if data.get("payload_manifest_sha256") != deployment.get("payload_manifest_sha256"):
            raise Phase2Error("deployment-contract payload manifest digest mismatch")
        writes = [w.get("esp_path") for w in deployment.get("writes", []) if isinstance(w, dict)]
        if data.get("writes") != writes:
            raise Phase2Error("deployment-contract writes mismatch")
        if data.get("verification_status") != "READY FOR HUMAN REVIEW":
            raise Phase2Error("deployment-contract verification_status mismatch")
        return f"release={data['release_id']} writes={len(writes)}"

    def tooling_check():
        data = json_evidence("tooling-hashes")
        if data.get("commit") != tooling_commit or tooling_commit != build_info["tooling_source_commit"]:
            raise Phase2Error("tooling-hashes commit mismatch")
        files = data.get("files")
        if not isinstance(files, dict) or set(files) != set(TOOLING_FILES):
            raise Phase2Error("tooling-hashes file set mismatch")
        for name in TOOLING_FILES:
            actual = sha256_file(packet / "stage-deploy" / name)
            if files.get(name) != actual or build_info["tooling"].get(name, {}).get("sha256") != actual:
                raise Phase2Error(f"tooling-hashes mismatch for {name}")
        return f"{len(TOOLING_FILES)} files at {tooling_commit}"

    def source_check():
        data = json_evidence("source-state")
        if data.get("head") != build_info["source_commit"] or data.get("clean") is not True:
            raise Phase2Error("source-state evidence head/clean mismatch")
        if not isinstance(data.get("commits"), int) or data["commits"] < 1:
            raise Phase2Error("source-state evidence commits missing")
        if live.get("source-state", {}).get("status") != "PASS":
            raise Phase2Error("live source-state gate not PASS")
        return f"head={data['head'][:12]} clean=true commits={data['commits']}"

    def mapping_check():
        data = json_evidence("trustcache-executable-mapping")
        live_gate = live.get("trustcache-executable-mapping", {})
        if live_gate.get("status") != "PASS":
            raise Phase2Error("live mapping gate not PASS")
        try:
            live_obs = json.loads(live_gate.get("observed", ""))
        except json.JSONDecodeError as error:
            raise Phase2Error("live mapping gate observed not JSON") from error
        for key in ("bundle_cdhashes", "trustcache_custom_cdhashes", "matched", "signature_integrity"):
            if data.get(key) != live_obs.get(key):
                raise Phase2Error(f"mapping evidence {key} differs from live result")
        return "cdhashes+signature_integrity match live"

    def approval_evidence_check():
        if not isinstance(approval_details, dict):
            raise Phase2Error("external P2-00 approval unavailable")
        data = json_evidence("p2-00-approval")
        for key in ("commit", "review_round", "raw_sha256", "verdict"):
            if data.get(key) != approval_details.get(key):
                raise Phase2Error(f"p2-00-approval evidence {key} mismatch")
        return f"commit={data['commit']} round={data['review_round']} raw={data['raw_sha256'][:12]}"

    def v2_evidence_check():
        data = json_evidence("v2-artifacts")
        if data.get("ok") is not True:
            raise Phase2Error("v2-artifacts evidence ok!=true")
        gates = data.get("gates")
        if not isinstance(gates, list) or not gates:
            raise Phase2Error("v2-artifacts evidence has no gates")
        return f"{len(gates)} v2 gates recorded"

    for gate_id, fn in (
        ("baseline-host-tests", baseline_check),
        ("v1-full", v1_full_check),
        ("single-clean-build", build_log_check),
        ("manual-build-provenance", manual_provenance_check),
        ("frozen-phase1-manifest", frozen_manifest_file_check),
        ("pins-audit", pins_check),
        ("bootargs-template", bootargs_check),
        ("negative-fixtures", negative_check),
        ("secret-scan", secret_check),
        ("manifest-seal", manifest_seal_check),
        ("deployment-contract", deployment_check),
        ("tooling-hashes", tooling_check),
        ("source-state", source_check),
        ("trustcache-executable-mapping", mapping_check),
        ("p2-00-approval", approval_evidence_check),
        ("v2-artifacts", v2_evidence_check),
    ):
        gate_result(f"evidence-{gate_id}", fn)
    return results


def run_negative_fixtures(
    packet: Path,
    timeout: int = 180,
    extra_args: list[str] | None = None,
    env_overrides: dict[str, str] | None = None,
) -> dict[str, Any]:
    stage = packet / "stage-deploy"
    script = stage / "test_phase2_tools.py"
    if not script.is_file():
        return _gate("negative-fixtures", "P2-00 negative fixtures all pass", "stage-deploy/test_phase2_tools.py missing", "FAIL")
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env_overrides:
        env.update(env_overrides)
    command = [sys.executable, "-B", str(script), "--json"]
    if extra_args:
        command.extend(extra_args)
    rc, output = _run(
        command, cwd=stage, timeout=timeout, env=env
    )
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        data = None
    if (
        rc != 0
        or not isinstance(data, dict)
        or not data.get("ok")
        or data.get("failed") != 0
        or data.get("skipped", 0) != 0
        or data.get("passed") != data.get("total")
        or data.get("total", 0) <= 0
    ):
        return _gate(
            "negative-fixtures",
            "P2-00 negative fixtures all pass with zero skipped",
            f"rc={rc} payload={str(data)[:200]}",
            "FAIL",
        )
    return _gate(
        "negative-fixtures",
        "P2-00 negative fixtures all pass with zero skipped",
        f"{data.get('passed')}/{data.get('total')} fixtures passed (0 skipped)",
        "PASS",
        evidence=str(script.relative_to(packet)),
    )


def verify_v2_artifacts(
    packet: Path,
    *,
    repo: Path | None,
    dvm_dir: str | None = None,
    apple_kc: str | None = None,
    require_codesign: bool = True,
    codesign_runner: Callable[[list[str]], tuple[int, str]] | None = None,
    menubar_app: str | None = None,
    tooling_commit: str | None = None,
    run_fixtures: bool = False,
    require_tooling: bool = False,
) -> list[dict[str, Any]]:
    gates = [
        check_required_files(packet),
        check_trustcache(packet),
        check_trustcache_mapping(packet, menubar_app, codesign_runner=codesign_runner),
        check_native_metal(packet, require_codesign=require_codesign, codesign_runner=codesign_runner),
        inspect_kc(packet, repo=repo, dvm_dir=dvm_dir, apple_kc=apple_kc),
        check_verify_26c60(packet, repo=repo, dvm_dir=dvm_dir, apple_kc=apple_kc),
        check_addon(packet),
        check_bootargs(packet, repo),
    ]
    gates.extend(check_hygiene(packet))
    if require_tooling or tooling_commit or run_fixtures:
        gates.append(check_tooling_syntax(packet, require_present=True))
    if tooling_commit:
        if repo is None:
            gates.append(_gate("tooling-hashes", "stage-deploy copies match reviewed P2-00 commit bytes", "repo unavailable", "FAIL"))
        else:
            gates.append(check_tooling_commit(packet, repo, tooling_commit))
    elif require_tooling:
        gates.append(_gate("tooling-hashes", "stage-deploy copies match reviewed P2-00 commit bytes", "explicit --tooling-commit required", "FAIL"))
    if run_fixtures:
        gates.append(run_negative_fixtures(packet))
    return gates


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="YOGA 83ED Phase-2 offline verifier")
    parser.add_argument("--packet", default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--mode", choices=["v2", "sealed"], default="v2")
    parser.add_argument("--repo", default=None)
    parser.add_argument("--dvm-dir", default=None)
    parser.add_argument("--apple-kc", default=None)
    parser.add_argument("--menubar-app", default=None, help="patched 27.3 26C62 MenuBarAgent.app for custom CDHash mapping")
    parser.add_argument("--tooling-commit", default=None)
    parser.add_argument("--frozen-package", default=None, help="read-only frozen x1e-artifacts-20261228 directory")
    parser.add_argument("--status-file", default=None, help="workspace docs/phase-2/status.md approval record")
    parser.add_argument("--review-dir", default=None, help="workspace docs/phase-2/items/P2-00/review directory")
    parser.add_argument("--run-fixtures", action="store_true")
    parser.add_argument("--skip-codesign", action="store_true", help="synthetic non-Darwin tests only; forbidden in sealed mode")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.mode == "sealed" and args.skip_codesign:
        print("ERROR: --skip-codesign is forbidden in sealed release verification", file=sys.stderr)
        return 2
    if args.mode == "sealed" and (
        not args.repo
        or not args.tooling_commit
        or not args.frozen_package
        or not args.status_file
        or not args.review_dir
    ):
        print(
            "ERROR: sealed verification requires explicit --repo, --tooling-commit (reviewed P2-00 SHA), "
            "--frozen-package, --status-file and --review-dir",
            file=sys.stderr,
        )
        return 2
    packet = Path(args.packet).resolve()
    repo = Path(args.repo).resolve() if args.repo else None
    sealed = args.mode == "sealed"
    gates = verify_v2_artifacts(
        packet,
        repo=repo,
        dvm_dir=args.dvm_dir,
        apple_kc=args.apple_kc,
        require_codesign=True if sealed else (not args.skip_codesign),
        menubar_app=args.menubar_app,
        tooling_commit=args.tooling_commit,
        run_fixtures=(args.run_fixtures or sealed),
        require_tooling=sealed,
    )
    if sealed:
        deployment = None
        try:
            deployment = json.loads((packet / "deployment.json").read_text(encoding="utf-8"))
        except Exception:
            deployment = None
        build_info: dict[str, Any] = {}
        try:
            loaded_info = json.loads((packet / "build-info.json").read_text(encoding="utf-8"))
            if isinstance(loaded_info, dict):
                build_info = loaded_info
        except Exception:
            build_info = {}
        gates.extend(
            [
                check_payload_manifest(packet),
                check_outer_manifest(packet),
                check_deployment_contract(packet),
                check_build_info(packet, deployment if isinstance(deployment, dict) else None, args.tooling_commit),
                check_gates(packet),
                _gate(
                    "manual-build-provenance",
                    "human confirms fresh tree, same VM shell context, offline routes, single attempt marker, build count/exits and VM identity; never automated PASS",
                    "UNVERIFIED_HUMAN_CONFIRMATION_REQUIRED; human confirmation required before deployment authorization",
                    "BLOCKED",
                    required=False,
                    evidence="build-info.json",
                ),
            ]
        )
        source_commit = build_info.get("source_commit")
        source_gate = check_source_state(repo, source_commit) if repo is not None else _gate(
            "source-state", "clean frozen HEAD with only [P2-xx] commits", "repo unavailable", "FAIL"
        )
        frozen_gate = check_frozen_package(args.frozen_package, build_info)
        pins_gate = check_pins_audit_live(repo)
        approval_gate, approval_details = check_p2_00_approval(
            args.status_file, args.review_dir, args.tooling_commit
        )
        gates.extend([source_gate, frozen_gate, pins_gate, approval_gate])
        live_gates = list(gates)
        gates.extend(
            check_release_evidence(
                packet,
                build_info,
                deployment if isinstance(deployment, dict) else None,
                live_gates,
                args.tooling_commit,
                approval_details,
            )
        )
    bad = [
        g
        for g in gates
        if g["status"] == "FAIL"
        or (g.get("required_for_release", True) and g["status"] != "PASS")
    ]
    manual_pending = sealed and any(
        g.get("id") == "manual-build-provenance" and g.get("status") != "PASS"
        for g in gates
    )
    if args.json:
        print(
            json.dumps(
                {
                    "ok": not bad,
                    "required_gates_ok": not bad,
                    "manual_confirmation_required": manual_pending,
                    "manual_unverified_gates": ["manual-build-provenance"] if manual_pending else [],
                    "gates": gates,
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        for gate in gates:
            print(f"{gate['status']:<7} {gate['id']:<22} {gate['observed']}")
        print(f"Summary: {sum(g['status']=='PASS' for g in gates)} PASS / {sum(g['status']=='FAIL' for g in gates)} FAIL / {sum(g['status']=='BLOCKED' for g in gates)} BLOCKED")
        if manual_pending:
            print("Manual confirmation still required: manual-build-provenance (not automated PASS)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
