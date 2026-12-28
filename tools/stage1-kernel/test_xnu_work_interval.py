#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""V1 test for LOG-03/LOG-04 XNU patches: real ABI offsets, dispatch model,
CONFIG_THREAD_GROUPS/CONFIG_SCHED_AUTO_JOIN, and clean-series application."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PATCHES = ROOT / "patches/xnu-x1e"
SERIES = PATCHES / "series"
SOURCE_PATCH = PATCHES / "0052-x1e-work-interval-instance-start-update-finish.patch"
HOST_PATCH = PATCHES / "0051-x1e-host-vm-stats-newer-revision.patch"
TEST_CPP = ROOT / "tools/stage1-kernel/test_xnu_work_interval.cpp"


def extract_abi() -> str:
    text = SOURCE_PATCH.read_text()
    lines = text.splitlines()
    out: list[str] = []
    in_struct = False
    for line in lines:
        if re.match(r"^\+#define WORK_INTERVAL_OPERATION_(START|UPDATE|FINISH)\b", line):
            out.append(line[1:])
        elif line.startswith("+struct work_interval_instance_params {"):
            in_struct = True
            out.append(line[1:])
        elif in_struct:
            if line.startswith("+};"):
                out.append("};")
                in_struct = False
            else:
                out.append(line[1:])
    if not any("WORK_INTERVAL_OPERATION_START" in line for line in out):
        raise SystemExit("work_interval START/UPDATE/FINISH defines missing from 0052 patch")
    if not any("struct work_interval_instance_params" in line for line in out):
        raise SystemExit("work_interval_instance_params missing from 0052 patch")
    return "#include <stdint.h>\n" + "\n".join(out) + "\n"


def find_xnu_tree() -> Path | None:
    candidates = []
    env = os.environ.get("XNU_SRC_DIR")
    if env:
        candidates.append(Path(env))
    dvm = os.environ.get("DVM_DIR")
    if dvm:
        candidates.append(Path(dvm) / "out/k27/xnu")
    candidates += [
        ROOT / "build/xnu-x1e/xnu",
        ROOT.parent / "macOS-DroidVM/out/k27/xnu",
    ]
    for path in candidates:
        if (path / "osfmk/kern/work_interval.c").is_file() and (path / "config/MASTER").is_file():
            return path
    return None


def compile_and_run(tmp: Path) -> None:
    (tmp / "abi.h").write_text(extract_abi())
    compiler = os.environ.get("CXX", "clang++")
    exe = tmp / "test_xnu_work_interval"
    subprocess.run(
        [compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O1", "-g",
         "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
         f"-I{tmp}", str(TEST_CPP), "-o", str(exe)],
        check=True,
    )
    subprocess.run([str(exe)], check=True)


def check_config(tree: Path) -> None:
    proc_reg = (tree / "osfmk/arm64/proc_reg.h").read_text()
    if not re.search(r"#define\s+CONFIG_THREAD_GROUPS\s+1\b", proc_reg):
        raise SystemExit("CONFIG_THREAD_GROUPS is not 1 in osfmk/arm64/proc_reg.h")
    master = (tree / "config/MASTER").read_text()
    if not re.search(r"^\s*options\s+CONFIG_SCHED_AUTO_JOIN\b", master, re.M):
        raise SystemExit("CONFIG_SCHED_AUTO_JOIN missing from config/MASTER")
    # The series' ordering and presence.
    entries = [line.strip() for line in SERIES.read_text().splitlines() if line.strip()]
    for expected in (
        "0051-x1e-host-vm-stats-newer-revision.patch",
        "0052-x1e-work-interval-instance-start-update-finish.patch",
        "0053-x1e-work-interval-release-thread-group.patch",
        "0054-x1e-work-interval-create2-privilege-selection.patch",
        "0055-x1e-priv-restore-work-interval-mac-policy.patch",
    ):
        if expected not in entries:
            raise SystemExit(f"{expected} missing from patches/xnu-x1e/series")


def apply_series(tree: Path, tmp: Path) -> None:
    work = tmp / "xnu"
    shutil.copytree(tree, work, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    for entry in [line.strip() for line in SERIES.read_text().splitlines() if line.strip()]:
        patch = PATCHES / entry
        if not patch.is_file():
            raise SystemExit(f"series entry has no patch file: {entry}")
        with patch.open("rb") as handle:
            result = subprocess.run(
                ["patch", "-s", "-p1", "--no-backup-if-mismatch"],
                cwd=work, stdin=handle, capture_output=True,
            )
        if result.returncode != 0:
            raise SystemExit(
                f"patch {entry} failed in clean XNU tree: "
                f"{result.stdout.decode(errors='replace')} {result.stderr.decode(errors='replace')}"
            )
    host = (work / "osfmk/kern/host.c").read_text()
    for needle in ("newest_user_count = 104", "if (*count > newest_user_count)", "*count = HOST_VM_INFO64_REV3_COUNT"):
        if needle not in host:
            raise SystemExit(f"host.c missing expected LOG-04 logic: {needle}")
    wi = (work / "osfmk/kern/work_interval.c").read_text()
    for needle in ("kern_work_interval_instance_ctl", "thread_group_release(work_interval->wi_group)"):
        if needle not in wi:
            raise SystemExit(f"work_interval.c missing expected logic: {needle}")
    syswi = (work / "bsd/kern/sys_work_interval.c").read_text()
    for needle in ("WORK_INTERVAL_OPERATION_START", "copyout(&kwii_args.instance_id", "WORK_INTERVAL_TYPE_CA_CLIENT"):
        if needle not in syswi:
            raise SystemExit(f"sys_work_interval.c missing expected logic: {needle}")
    priv = (work / "bsd/kern/kern_priv.c").read_text()
    if "if (priv == PRIV_WORK_INTERVAL)" in priv:
        raise SystemExit("blanket PRIV_WORK_INTERVAL override still present after 0055")
    print(f"clean series application: OK ({len([l for l in SERIES.read_text().splitlines() if l.strip()])} patches)")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="x1e-xnu-wi-") as raw:
        tmp = Path(raw)
        compile_and_run(tmp)
        tree = find_xnu_tree()
        if tree is None:
            print("NOTE: no XNU source tree found; ABI/model checks ran, series apply/config check skipped")
            return 0
        print(f"XNU baseline: {tree}")
        check_config(tree)
        apply_series(tree, tmp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
