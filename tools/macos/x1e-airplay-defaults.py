#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Persist LOG-06 AirPlay/ScreenSharing compatibility defaults.

Writes exactly the four verified keys into /Library/Preferences plists,
preserving every other key (including other hostSettings entries), creating
missing plists, and remaining idempotent.  Optional OPP keys (Bluetooth GATT
MTU 512, SkipBluetoothAutomaticFirmwareUpdate, PINPairingAirDrop) are
intentionally NOT touched.
"""
from __future__ import annotations

import argparse
import json
import os
import plistlib
import sys
import tempfile
from pathlib import Path

# (relative plist path, key path tuple, expected value)
SETTINGS = [
    ("Library/Preferences/com.apple.airplay.plist", ("senderSupports4k60444",), 0),
    ("Library/Preferences/com.apple.airplay.plist", ("AVConferenceBasedScreenMirroring",), 0),
    ("Library/Preferences/com.apple.coremedia.plist", ("wirelessdisplay_encoder_codec_type",), "avc1"),
    ("Library/Preferences/com.apple.ScreenSharingServer.plist",
     ("hostSettings", "preventHighPerformanceConnections"), True),
]


def _same_type(actual: object, expected: object) -> bool:
    if isinstance(expected, bool):
        return isinstance(actual, bool) and actual is expected
    if isinstance(expected, int):
        return isinstance(actual, int) and not isinstance(actual, bool) and actual == expected
    if isinstance(expected, str):
        return isinstance(actual, str) and actual == expected
    return actual == expected


def _load(path: Path) -> tuple[dict, bool]:
    if not path.exists():
        return {}, True
    raw = path.read_bytes()
    data = plistlib.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top-level plist object is not a dictionary")
    return data, raw.startswith(b"bplist00")


def _write(path: Path, data: dict, binary: bool, existed: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777 if existed else 0o644
    payload = plistlib.dumps(data, fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML, sort_keys=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _set_path(data: dict, key_path: tuple[str, ...], value: object, path: Path) -> bool:
    current: object = data
    for key in key_path[:-1]:
        if key not in current:
            current[key] = {}
        nxt = current[key]
        if not isinstance(nxt, dict):
            raise ValueError(f"{path}: {'.'.join(key_path[:-1])} exists but is not a dictionary; refusing to overwrite")
        current = nxt
    leaf = key_path[-1]
    if leaf in current and _same_type(current[leaf], value):
        return False
    current[leaf] = value
    return True


def _get_path(data: dict, key_path: tuple[str, ...]) -> object:
    current: object = data
    for key in key_path:
        if not isinstance(current, dict) or key not in current:
            return None
        current = current[key]
    return current


def check(root: Path) -> tuple[bool, list[str]]:
    problems: list[str] = []
    grouped: dict[str, list] = {}
    for rel, key_path, expected in SETTINGS:
        grouped.setdefault(rel, []).append((key_path, expected))
    for rel, items in grouped.items():
        path = root / rel
        if not path.exists():
            problems.append(f"missing {rel}")
            continue
        try:
            data, _ = _load(path)
        except (OSError, ValueError, plistlib.InvalidFileException) as error:
            problems.append(f"unreadable {rel}: {error}")
            continue
        for key_path, expected in items:
            actual = _get_path(data, key_path)
            if not _same_type(actual, expected):
                problems.append(f"{rel}: {'.'.join(key_path)}={actual!r} expected {expected!r}")
    return not problems, problems


def apply(root: Path) -> list[str]:
    changes: list[str] = []
    grouped: dict[str, list] = {}
    for rel, key_path, expected in SETTINGS:
        grouped.setdefault(rel, []).append((key_path, expected))
    for rel, items in grouped.items():
        path = root / rel
        exists = path.exists()
        try:
            data, binary = _load(path)
        except plistlib.InvalidFileException as error:
            raise RuntimeError(f"{rel}: malformed plist ({error}); refusing to modify") from error
        changed = False
        for key_path, expected in items:
            if _set_path(data, key_path, expected, path):
                changes.append(f"{rel}: {'.'.join(key_path)}={expected!r}")
                changed = True
        if changed:
            _write(path, data, binary, exists)
    return changes


def _local_user_homes(root: Path) -> list[tuple[Path, int, int]]:
    """Console/local user homes that shadow the system defaults domain."""
    if root != Path("/") or os.geteuid() != 0:
        return []
    users = root / "Users"
    if not users.is_dir():
        return []
    homes: list[tuple[Path, int, int]] = []
    try:
        entries = sorted(users.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    for home in entries:
        if not home.is_dir() or home.name == "Shared":
            continue
        try:
            st = home.stat()
        except OSError:
            continue
        if st.st_uid >= 500 and (home / "Library").is_dir():
            homes.append((home, st.st_uid, st.st_gid))
    return homes


def _check_with_users(root: Path) -> tuple[bool, list[str]]:
    ok, problems = check(root)
    for home, _, _ in _local_user_homes(root):
        home_ok, home_problems = check(home)
        ok = ok and home_ok
        problems.extend(f"{home.name}: {problem}" for problem in home_problems)
    return ok, problems


def _apply_with_users(root: Path) -> list[str]:
    changes = apply(root)
    for home, uid, gid in _local_user_homes(root):
        try:
            more = apply(home)
            for rel, _, _ in SETTINGS:
                path = home / rel
                if path.exists():
                    os.chown(path, uid, gid)
        except (OSError, ValueError, RuntimeError, plistlib.InvalidFileException) as error:
            raise RuntimeError(f"user {home.name}: {error}") from error
        changes.extend(f"{home.name}/{change}" for change in more)
    return changes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/"))
    parser.add_argument("--check", action="store_true", help="verify values without writing")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    root = args.root
    if args.check:
        ok, problems = _check_with_users(root)
        if args.json:
            print(json.dumps({"ok": ok, "problems": problems}, indent=2))
        else:
            for problem in problems:
                print(problem, file=sys.stderr)
            print("airplay-defaults: OK" if ok else f"airplay-defaults: {len(problems)} problem(s)")
        return 0 if ok else 1
    try:
        changes = _apply_with_users(root)
    except (OSError, ValueError, RuntimeError, plistlib.InvalidFileException) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"ok": True, "changes": changes}, indent=2))
    else:
        if changes:
            for change in changes:
                print(f"set {change}")
        else:
            print("airplay-defaults: already up to date")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
