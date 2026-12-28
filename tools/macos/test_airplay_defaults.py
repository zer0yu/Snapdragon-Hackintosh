#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""LOG-06 AirPlay/ScreenSharing defaults persistence tests."""
import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "x1e-airplay-defaults.py"
PLIST = HERE / "com.x1e.airplay-defaults.plist"


def read_plist(root: Path, name: str) -> dict:
    return plistlib.loads((root / "Library/Preferences" / name).read_bytes())


class AirplayDefaultsTests(unittest.TestCase):
    def run_script(self, root: Path, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(SCRIPT), "--root", str(root), *args],
                              capture_output=True, text=True)

    def test_creates_all_four_keys_with_exact_types(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc = self.run_script(root)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            airplay = read_plist(root, "com.apple.airplay.plist")
            self.assertEqual(airplay["senderSupports4k60444"], 0)
            self.assertIs(type(airplay["senderSupports4k60444"]), int)
            self.assertEqual(airplay["AVConferenceBasedScreenMirroring"], 0)
            self.assertIs(type(airplay["AVConferenceBasedScreenMirroring"]), int)
            coremedia = read_plist(root, "com.apple.coremedia.plist")
            self.assertEqual(coremedia["wirelessdisplay_encoder_codec_type"], "avc1")
            sharing = read_plist(root, "com.apple.ScreenSharingServer.plist")
            self.assertIs(sharing["hostSettings"]["preventHighPerformanceConnections"], True)
            # Optional OPP keys are not written.
            for name, data in (("airplay", airplay), ("coremedia", coremedia), ("sharing", sharing)):
                text = repr(data)
                self.assertNotIn("GATT", text)
                self.assertNotIn("SkipBluetoothAutomaticFirmwareUpdate", text)
                self.assertNotIn("PINPairingAirDrop", text)
            self.assertTrue(self.run_script(root, "--check").returncode == 0)

    def test_idempotent_second_run_does_not_rewrite(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.assertEqual(self.run_script(root).returncode, 0)
            paths = [root / "Library/Preferences" / name for name in
                     ("com.apple.airplay.plist", "com.apple.coremedia.plist", "com.apple.ScreenSharingServer.plist")]
            first = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths}
            proc = self.run_script(root)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("already up to date", proc.stdout)
            for p in paths:
                self.assertEqual((p.read_bytes(), p.stat().st_mtime_ns), first[p])

    def test_preserves_other_keys_and_existing_host_settings(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            prefs = root / "Library/Preferences"
            prefs.mkdir(parents=True)
            (prefs / "com.apple.ScreenSharingServer.plist").write_bytes(plistlib.dumps({
                "hostSettings": {"allowIncomingConnections": True, "nested": {"x": 1}},
                "unrelated": ["a", "b"],
            }))
            (prefs / "com.apple.airplay.plist").write_bytes(plistlib.dumps({
                "senderSupports4k60444": "0",  # wrong type must be corrected
                "keepMe": 42,
            }))
            (prefs / "com.apple.coremedia.plist").write_bytes(plistlib.dumps({"other":"value"}))
            proc = self.run_script(root)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            sharing = read_plist(root, "com.apple.ScreenSharingServer.plist")
            self.assertEqual(sharing["hostSettings"]["allowIncomingConnections"], True)
            self.assertEqual(sharing["hostSettings"]["nested"], {"x": 1})
            self.assertIs(sharing["hostSettings"]["preventHighPerformanceConnections"], True)
            self.assertEqual(sharing["unrelated"], ["a", "b"])
            airplay = read_plist(root, "com.apple.airplay.plist")
            self.assertEqual(airplay["keepMe"], 42)
            self.assertIs(type(airplay["senderSupports4k60444"]), int)
            coremedia = read_plist(root, "com.apple.coremedia.plist")
            self.assertEqual(coremedia["other"], "value")
            self.assertEqual(coremedia["wirelessdisplay_encoder_codec_type"], "avc1")

    def test_refuses_non_dict_host_settings_and_malformed_plist(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            prefs = root / "Library/Preferences"
            prefs.mkdir(parents=True)
            target = prefs / "com.apple.ScreenSharingServer.plist"
            target.write_bytes(plistlib.dumps({"hostSettings": ["not", "a", "dict"]}))
            proc = self.run_script(root)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(plistlib.loads(target.read_bytes()), {"hostSettings": ["not", "a", "dict"]})
            bad = prefs / "com.apple.airplay.plist"
            bad.write_bytes(b"not a plist")
            proc = self.run_script(root)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(bad.read_bytes(), b"not a plist")

    def test_check_reports_missing_and_wrong_values(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.assertEqual(self.run_script(root, "--check").returncode, 1)
            self.assertEqual(self.run_script(root).returncode, 0)
            self.assertEqual(self.run_script(root, "--check").returncode, 0)

    def test_launchdaemon_plist(self):
        data = plistlib.loads(PLIST.read_bytes())
        self.assertEqual(data["Label"], "com.x1e.airplay-defaults")
        self.assertTrue(data["RunAtLoad"])
        self.assertEqual(data["ProgramArguments"][0], "/usr/bin/python3")
        self.assertEqual(data["ProgramArguments"][1], "/usr/local/libexec/x1e-airplay-defaults.py")


if __name__ == "__main__":
    unittest.main(verbosity=2)
