#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host tests for LOG-08 fail-safe ANE bootstrap/npud launcher (mocked launchctl/sysctl)."""
import os
import shutil
import plistlib
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
ANE = ROOT / "tools/cdsp-npu/ane_system"
BOOTSTRAP = ANE / "x1e-ane-bootstrap.sh"
NPUD_START = ANE / "x1e-npud-start.sh"

FAKE_LAUNCHCTL = r'''#!/usr/bin/env python3
import json, os, plistlib, sys
from pathlib import Path
state_path = Path(os.environ["FAKE_LAUNCHCTL_STATE"])
state = json.loads(state_path.read_text()) if state_path.exists() else {"disabled": [], "running": [], "loaded": [], "calls": []}
args = sys.argv[1:]
state["calls"].append(args)
def save(): state_path.write_text(json.dumps(state))
def label_from_plist(path):
    try:
        return plistlib.loads(Path(path).read_bytes()).get("Label", "")
    except Exception:
        return ""
if args and args[0] == "bootout":
    target = args[1]
    label = target.split("/", 1)[1] if "/" in target else target
    state["running"] = [x for x in state["running"] if x != label]
    state["loaded"] = [x for x in state["loaded"] if x != label]
elif args and args[0] == "disable":
    label = args[1].split("/", 1)[1]
    if label not in state["disabled"]: state["disabled"].append(label)
elif args and args[0] == "enable":
    label = args[1].split("/", 1)[1]
    state["disabled"] = [x for x in state["disabled"] if x != label]
elif args and args[0] == "bootstrap":
    label = label_from_plist(args[2])
    if label and label not in state["loaded"]: state["loaded"].append(label)
elif args and args[0] == "kickstart":
    label = args[-1].split("/", 1)[1]
    if label == "com.x1e.aned" and os.environ.get("FAKE_ANED_FAIL") == "1":
        pass
    elif label in state["loaded"] or label == "com.x1e.aned":
        if label not in state["running"]: state["running"].append(label)
elif args and args[0] == "print":
    label = args[1].split("/", 1)[1]
    if label in state["running"]:
        print(f"system/{label} = {{ state = running }}")
        save(); sys.exit(0)
    save(); sys.exit(113)
save()
sys.exit(0)
'''

FAKE_SYSCTL = r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path
args = sys.argv[1:]
log = Path(os.environ["FAKE_SYSCTL_LOG"])
with log.open("a") as f: f.write(" ".join(args) + "\n")
if args[:1] == ["-w"]:
    sys.exit(0)
if args[:2] == ["-n", "debug.x1e_cdsp_stats"]:
    if os.environ.get("FAKE_CDSP_READY", "1") == "1":
        print("stage=11 glinkUp=1 activeNpu=0 rootPdStage=5")
    else:
        print("stage=3 glinkUp=0 rootPdStage=0")
    sys.exit(0)
if args[:2] == ["-n", "debug.x1e_ane_chipid"]:
    sys.exit(0)
sys.exit(1)
'''


class AneFailSafeTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="x1e-ane-test-")
        self.base = Path(self.td.name)
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.launchctl = self.bin / "launchctl"
        self.launchctl.write_text(FAKE_LAUNCHCTL)
        self.launchctl.chmod(0o755)
        self.sysctl = self.bin / "sysctl"
        self.sysctl.write_text(FAKE_SYSCTL)
        self.sysctl.chmod(0o755)
        self.state = self.base / "launchctl.json"
        self.sysctl_log = self.base / "sysctl.log"
        self.dsp = self.base / "dsp"
        self.dsp.mkdir()
        (self.dsp / "fastrpc_shell_unsigned_3").write_text("fw")
        (self.dsp / "libx1e_npu_skel.so").write_text("skel")
        self.fw_dsp = self.base / "fw-dsp"
        self.fw_dsp.mkdir()
        self.aned_bin = self.bin / "x1e-aned"
        self.aned_bin.write_text("#!/bin/sh\nexit 0\n")
        self.aned_bin.chmod(0o755)
        self.aned_plist = self.base / "com.x1e.aned.plist"
        self.aned_plist.write_bytes(plistlib.dumps({"Label": "com.x1e.aned"}))
        self.apple_aned = self.base / "com.apple.aned.plist"
        self.apple_aneuserd = self.base / "com.apple.aneuserd.plist"
        self.apple_aned.write_bytes(plistlib.dumps({"Label": "com.apple.aned"}))
        self.apple_aneuserd.write_bytes(plistlib.dumps({"Label": "com.apple.aneuserd"}))
        self.ane_stat = self.bin / "x1e-ane-stat"
        self.ane_stat.write_text("#!/bin/sh\nif [ \"${FAKE_HMX:-1}\" = 1 ]; then echo 'npud     : online   hmx=1 vtcm=8192KB'; else echo 'npud : offline hmx=0'; fi\n")
        self.ane_stat.chmod(0o755)
        self.sock = self.base / "x1e-npud.sock"
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(self.sock))
        s.close()
        self.disabled_file = self.base / "x1e-ane-disabled"
        self.disabled_db = self.base / "disabled.plist"
        self.disabled_db.write_text("db")
        self.disabled_bak = self.base / "x1e-ane-backup-disabled.plist"

    def tearDown(self):
        self.td.cleanup()

    def bootstrap_env(self, **overrides):
        env = dict(os.environ)
        env.update({
            "X1E_ANE_DISABLED_FILE": str(self.disabled_file),
            "X1E_DSP_DIR": str(self.dsp),
            "X1E_FW_DSP_DIR": str(self.fw_dsp),
            "X1E_ANED_BIN": str(self.aned_bin),
            "X1E_ANED_PLIST": str(self.aned_plist),
            "X1E_NPUD_SOCK": str(self.sock),
            "X1E_ANE_STAT_BIN": str(self.ane_stat),
            "X1E_LAUNCHD_DISABLED_DB": str(self.disabled_db),
            "X1E_LAUNCHD_DISABLED_BAK": str(self.disabled_bak),
            "X1E_ANE_WAIT_TIMEOUT": "1",
            "X1E_LAUNCHCTL_BIN": str(self.launchctl),
            "X1E_SYSCTL_BIN": str(self.sysctl),
            "X1E_SLEEP_BIN": shutil.which("true") or "/usr/bin/true",
            "X1E_APPLE_ANED_PLIST": str(self.apple_aned),
            "X1E_APPLE_ANEUSERD_PLIST": str(self.apple_aneuserd),
            "FAKE_LAUNCHCTL_STATE": str(self.state),
            "FAKE_SYSCTL_LOG": str(self.sysctl_log),
        })
        env.update(overrides)
        return env

    def launchctl_state(self):
        import json
        return json.loads(self.state.read_text())

    def test_bootstrap_success_promotes_aned_and_backs_up(self):
        proc = subprocess.run(["/bin/sh", str(BOOTSTRAP)], env=self.bootstrap_env(),
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("com.x1e.aned running", proc.stdout)
        st = self.launchctl_state()
        self.assertIn("com.apple.aned", st["disabled"])
        self.assertIn("com.apple.aneuserd", st["disabled"])
        self.assertNotIn("com.x1e.aned", st["disabled"])
        self.assertIn("com.x1e.aned", st["running"])
        self.assertTrue(self.disabled_bak.exists())
        self.assertIn("-w debug.x1e_ane_chipid=1", self.sysctl_log.read_text())
        self.assertTrue(any(c[0] == "bootstrap" and str(self.aned_plist) in c for c in st["calls"]))

    def test_bootstrap_not_ready_rolls_back_without_promoting(self):
        proc = subprocess.run(["/bin/sh", str(BOOTSTRAP)],
                              env=self.bootstrap_env(FAKE_HMX="0"), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("not ready", proc.stdout)
        st = self.launchctl_state()
        self.assertNotIn("com.x1e.aned", st["running"])
        self.assertNotIn("com.apple.aned", st["disabled"])
        self.assertIn("com.apple.aned", st["loaded"])
        self.assertIn("-w debug.x1e_ane_chipid=0", self.sysctl_log.read_text())
        self.assertFalse(any(c[0] == "bootstrap" and str(self.aned_plist) in c for c in st["calls"]))
        self.assertFalse(self.disabled_bak.exists())

    def test_bootstrap_disabled_flag_keeps_stock(self):
        self.disabled_file.write_text("disabled")
        proc = subprocess.run(["/bin/sh", str(BOOTSTRAP)], env=self.bootstrap_env(),
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("disabled", proc.stdout)
        st = self.launchctl_state()
        self.assertIn("com.apple.aned", st["loaded"])
        self.assertNotIn("com.x1e.aned", st["loaded"])

    def test_bootstrap_aned_failure_rolls_back(self):
        proc = subprocess.run(["/bin/sh", str(BOOTSTRAP)],
                              env=self.bootstrap_env(FAKE_ANED_FAIL="1"), capture_output=True, text=True, timeout=20)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("failed to reach running", proc.stdout)
        st = self.launchctl_state()
        self.assertNotIn("com.x1e.aned", st["running"])
        self.assertIn("com.apple.aned", st["loaded"])
        self.assertNotIn("com.apple.aned", st["disabled"])

    def npud_env(self, **overrides):
        env = dict(os.environ)
        env.update({
            "X1E_ANE_DISABLED_FILE": str(self.disabled_file),
            "X1E_DSP_DIR": str(self.dsp),
            "X1E_FW_DSP_DIR": str(self.fw_dsp),
            "X1E_NPUD_BIN": str(self.fake_npud),
            "X1E_SYSCTL_BIN": str(self.sysctl),
            "X1E_SLEEP_BIN": shutil.which("true") or "/usr/bin/true",
            "X1E_CDSP_READY_TIMEOUT": "1",
            "FAKE_SYSCTL_LOG": str(self.sysctl_log),
        })
        env.update(overrides)
        return env

    def make_fake_npud(self):
        self.fake_npud = self.bin / "fake-npud"
        self.marker = self.base / "npud-ran"
        self.fake_npud.write_text(f"#!/bin/sh\necho ran > {self.marker}\n")
        self.fake_npud.chmod(0o755)

    def test_npud_start_success_execs_daemon(self):
        self.make_fake_npud()
        proc = subprocess.run(["/bin/sh", str(NPUD_START)], env=self.npud_env(),
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(self.marker.exists())

    def test_npud_start_disabled_missing_or_not_ready_exits_zero_without_exec(self):
        self.make_fake_npud()
        self.disabled_file.write_text("1")
        proc = subprocess.run(["/bin/sh", str(NPUD_START)], env=self.npud_env(), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(self.marker.exists())
        self.disabled_file.unlink()
        proc = subprocess.run(["/bin/sh", str(NPUD_START)], env=self.npud_env(FAKE_CDSP_READY="0"),
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("not ready", proc.stdout)
        self.assertFalse(self.marker.exists())
        (self.dsp / "libx1e_npu_skel.so").unlink()
        proc = subprocess.run(["/bin/sh", str(NPUD_START)], env=self.npud_env(), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(self.marker.exists())

    def test_firmware_fallback_runtime_paths_are_accepted(self):
        self.make_fake_npud()
        (self.dsp / "fastrpc_shell_unsigned_3").unlink()
        (self.dsp / "libx1e_npu_skel.so").unlink()
        (self.fw_dsp / "fastrpc_shell_unsigned_3").write_text("shell")
        (self.fw_dsp / "libx1e_npu_skel.so").write_text("skel")
        proc = subprocess.run(["/bin/sh", str(NPUD_START)], env=self.npud_env(),
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(self.marker.exists())
        proc = subprocess.run(["/bin/sh", str(BOOTSTRAP)], env=self.bootstrap_env(),
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("com.x1e.aned running", proc.stdout)

    def test_plists_encode_fail_safe_policy(self):
        npud = plistlib.loads((ANE / "com.x1e.npud.plist").read_bytes())
        self.assertEqual(npud["Label"], "com.x1e.npud")
        self.assertTrue(npud["RunAtLoad"])
        self.assertIs(npud["KeepAlive"]["SuccessfulExit"], False)
        self.assertEqual(npud["ThrottleInterval"], 30)
        self.assertEqual(npud["ProgramArguments"], ["/bin/sh", "/usr/local/libexec/x1e-npud-start.sh"])
        aned = plistlib.loads((ANE / "com.x1e.aned.plist").read_bytes())
        self.assertEqual(aned["Label"], "com.x1e.aned")
        self.assertIn("/private/var/db/x1e-ane-disabled", aned["KeepAlive"]["PathState"])
        self.assertIs(aned["KeepAlive"]["PathState"]["/private/var/db/x1e-ane-disabled"], False)
        self.assertGreaterEqual(aned["ThrottleInterval"], 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
