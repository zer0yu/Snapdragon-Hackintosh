#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""LOG-02 disabled-jobs framework tests (fake launchctl backend, default list empty)."""
import json
import plistlib
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import disabled_jobs as dj  # noqa: E402

LIST = HERE / "disabled-jobs.list"
PLIST = HERE / "com.x1e.disabled-jobs.plist"


# Simpler: define the fake cleanly without attribute shadowing.
class LaunchctlFake:
    def __init__(self, services=(), disabled=None, gui_uids=(501,)):
        self.services = set(services)
        self.disabled = {d: dict(m) for d, m in (disabled or {}).items()}
        self.gui_uids = list(gui_uids)
        self.calls = []
        self.fail_disable = set()
        self.fail_enable = set()
        self.statuses = {}

    def gui_domains(self):
        return list(self.gui_uids)

    def exists(self, domain, label):
        return (domain, label) in self.services

    def overrides(self, domain):
        return dict(self.disabled.get(domain, {}))

    def set_disabled(self, domain, label, disabled):
        key = f"{domain}/{label}"
        self.calls.append(("disable" if disabled else "enable", key))
        if disabled and key in self.fail_disable:
            return False
        if not disabled and key in self.fail_enable:
            return False
        self.disabled.setdefault(domain, {})[label] = disabled
        return True

    def status(self, domain, label):
        if (domain, label) in self.statuses:
            return self.statuses[(domain, label)]
        return dj.ServiceStatus(domain=domain, label=label,
                                exists=(domain, label) in self.services,
                                disabled=bool(self.disabled.get(domain, {}).get(label, False)),
                                loaded=(domain, label) in self.services,
                                state="running" if (domain, label) in self.services else "")


class DisabledJobsTests(unittest.TestCase):
    def make(self, tmp: Path, desired: str | None, backend: LaunchctlFake, **kwargs):
        list_path = tmp / "disabled-jobs"
        if desired is not None:
            list_path.write_text(desired, encoding="utf-8")
        state = tmp / "state.json"
        mgr = dj.DisabledJobsManager(backend, list_path=list_path, state_path=state, **kwargs)
        return mgr, state

    def test_default_shipped_list_is_empty(self):
        entries = dj.parse_job_list(LIST.read_text(encoding="utf-8"))
        self.assertEqual(entries, [])
        backend = LaunchctlFake(services={("system", "com.apple.watchdogd")},
                                disabled={"system": {"com.apple.watchdogd": True}})
        with tempfile.TemporaryDirectory() as td:
            mgr, state = self.make(Path(td), None, backend, log=lambda _: None)
            # Missing list behaves as empty desired list.
            summary = mgr.apply()
            self.assertEqual(summary["disabled"], [])
            self.assertEqual(backend.calls, [])
            self.assertFalse(state.exists())

    def test_disable_is_owned_and_idempotent(self):
        backend = LaunchctlFake(services={("system", "com.example.a")})
        with tempfile.TemporaryDirectory() as td:
            mgr, state = self.make(Path(td), "com.example.a # crash loop\n", backend, log=lambda _: None)
            s1 = mgr.apply()
            self.assertEqual(s1["disabled"], ["system/com.example.a"])
            self.assertEqual(backend.calls, [("disable", "system/com.example.a")])
            data = json.loads(state.read_text())
            self.assertEqual([(e["domain"], e["label"]) for e in data["owned"]], [("system", "com.example.a")])
            # Second apply: still disabled and owned; no new launchctl call.
            backend.calls.clear()
            s2 = mgr.apply()
            self.assertEqual(s2["disabled"], [])
            self.assertEqual(backend.calls, [])
            self.assertEqual(json.loads(state.read_text())["owned"][0]["label"], "com.example.a")

    def test_already_disabled_by_user_is_not_owned_or_reenabled(self):
        backend = LaunchctlFake(services={("system", "com.example.a"), ("system", "com.example.u")},
                                disabled={"system": {"com.example.u": True}})
        with tempfile.TemporaryDirectory() as td:
            mgr, state = self.make(Path(td), "com.example.a\ncom.example.u\n", backend, log=lambda _: None)
            s = mgr.apply()
            self.assertEqual(s["disabled"], ["system/com.example.a"])
            self.assertEqual(s["already_disabled"], ["system/com.example.u"])
            owned = [e["label"] for e in json.loads(state.read_text())["owned"]]
            self.assertEqual(owned, ["com.example.a"])
            backend.calls.clear()
            r = mgr.restore()
            self.assertEqual(r["enabled"], ["system/com.example.a"])
            self.assertEqual(backend.calls, [("enable", "system/com.example.a")])
            self.assertTrue(backend.disabled["system"]["com.example.u"], "user-disabled job stays disabled")
            self.assertFalse(backend.disabled["system"]["com.example.a"])

    def test_restore_is_idempotent_and_state_cleared(self):
        backend = LaunchctlFake(services={("system", "com.example.a")})
        with tempfile.TemporaryDirectory() as td:
            mgr, state = self.make(Path(td), "com.example.a\n", backend, log=lambda _: None)
            mgr.apply()
            backend.calls.clear()
            r1 = mgr.restore()
            self.assertEqual(r1["enabled"], ["system/com.example.a"])
            self.assertEqual(r1["owned"], [])
            r2 = mgr.restore()
            self.assertEqual(r2["enabled"], [])
            self.assertEqual(backend.calls, [("enable", "system/com.example.a")])
            self.assertEqual(json.loads(state.read_text())["owned"], [])

    def test_upgrade_removed_job_restored_added_job_disabled(self):
        backend = LaunchctlFake(services={("system", "a"), ("system", "b"), ("system", "c")})
        with tempfile.TemporaryDirectory() as td:
            mgr, state = self.make(Path(td), "a\nb\n", backend, log=lambda _: None)
            mgr.apply()
            (Path(td) / "disabled-jobs").write_text("b\nc\n", encoding="utf-8")
            backend.calls.clear()
            s = mgr.apply()
            self.assertEqual(sorted(s["re_enabled"]), ["system/a"])
            self.assertEqual(s["disabled"], ["system/c"])
            self.assertEqual(backend.calls, [("enable", "system/a"), ("disable", "system/c")])
            owned = [e["label"] for e in json.loads(state.read_text())["owned"]]
            self.assertEqual(owned, ["b", "c"])

    def test_missing_service_skipped_other_jobs_continue(self):
        backend = LaunchctlFake(services={("system", "present")})
        with tempfile.TemporaryDirectory() as td:
            mgr, _ = self.make(Path(td), "absent\npresent\n", backend, log=lambda _: None)
            s = mgr.apply()
            self.assertEqual(s["missing"], ["system/absent"])
            self.assertEqual(s["disabled"], ["system/present"])

    def test_failure_does_not_block_other_jobs_or_set_state(self):
        backend = LaunchctlFake(services={("system", "a"), ("system", "b")})
        backend.fail_disable.add("system/a")
        with tempfile.TemporaryDirectory() as td:
            mgr, state = self.make(Path(td), "a\nb\n", backend, log=lambda _: None)
            s = mgr.apply()
            self.assertEqual(s["disabled"], ["system/b"])
            self.assertTrue(any("disable failed: system/a" in e for e in s["errors"]))
            owned = [e["label"] for e in json.loads(state.read_text())["owned"]]
            self.assertEqual(owned, ["b"])
            # Restore failure keeps ownership for retry.
            backend.fail_enable.add("system/b")
            r = mgr.restore()
            self.assertEqual(r["enabled"], [])
            self.assertEqual([e["label"] for e in json.loads(state.read_text())["owned"]], ["b"])

    def test_security_sensitive_jobs_require_explicit_authorization(self):
        backend = LaunchctlFake(services={("system", "com.apple.endpointsecurity.endpointsecurityd"),
                                          ("system", "com.apple.watchdogd")})
        with tempfile.TemporaryDirectory() as td:
            desired = "com.apple.endpointsecurity.endpointsecurityd\ncom.apple.watchdogd\n"
            mgr, state = self.make(Path(td), desired, backend, log=lambda _: None)
            s = mgr.apply()
            self.assertEqual(s["disabled"], [])
            self.assertEqual(sorted(s["skipped_security"]),
                             ["system/com.apple.endpointsecurity.endpointsecurityd", "system/com.apple.watchdogd"])
            self.assertEqual(backend.calls, [])
            self.assertFalse(state.exists())
            # Authorized single label is disabled and recorded.
            mgr2, state2 = self.make(Path(td), desired, backend, log=lambda _: None,
                                     allow_security_labels=["com.apple.endpointsecurity.endpointsecurityd"])
            s2 = mgr2.apply()
            self.assertEqual(s2["disabled"], ["system/com.apple.endpointsecurity.endpointsecurityd"])
            self.assertEqual(s2["skipped_security"], ["system/com.apple.watchdogd"])
            owned = [e["label"] for e in json.loads(state2.read_text())["owned"]]
            self.assertEqual(owned, ["com.apple.endpointsecurity.endpointsecurityd"])

    def test_gui_jobs_expand_to_local_uids(self):
        backend = LaunchctlFake(services={("gui/501", "com.example.agent"), ("gui/502", "com.example.agent")},
                                gui_uids=(501, 502))
        with tempfile.TemporaryDirectory() as td:
            mgr, _ = self.make(Path(td), "gui/com.example.agent\n", backend, log=lambda _: None)
            s = mgr.apply()
            self.assertEqual(sorted(s["disabled"]), ["gui/501/com.example.agent", "gui/502/com.example.agent"])

    def test_check_reports_existence_crash_and_missing_dependencies(self):
        backend = LaunchctlFake(services={("system", "a"), ("system", "b")})
        backend.statuses[("system", "a")] = dj.ServiceStatus(
            domain="system", label="a", exists=True, disabled=False, loaded=False,
            state="not running", runs=12, last_exit_code=35)
        backend.statuses[("system", "b")] = dj.ServiceStatus(
            domain="system", label="b", exists=True, disabled=False, loaded=False,
            state="not running", runs=5, last_exit_code=1)
        deps = lambda spec: ["AppleEndpointSecurityDriver"] if spec.label == "b" else []
        with tempfile.TemporaryDirectory() as td:
            mgr, _ = self.make(Path(td), "a\nb\nmissing\n", backend, dependency_probe=deps, log=lambda _: None)
            report = {row["job"]: row for row in mgr.check()}
            self.assertEqual(report["system/a"]["classification"], "crash-loop")
            self.assertEqual(report["system/b"]["classification"], "missing-dependencies")
            self.assertEqual(report["system/missing"]["classification"], "missing-service")

    def test_plist_valid_and_defaults_to_empty_list(self):
        data = plistlib.loads(PLIST.read_bytes())
        self.assertEqual(data["Label"], "com.x1e.disabled-jobs")
        self.assertTrue(data["RunAtLoad"])
        self.assertNotIn("KeepAlive", data)
        args = data["ProgramArguments"]
        self.assertEqual(args[0], "/usr/bin/python3")
        self.assertEqual(args[1], "/usr/local/libexec/x1e-disabled-jobs.py")
        self.assertIn("--apply", args)
        self.assertIn("/usr/local/share/x1e/disabled-jobs", args)


if __name__ == "__main__":
    unittest.main(verbosity=2)
