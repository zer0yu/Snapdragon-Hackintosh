# SPDX-License-Identifier: MIT
"""Host tests for the read-only triage tool (YGAP-13)."""
from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("x1e_triage", ROOT / "tools/perf-suite/x1e-triage.py")
TRIAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TRIAGE)


class TriageTests(unittest.TestCase):
    def test_signatures_redaction_and_reports(self) -> None:
        lines = [
            "2026-12-20 E WindowServer hid_event_callback: Invalid event type: 11",
            "2026-12-20 E bluetoothd BD_VSC_LE_META_ADD_ADV_MATCHING_RULE completed with status 701",
            "2026-12-20 E cryptexd unexpected failure: mkdirat: [30: Read-only file system]",
            "2026-12-20 E coremedia VT-DS signalled err=-12903",
            "2026-12-20 E kernel dec=2 decOk=0 uuid 12345678-1234-1234-1234-1234567890ab ip 192.168.1.25 mac 02:11:22:33:44:55",
            "2026-12-20 E x1e-vt-encoderd decOpen failed codec=2 3840x2160",
            "2026-12-20 E Dia CommandBarRanking __NSArray0 objectAtIndex exception",
            "2026-12-20 E ghostty SetStoreUpdateService not properly entitled",
            "2026-12-20 E IOHIDLibUserClient Typeless is not entitled for keyboard access",
            "2026-12-20 E contactsd Sandbox access to file-write-create denied",
            "2026-12-20 E XProtectRemediator Pirrit Unhandled type",
            "2026-12-20 E cfprefsd Couldn't open preference file",
            "noise line",
        ]
        result = TRIAGE.triage_lines(lines)
        self.assertEqual(result["signatures"]["skylight_digitizer_noise"], 1)
        self.assertEqual(result["signatures"]["ble_vsc_701"], 1)
        self.assertEqual(result["signatures"]["cryptexd_preboot"], 1)
        self.assertEqual(result["signatures"]["video_wallpaper_12903"], 1)
        self.assertEqual(result["signatures"]["vpu_decode_stall"], 1)
        self.assertEqual(result["non_kernel"]["dia_ranking_crash"], 1)
        self.assertEqual(result["non_kernel"]["spotlight_donation_denied"], 1)
        self.assertEqual(result["non_kernel"]["hid_entitlement_denied"], 1)
        self.assertEqual(result["non_kernel"]["contacts_sandbox_write"], 1)
        self.assertEqual(result["non_kernel"]["xprotect_remediator"], 1)
        self.assertEqual(result["non_kernel"]["cfprefsd_missing_pref"], 1)
        self.assertEqual(result["non_kernel_by_log"]["LOG-12A"], 1)
        self.assertEqual(result["non_kernel_total"], 6)
        # Driver-related BLE VSC remains a driver signature, not non-kernel noise.
        self.assertNotIn("ble_vsc_701", result["non_kernel"])
        self.assertTrue(any("12345678" not in item["normalized"] and "<UUID>" in item["normalized"] for item in result["top"]))
        with tempfile.TemporaryDirectory() as td:
            reports = Path(td)
            (reports / "a.ips").write_text(json.dumps({"procName": "MTLAssetUpgraderD"}) + "\n{}\n")
            (reports / "b.ips").write_text(json.dumps({"procName": "cryptexd"}) + "\n{}\n")
            counts = TRIAGE.count_ips(reports)
            self.assertEqual(counts, {"MTLAssetUpgraderD": 1, "cryptexd": 1})
            self.assertNotIn("192.168.1.25", json.dumps(result))

    def test_healthy_decok_is_not_decode_stall(self) -> None:
        healthy = [
            "2026-12-20 Df kernel debug.x1e_vpu_status: st=20 err=0 dec=5745 decOk=0 [READY]",
            "2026-12-20 Df kernel debug.x1e_vtpv_status: err=0 drop=0",
        ]
        result = TRIAGE.triage_lines(healthy)
        self.assertNotIn("vpu_decode_stall", result["signatures"])
        failed = ["2026-12-20 E x1e-vt-encoderd dsta decOpen failed codec=2 3840x2160"]
        self.assertEqual(TRIAGE.triage_lines(failed)["signatures"]["vpu_decode_stall"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
