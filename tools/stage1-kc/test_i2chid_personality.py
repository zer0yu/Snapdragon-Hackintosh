#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""LOG-09 host check: generated X1EI2CHID personality table is codeless-event-driver
bound to the touchscreen only and keeps SnapI2CHIDBus intact."""
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))

from i2chid_personalities import i2chid_personalities  # noqa: E402


class I2CHIDPersonalityTest(unittest.TestCase):
    def setUp(self):
        self.p = i2chid_personalities("com.x1e.driver.I2CHID")

    def test_bus_personality_kept(self):
        self.assertEqual(
            self.p["SnapI2CHIDBus"],
            {
                "CFBundleIdentifier": "com.x1e.driver.I2CHID",
                "IOClass": "SnapI2CHIDBus",
                "IOProviderClass": "IOPlatformDevice",
                "IONameMatch": "snapintosh,geni-i2c-hid",
            },
        )

    def test_touch_event_driver_exact_match_and_props(self):
        self.assertIn("X1EI2CHIDTouchEventDriver", self.p)
        ev = self.p["X1EI2CHIDTouchEventDriver"]
        self.assertEqual(ev["CFBundleIdentifier"], "com.apple.iokit.IOHIDFamily")
        self.assertEqual(ev["IOClass"], "IOHIDEventDriver")
        self.assertEqual(ev["IOProviderClass"], "IOHIDInterface")
        self.assertEqual(ev["VendorID"], 10182)
        self.assertEqual(ev["ProductID"], 291)
        self.assertEqual(ev["IOProbeScore"], 3000)
        self.assertIs(ev["DigitizerCollectionDispatch"], True)
        self.assertIs(ev["DisplayIntegrated"], True)
        # Only the touchscreen matches; no wildcard/keyboard/trackpad identifiers.
        for key in ("IONameMatch", "IOPropertyMatch", "IOParentMatch"):
            self.assertNotIn(key, ev)
        self.assertEqual(set(ev), {
            "CFBundleIdentifier", "IOClass", "IOProviderClass", "VendorID", "ProductID",
            "IOProbeScore", "DigitizerCollectionDispatch", "DisplayIntegrated",
        })

    def test_build_script_uses_generator(self):
        script = (HERE / "build-kc-x1e.sh").read_text()
        self.assertIn('"personalities": i2chid_personalities("com.x1e.driver.I2CHID")', script)
        self.assertIn("from i2chid_personalities import i2chid_personalities", script)


if __name__ == "__main__":
    unittest.main(verbosity=2)
