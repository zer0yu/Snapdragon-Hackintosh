# SPDX-License-Identifier: MIT
"""Personality table for the X1E GENI I2C-HID kext.

SnapI2CHIDBus binds the platform device and publishes the HID interface.
The codeless IOHIDEventDriver personality lets IOHIDFamily's in-kernel event
driver attach to only the touchscreen (Vendor 10182 / Product 291); keyboard
and trackpad have different product IDs and stay on their existing drivers.
"""

TOUCH_VENDOR_ID = 10182   # 0x27C6 Goodix
TOUCH_PRODUCT_ID = 291    # 0x0123 yoga touchscreen


def i2chid_personalities(bundle_id: str) -> dict:
    return {
        "SnapI2CHIDBus": {
            "CFBundleIdentifier": bundle_id,
            "IOClass": "SnapI2CHIDBus",
            "IOProviderClass": "IOPlatformDevice",
            "IONameMatch": "snapintosh,geni-i2c-hid",
        },
        "X1EI2CHIDTouchEventDriver": {
            "CFBundleIdentifier": "com.apple.iokit.IOHIDFamily",
            "IOClass": "IOHIDEventDriver",
            "IOProviderClass": "IOHIDInterface",
            "VendorID": TOUCH_VENDOR_ID,
            "ProductID": TOUCH_PRODUCT_ID,
            "IOProbeScore": 3000,
            "DigitizerCollectionDispatch": True,
            "DisplayIntegrated": True,
        },
    }
