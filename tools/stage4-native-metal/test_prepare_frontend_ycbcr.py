#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host tests for prepare-frontend render encoder dealloc insertion around YCbCr blocks."""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("prepare_frontend", HERE / "prepare-frontend.py")
FRONTEND = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FRONTEND)

FENCE = """    nm_v2_batch_fence_sync(_cmdBuf->_batch, 0u);
    _cmdBuf->_hasGpuCommands = YES;
}
@end
"""


class PrepareFrontendTests(unittest.TestCase):
    def test_ycbcr_gap_keeps_converter_block(self) -> None:
        source = (
            "@implementation NMV2BlitCommandEncoder\n"
            "- (void)waitForFence:(id)fence {\n" + FENCE +
            "\n#include \"nm_ycbcr_2p_metallib.h\"\n"
            "// converter block\n"
            "@implementation NMV2RenderCommandEncoder\n"
        )
        out = FRONTEND.add_render_encoder_dealloc(source)
        self.assertEqual(out.count("(void)dealloc"), 1)
        self.assertIn(
            "    _cmdBuf->_hasGpuCommands = YES;\n}\n- (void)dealloc {\n"
            "    if (!_ended) {\n        [self endEncoding];\n    }\n}\n@end\n\n"
            "#include \"nm_ycbcr_2p_metallib.h\"",
            out,
        )
        self.assertIn("@implementation NMV2RenderCommandEncoder", out)
        self.assertIn("// converter block", out)

    def test_without_ycbcr_gap_uses_direct_marker(self) -> None:
        source = (
            "@implementation NMV2BlitCommandEncoder\n"
            "- (void)waitForFence:(id)fence {\n" + FENCE +
            "\n@implementation NMV2RenderCommandEncoder\n"
        )
        out = FRONTEND.add_render_encoder_dealloc(source)
        self.assertEqual(out.count("(void)dealloc"), 1)
        self.assertIn("- (void)dealloc {", out)
        self.assertIn("@implementation NMV2RenderCommandEncoder", out)

    def test_missing_marker_rejected(self) -> None:
        with self.assertRaises(ValueError):
            FRONTEND.add_render_encoder_dealloc("@implementation SomethingElse\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
