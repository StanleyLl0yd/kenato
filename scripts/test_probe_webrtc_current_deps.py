#!/usr/bin/env python3
import unittest

import probe_webrtc_current_deps as probe


class DepsTests(unittest.TestCase):
    def fixture(self, expression):
        return ("vars = {'host': 'https://chromium.googlesource.com', 'revision': '"
                + "a" * 40 + "'}\ndeps = {'src/third_party/libyuv': {'url': "
                + expression + "}}\n").encode()

    def test_exact_deps(self):
        data = self.fixture("Var('host') + '/libyuv/libyuv.git@' + Var('revision')")
        self.assertEqual(probe.inspect_deps(data)["libyuv_commit"], "a" * 40)

    def test_does_not_execute_deps(self):
        data = self.fixture("__import__('os').system('false')")
        with self.assertRaises(ValueError):
            probe.inspect_deps(data)

    def test_unpinned_or_unexpected_url(self):
        for expression in ("'https://chromium.googlesource.com/libyuv/libyuv@main'",
                           "'https://example.org/libyuv/libyuv@' + Var('revision')"):
            with self.assertRaises(ValueError):
                probe.inspect_deps(self.fixture(expression))

    def test_duplicate_declaration(self):
        data = self.fixture("Var('host') + '/libyuv/libyuv@' + Var('revision')")
        with self.assertRaises(ValueError):
            probe.inspect_deps(data + b"\nvars = {}\n")

    def test_yuv_markers(self):
        files = {"include/libyuv/version.h": b"#define LIBYUV_VERSION 1982\n",
                 "source/convert.cc": b"int I422ToI420(int a) { if (a) { CopyPlane(); } HalfPlane(); return 0; }",
                 "LICENSE": b"license", "PATENTS": b"patents"}
        report = probe.inspect_yuv(files)
        self.assertEqual(report["libyuv_version"], 1982)
        self.assertTrue(report["I422ToI420_halfplane_marker"])
        self.assertFalse(report["I422ToI420_scaleplane_marker"])
        self.assertFalse(report["actual_binary_behavior_verified"])
        files["include/libyuv/version.h"] = b"unknown"
        with self.assertRaises(ValueError):
            probe.inspect_yuv(files)


if __name__ == "__main__":
    unittest.main()
