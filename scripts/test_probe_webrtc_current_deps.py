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

    def test_delegated_conversion_and_guard(self):
        files = {
            "include/libyuv/version.h": b"#define LIBYUV_VERSION 1974\n",
            "source/convert.cc": (
                b"static int I4xxToI420(int a) { int r; r = ScalePlane(a); "
                b"if (r != 0) { return r; } r = ScalePlane(a); return r; } "
                b"int I422ToI420(int a) { return I4xxToI420(a); }"),
            "source/scale.cc": (
                b"int ScalePlane(int src_width, int src_height) { "
                b"if (src_width > 32768 || src_height < -32767 || "
                b"src_height > 32767) { return -1; } return 0; }"),
            "LICENSE": b"license", "PATENTS": b"patents",
        }
        report = probe.inspect_yuv(files)
        self.assertTrue(report["I422ToI420_delegates_to_I4xxToI420"])
        self.assertEqual(report["helper_scaleplane_calls"], 2)
        self.assertTrue(report["helper_checks_first_scale_result"])
        self.assertTrue(report["helper_returns_final_scale_result"])
        self.assertTrue(report["scaleplane_width_and_signed_height_guard"])
        files["source/scale.cc"] = b"int ScalePlane(int a) { /* src_width > 32768 */ return 0; }"
        self.assertFalse(probe.inspect_yuv(files)["scaleplane_width_and_signed_height_guard"])

    def test_license_normalization(self):
        self.assertEqual(probe.normalized_license(b"".decode()), "")
        self.assertEqual(probe.normalized_license("A &quot;B&quot;\nC"), 'A "B" C')

    def test_yuv_markers(self):
        files = {"include/libyuv/version.h": b"#define LIBYUV_VERSION 1982\n",
                 "source/convert.cc": b"int I422ToI420(int a) { if (a) { CopyPlane(); } HalfPlane(); return 0; }",
                 "LICENSE": b"license", "PATENTS": b"patents",
                 "source/scale.cc": b"int ScalePlane(int a) { return 0; }"}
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
