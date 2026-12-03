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

    def test_exact_generator_mapping_and_nested_mount(self):
        path = probe.EXTRA_GENERATOR_PATHS["dav1d"]
        mapping = probe.generator_mapping(
            b"LIB_TO_LICENSES_DICT = {'dav1d': ['third_party/dav1d/LICENSE']}")
        self.assertTrue(probe.generator_has_path(mapping, "dav1d", path))
        self.assertFalse(probe.generator_has_path(mapping, "dav1d", "../LICENSE"))
        data = (
            "vars = {}\ndeps = {'src/third_party': '"
            + probe.CHROMIUM_THIRD_PARTY + "@" + "a" * 40
            + "', 'src/third_party/dav1d/libdav1d': 'https://example.org/repo@"
            + "b" * 40 + "'}\n").encode()
        self.assertEqual(probe.dependency_mount(data, path),
                         (probe.CHROMIUM_THIRD_PARTY, "a" * 40, "dav1d/LICENSE"))
        nested = data.replace(b"src/third_party/dav1d/libdav1d", b"src/third_party/dav1d")
        with self.assertRaises(ValueError):
            probe.dependency_mount(nested, path)
        with self.assertRaises(ValueError):
            probe.dependency_mount(data, "third_party/unreviewed/LICENSE")

    def test_sframe_exact_mount_and_origin(self):
        path = probe.EXTRA_GENERATOR_PATHS["sframe"]
        data = ("vars = {}\ndeps = {'src/third_party/sframe/src': '"
                + probe.SFRAME + "@" + "a" * 40 + "'}\n").encode()
        self.assertEqual(probe.dependency_mount(data, path),
                         (probe.SFRAME, "a" * 40, "LICENSE"))
        with self.assertRaises(ValueError):
            probe.dependency_mount(data.replace(probe.SFRAME.encode(), b"https://example.org"), path)

    def test_gcs_toolchain_metadata_only(self):
        data = ("vars = {}\ndeps = {'src/third_party/rust-toolchain': "
                "{'dep_type': 'gcs', 'bucket': 'chromium-browser-clang', "
                "'objects': [{'object_name': 'Linux_x64/rust.tar.xz', "
                "'sha256sum': '" + "a" * 64 + "', 'size_bytes': 123, 'generation': 456, "
                "'condition': 'host_os == \"linux\"'}]}}").encode()
        def parse(value):
            decl = probe.assignments(value)
            return probe.toolchain_declarations(probe.dict_entries(decl["deps"]), {})[
                "src/third_party/rust-toolchain"]
        row = parse(data)
        self.assertFalse(row["archive_verified"])
        self.assertEqual(row["objects"][0]["status"], "EXACT_DECLARED_OBJECT")
        self.assertEqual(parse(data.replace(b"123", b"True"))["objects"][0]["status"],
                         "UNRESOLVED_OBJECT")
        self.assertEqual(parse(data.replace(b"Linux_x64/", b"../"))["objects"][0]["status"],
                         "UNRESOLVED_OBJECT")
        self.assertEqual(parse(data.replace(b"chromium-browser-clang", b"unreviewed"))["status"],
                         "UNRESOLVED_NON_GIT_DECLARATION")

    def test_nonliteral_generator_and_mount_not_executed(self):
        mapping = probe.generator_mapping(
            b"LIB_TO_LICENSES_DICT = {'dav1d': [__import__('os').system('false')]}")
        self.assertFalse(probe.generator_has_path(mapping, "dav1d", "third_party/dav1d/LICENSE"))
        data = b"vars = {}\ndeps = {'src/third_party': __import__('os').system('false')}"
        with self.assertRaises(ValueError):
            probe.dependency_mount(data, probe.EXTRA_GENERATOR_PATHS["dav1d"])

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
