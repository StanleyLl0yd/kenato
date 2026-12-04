#!/usr/bin/env python3
import io
from pathlib import Path
import tarfile
import subprocess
import tempfile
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

    def test_rust_archive_pin_requires_exact_declaration(self):
        name, digest, size, generation = probe.RUST_ARCHIVES["M160"]
        entry = {"bucket": "chromium-browser-clang", "objects": [
            {"object_name": name, "sha256": digest, "size_bytes": size,
             "generation": generation, "condition": 'host_os == "linux" and non_git_source',
             "status": "EXACT_DECLARED_OBJECT"}]}
        deps = {"toolchain_declarations": {probe.TOOLCHAIN_MOUNTS[0]: entry}}
        self.assertEqual(probe.verify_rust_declaration("M160", deps),
                         probe.RUST_ARCHIVES["M160"])
        with self.assertRaises(ValueError):
            probe.verify_rust_declaration("M159", deps)
        entry["objects"][0]["generation"] += 1
        with self.assertRaises(ValueError):
            probe.verify_rust_declaration("M160", deps)

    def test_rust_license_tar_no_extraction_or_duplicate(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "rust.tar.xz"
            def build(duplicate=False, symlink=False):
                with tarfile.open(path, "w:xz") as archive:
                    names = list(probe.RUST_LICENSE_PATHS)
                    if duplicate:
                        names.append(names[0])
                    for name in names:
                        member = tarfile.TarInfo("rust-toolchain/" + name)
                        if symlink:
                            member.type = tarfile.SYMTYPE
                            member.linkname = "/etc/passwd"
                            archive.addfile(member)
                        else:
                            member.size = 7
                            archive.addfile(member, io.BytesIO(b"license"))
            build()
            self.assertEqual(set(probe.read_rust_license_archive(path)),
                             set(probe.RUST_LICENSE_PATHS))
            self.assertEqual(list(Path(root).iterdir()), [path])
            build(duplicate=True)
            with self.assertRaises(ValueError):
                probe.read_rust_license_archive(path)
            build(symlink=True)
            with self.assertRaises(ValueError):
                probe.read_rust_license_archive(path)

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


    def test_g722_graph_pinned_source_inventory(self):
        def fake(root, revision, path):
            self.assertEqual(root, probe.WEBRTC)
            self.assertEqual(revision, probe.prior.CANDIDATES["M160"])
            return path.encode()
        report = probe.collect_g722_graph(fake)
        self.assertEqual(set(report["sources"]), set(probe.G722_GRAPH_PATHS))
        self.assertTrue(report["all_requested_sources_retrieved"])
        self.assertFalse(report["retrieval_errors"])
        for path, row in report["sources"].items():
            self.assertEqual(row["sha256"], probe.sha(path.encode()))
            self.assertEqual(row["bytes"], len(path.encode()))
            self.assertEqual(row["source"], path)
        for key in ("gn_graph_evaluated", "actual_link_closure_verified",
                    "g722_removal_verified", "license_clearance", "vendor_approved"):
            self.assertFalse(report[key])

    def test_g722_graph_partial_failure_is_not_clearance(self):
        def fake(root, revision, path):
            if path == probe.G722_GRAPH_PATHS[0]:
                raise subprocess.TimeoutExpired("curl", 1)
            if path == probe.G722_GRAPH_PATHS[1]:
                return b"\xff"
            if path == probe.G722_GRAPH_PATHS[2]:
                return b""
            return b"source"
        report = probe.collect_g722_graph(fake)
        self.assertFalse(report["all_requested_sources_retrieved"])
        self.assertEqual(set(report["retrieval_errors"]), set(probe.G722_GRAPH_PATHS[:3]))
        self.assertEqual(len(report["sources"]), len(probe.G722_GRAPH_PATHS) - 3)
        self.assertFalse(report["vendor_approved"])

    def test_g722_graph_fetch_allowlist_is_m160_only(self):
        for revision, path in ((probe.prior.CANDIDATES["M159"], "BUILD.gn"),
                               (probe.prior.CANDIDATES["M160"], "../BUILD.gn"),
                               ("a" * 40, "BUILD.gn")):
            with self.assertRaises(ValueError):
                probe.fetch(probe.WEBRTC, revision, path)


if __name__ == "__main__":
    unittest.main()
