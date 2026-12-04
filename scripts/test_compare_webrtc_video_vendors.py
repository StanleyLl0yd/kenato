#!/usr/bin/env python3
"""Offline negatives for exact-vendor video AAR comparator."""
from __future__ import annotations

import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
import zipfile
from unittest import mock

import compare_webrtc_video_vendors as target

class VideoCompareTests(unittest.TestCase):
    def test_diagnostic_preserves_failure_and_redacts_url(self):
        message = "\n".join(["* What went wrong:",
                             "Could not GET https://user:pass@example.org/a?token=secret",
                             "Received status code 429", *(["noise"] * 80)])
        diagnostic = target.bounded_gradle_diagnostic(message)
        self.assertIn("429", diagnostic)
        self.assertIn("What went wrong", diagnostic)
        self.assertNotIn("user:pass", diagnostic)
        self.assertNotIn("token=secret", diagnostic)
        self.assertLessEqual(len(diagnostic), 8000)
        self.assertEqual(target.bounded_gradle_diagnostic(None), "")

    def test_exact_pins(self):
        for label, (_url, digest, size) in target.VENDORS.items():
            target.verify_pinned(label, digest, size)
            with self.assertRaises(target.CompareError):
                target.verify_pinned(label, "0" * 64, size)
            with self.assertRaises(target.CompareError):
                target.verify_pinned(label, digest, size + 1)
        with self.assertRaises(target.CompareError):
            target.verify_pinned("unknown", "0" * 64, 1)

    def jar(self, classes):
        mem = io.BytesIO()
        with zipfile.ZipFile(mem, "w") as z:
            for name in classes:
                z.writestr(target.VIDEO_CLASSES + name + ".class", b"synthetic")
        return mem.getvalue()

    def test_video_api_full_and_missing(self):
        result = target.video_class_inventory(self.jar(target.REQUIRED_VIDEO_API))
        self.assertTrue(result["required_video_api_all_present"])
        self.assertFalse(result["optional_video_class_present"]["Camera1Enumerator"])
        result = target.video_class_inventory(self.jar(("VideoTrack",)))
        self.assertFalse(result["required_video_api_all_present"])
        self.assertTrue(result["required_video_class_present"]["VideoTrack"])
        self.assertFalse(result["required_video_class_present"]["Camera2Enumerator"])

    def test_duplicate_jar_paths_fail(self):
        mem = io.BytesIO()
        with zipfile.ZipFile(mem, "w") as archive:
            with mock.patch("warnings.warn"):
                archive.writestr("org/webrtc/VideoTrack.class", b"one")
                archive.writestr("org/webrtc/VideoTrack.class", b"two")
        with self.assertRaises(target.CompareError):
            target.video_class_inventory(mem.getvalue())

    def test_truncated_jar_fails(self):
        with self.assertRaises(target.CompareError):
            target.video_class_inventory(b"bad zip")

    def test_no_implicit_execution_or_approval(self):
        report = target.video_class_inventory(self.jar(("VideoTrack",)))
        self.assertTrue(report["java_api_presence_is_not_video_codec_availability"])
        self.assertEqual(set(target.HISTORICAL_VENDORS), {
            "shiguredo_m157_8103_4_0", "webrtc_sdk_v150_7871_04_full"
        })
        self.assertNotIn("stripped", " ".join(url for url, _, _ in target.VENDORS.values()))

    def test_candidate_sets_preserve_history(self):
        self.assertEqual(set(target.CURRENT_VENDORS), {
            "shiguredo_m160_8195_0_0", "shiguredo_m159_8154_0_0",
            "getstream_m156_0_7_full", "webrtc_sdk_v150_7871_09_full",
        })
        self.assertFalse(set(target.CURRENT_VENDORS) & set(target.HISTORICAL_VENDORS))
        self.assertEqual(len(target.VENDORS), 6)
        for group, expected in target.CANDIDATE_SETS.items():
            calls = []
            def download(url, destination, *, max_bytes):
                calls.append(url)
                return next((digest, size) for candidate_url, digest, size in expected.values()
                            if candidate_url == url)
            with mock.patch.object(target, "analyze", return_value={"vendor_approved": False}):
                report = target.collect(None, candidate_set=group, downloader=download)
            self.assertEqual(calls, [value[0] for value in expected.values()])
            self.assertEqual(set(report["candidates"]), set(expected))
            self.assertFalse(report["candidate_failures"])
            self.assertFalse(report["vendor_approved"])

    def test_current_notice_apk_requires_exact_asset_and_unchanged_inventory(self):
        size, digest = target.d8.notice_identity("m159-m160")
        native = "1" * 64
        baseline = {"native_jni_sha256": native, "dex_count": 1,
                    "native_apk_paths": ["lib/arm64-v8a/libjingle_peerconnection_so.so"]}
        record = {**baseline, "notice_files_in_disposable_apk": [
            {"path": "assets/legal/NOTICE", "bytes": size, "sha256": digest}
        ]}
        target.require_current_notice_apk(record, baseline, native)
        for altered in (
            {**record, "native_jni_sha256": "0" * 64},
            {**record, "dex_count": 2},
            {**record, "notice_files_in_disposable_apk": []},
            {**record, "notice_files_in_disposable_apk": [
                {"path": "assets/legal/NOTICE", "bytes": size, "sha256": "0" * 64}
            ]},
            {**record, "notice_files_in_disposable_apk": [
                {"path": "META-INF/NOTICE", "bytes": size, "sha256": digest}
            ]},
        ):
            with self.assertRaises(target.CompareError):
                target.require_current_notice_apk(altered, baseline, native)

    def test_current_notice_delivery_only_selects_two_pinned_vendors(self):
        from pathlib import Path
        native = "1" * 64
        def download(url, destination, *, max_bytes):
            return next((digest, size) for candidate_url, digest, size
                        in target.CURRENT_VENDORS.values() if candidate_url == url)
        builder = mock.Mock(return_value={"native_jni_sha256": native})
        notice = mock.Mock(return_value={"vendor_approved": False})
        with mock.patch.object(target.d8, "verify_pinned_bundletool"), mock.patch.object(
                target, "analyze", side_effect=lambda *a, **k: {"arm64_native_sha256": native}):
            report = target.collect(Path("gradlew"), candidate_set="current",
                                    bundletool=Path("bundletool.jar"), downloader=download,
                                    builder=builder, notice_builder=notice)
        self.assertEqual(builder.call_count, 4)
        self.assertEqual({call.args[0] for call in notice.call_args_list}, target.CURRENT_NOTICE_VENDORS)
        self.assertEqual({key for key, row in report["candidates"].items()
                          if "current_notice_delivery" in row}, target.CURRENT_NOTICE_VENDORS)
        self.assertFalse(report["candidate_failures"])

    def test_unverified_bundletool_stops_before_download(self):
        from pathlib import Path
        download = mock.Mock()
        with mock.patch.object(target.d8, "verify_pinned_bundletool",
                               side_effect=target.d8.D8ResearchError("wrong digest")):
            with self.assertRaises(target.d8.D8ResearchError):
                target.collect(Path("gradlew"), candidate_set="current",
                               bundletool=Path("bad.jar"), downloader=download)
        download.assert_not_called()

    def proxy_aar(self, root, *, missing=None, duplicate=False, bad_header=False):
        api = io.BytesIO()
        data = bytes.fromhex("cafebabe00000045") if not bad_header else b"invalid!"
        with zipfile.ZipFile(api, "w") as jar:
            for name in target.PROXY_JAVA_CLASSES:
                if name != missing:
                    jar.writestr(target.VIDEO_CLASSES + name + ".class", data)
            if duplicate:
                with mock.patch("warnings.warn"):
                    jar.writestr(target.VIDEO_CLASSES + target.PROXY_JAVA_CLASSES[0] + ".class", data)
        aar = root / "synthetic.aar"
        with zipfile.ZipFile(aar, "w") as archive:
            archive.writestr("classes.jar", api.getvalue())
        pin = ("https://example.invalid/synthetic.aar",
               hashlib.sha256(aar.read_bytes()).hexdigest(), aar.stat().st_size)
        return aar, pin, api.getvalue(), data

    def test_proxy_java_pinned_bounded_disassembly(self):
        label = "shiguredo_m160_8195_0_0"
        with tempfile.TemporaryDirectory() as directory:
            aar, pin, api, data = self.proxy_aar(Path(directory))
            seen = []
            def run(args, **kwargs):
                if args == ["javap", "-version"]:
                    return SimpleNamespace(returncode=0, stdout=b"25.0.2\n")
                self.assertEqual(args[:5], ["javap", "-J-Xmx128m", "-p", "-c", "-s"])
                path = Path(args[5])
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(path.parent, kwargs["cwd"])
                self.assertEqual(kwargs["timeout"], 30)
                seen.append(path.stem)
                return SimpleNamespace(returncode=0, stdout=b"synthetic disassembly\n")
            with mock.patch.dict(target.VENDORS, {label: pin}):
                report = target.inspect_pinned_proxy_java(label, aar, runner=run)
            self.assertEqual(tuple(seen), target.PROXY_JAVA_CLASSES)
            self.assertEqual(set(report["rows"]), set(target.PROXY_JAVA_CLASSES))
            self.assertEqual(report["aar_sha256"], pin[1])
            self.assertEqual(report["classes_jar_sha256"], hashlib.sha256(api).hexdigest())
            for row in report["rows"].values():
                self.assertEqual(row["classfile_sha256"], hashlib.sha256(data).hexdigest())
                self.assertEqual(row["classfile_major"], 69)
                self.assertEqual(row["disassembly_sha256"], hashlib.sha256(
                    row["disassembly"].encode()).hexdigest())
            for key in ("java_code_executed", "native_code_executed",
                        "source_to_binary_equivalence_proven", "native_cve_approved", "vendor_approved"):
                self.assertFalse(report[key])

    def test_proxy_java_rejects_bad_pin_scope_and_archive_before_tool(self):
        label = "shiguredo_m160_8195_0_0"
        run = mock.Mock()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            aar, pin, _, _ = self.proxy_aar(root)
            with self.assertRaises(target.CompareError):
                target.inspect_pinned_proxy_java(label, aar, runner=run)
            with self.assertRaises(target.CompareError):
                target.inspect_pinned_proxy_java("unreviewed", aar, runner=run)
            for options in ({"missing": "ProxyType"}, {"duplicate": True}, {"bad_header": True}):
                aar, pin, _, _ = self.proxy_aar(root, **options)
                with mock.patch.dict(target.VENDORS, {label: pin}):
                    with self.assertRaises(target.CompareError):
                        target.inspect_pinned_proxy_java(label, aar, runner=run)
        run.assert_not_called()

    def test_proxy_java_rejects_wrong_jdk_and_output_bounds(self):
        label = "shiguredo_m160_8195_0_0"
        with tempfile.TemporaryDirectory() as directory:
            aar, pin, _, _ = self.proxy_aar(Path(directory))
            version = SimpleNamespace(returncode=0, stdout=b"25\n")
            with mock.patch.dict(target.VENDORS, {label: pin}):
                wrong = mock.Mock(return_value=SimpleNamespace(returncode=0, stdout=b"17\n"))
                with self.assertRaises(target.CompareError):
                    target.inspect_pinned_proxy_java(label, aar, runner=wrong)
                self.assertEqual(wrong.call_count, 1)
                for result in (SimpleNamespace(returncode=1, stdout=b"error"),
                               SimpleNamespace(returncode=0, stdout=b""),
                               SimpleNamespace(returncode=0, stdout=b"x" * (target.MAX_PROXY_DISASSEMBLY_BYTES + 1))):
                    run = mock.Mock(side_effect=[version, result])
                    with self.assertRaises(target.CompareError):
                        target.inspect_pinned_proxy_java(label, aar, runner=run)
                with mock.patch.object(target, "MAX_PROXY_REPORT_BYTES", 3):
                    run = mock.Mock(side_effect=[version, SimpleNamespace(returncode=0, stdout=b"1234")])
                    with self.assertRaises(target.CompareError):
                        target.inspect_pinned_proxy_java(label, aar, runner=run)

    def test_proxy_java_scope_and_evidence_survive_failed_build(self):
        download = mock.Mock()
        with self.assertRaises(target.CompareError):
            target.collect(None, candidate_set="historical", proxy_java=True, downloader=download)
        download.assert_not_called()
        def fetch(url, destination, *, max_bytes):
            return next((digest, size) for candidate_url, digest, size
                        in target.CURRENT_VENDORS.values() if candidate_url == url)
        java = mock.Mock(return_value={"vendor_approved": False})
        builder = mock.Mock(side_effect=target.CompareError("Gradle failure"))
        with mock.patch.object(target, "analyze", side_effect=lambda *a, **k: {}), mock.patch.object(
                target, "inspect_pinned_proxy_java", java):
            report = target.collect(Path("gradlew"), candidate_set="current", proxy_java=True,
                                    downloader=fetch, builder=builder)
        self.assertEqual({call.args[0] for call in java.call_args_list}, target.CURRENT_NOTICE_VENDORS)
        self.assertEqual({key for key, row in report["candidates"].items() if "proxy_java_evidence" in row},
                         target.CURRENT_NOTICE_VENDORS)
        self.assertEqual(set(report["candidate_failures"]), set(target.CURRENT_VENDORS))
        self.assertFalse(report["vendor_approved"])

    def test_unknown_candidate_set_fails_before_download(self):
        download = mock.Mock()
        with self.assertRaises(target.CompareError):
            target.collect(None, candidate_set="unreviewed", downloader=download)
        download.assert_not_called()

    def test_candidate_failure_does_not_hide_other_results(self):
        failed = next(iter(target.CURRENT_VENDORS))
        def download(url, destination, *, max_bytes):
            for label, (candidate_url, digest, size) in target.CURRENT_VENDORS.items():
                if candidate_url == url:
                    if label == failed:
                        return "0" * 64, size
                    return digest, size
            self.fail("Unexpected URL")
        with mock.patch.object(target, "analyze", return_value={"vendor_approved": False}):
            report = target.collect(None, candidate_set="current", downloader=download)
        self.assertEqual(set(report["candidate_failures"]), {failed})
        self.assertEqual(set(report["candidates"]), set(target.CURRENT_VENDORS) - {failed})
        self.assertEqual(report["status"], "PINNED_VIDEO_VENDOR_COMPARISON_FAILED")
        self.assertFalse(report["vendor_approved"])

if __name__ == "__main__":
    unittest.main()
