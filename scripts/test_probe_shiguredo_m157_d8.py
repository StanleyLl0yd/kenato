#!/usr/bin/env python3
"""No network or Gradle execution: synthetic m157 ARM64 D8 probe tests."""
from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import probe_shiguredo_m157_d8 as d8


class ShiguredoD8ResearchTests(unittest.TestCase):
    def test_disposable_gradle_selects_arm64_without_touching_production(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixture = root / "candidate.aar"
            fixture.write_bytes(b"fake unsigned test fixture")
            d8.write_arm64_probe(root / "probe", fixture)
            script = (root / "probe/app/build.gradle").read_text(encoding="utf-8")
            self.assertIn(d8.RESEARCH_ABIS, script)
            self.assertNotIn(d8.DEFAULT_ABIS, script)
            self.assertIn("compileSdk 37", script)
            self.assertIn("VERSION_17", script)
            self.assertIn("versionCode 1", script)
            self.assertIn("versionName '0.0.0-research'", script)

    def test_disposable_apk_fails_closed_without_dex(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "app.apk"
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("lib/arm64-v8a/libjingle_peerconnection_so.so", b"E" * 128)
            with self.assertRaisesRegex(d8.D8ResearchError, "DEX"):
                d8.inspect_arm64_apk(path)

    def test_unexpected_x86_packaging_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "app.apk"
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("lib/arm64-v8a/libjingle_peerconnection_so.so", b"fixture")
                z.writestr("lib/x86_64/libjingle_peerconnection_so.so", b"fixture")
            with self.assertRaisesRegex(d8.D8ResearchError, "ABI"):
                d8.inspect_arm64_apk(path)

    def test_explicit_notice_asset_requires_verified_original_bytes(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            candidate = root / "vendor.aar"
            data = (b"Copyright x" * 32)
            with zipfile.ZipFile(candidate, "w") as archive:
                archive.writestr("META-INF/NOTICE", data)
            with mock.patch.object(d8, "NOTICE_BYTES", len(data)), mock.patch.object(
                    d8, "NOTICE_SHA256", hashlib.sha256(data).hexdigest()):
                d8.include_reviewed_notice_asset(root / "app_fixture", candidate)
                self.assertEqual((root / "app_fixture" / d8.NOTICE_ASSET).read_bytes(), data)
            with self.assertRaisesRegex(d8.D8ResearchError, "SHA-256"):
                with mock.patch.object(d8, "NOTICE_BYTES", len(data)):
                    d8.include_reviewed_notice_asset(root / "wrong", candidate)

    def test_current_notice_profile_does_not_replace_historical_pin(self):
        import hashlib
        import io
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            notice = b"synthetic current NOTICE"
            digest = hashlib.sha256(notice).hexdigest()
            elf = b"E" * 128
            native_digest = hashlib.sha256(elf).hexdigest()
            aar = root / "current.aar"
            aab = root / "current.aab"
            apks = root / "current.apks"
            with zipfile.ZipFile(aar, "w") as archive:
                archive.writestr("META-INF/NOTICE", notice)
            with zipfile.ZipFile(aab, "w") as archive:
                archive.writestr(d8.AAB_JNI_ENTRY, elf)
                archive.writestr("base/dex/classes.dex", b"dex")
                archive.writestr(d8.AAB_NOTICE_ENTRY, notice)
            encoded = io.BytesIO()
            with zipfile.ZipFile(encoded, "w") as apk:
                apk.writestr("lib/arm64-v8a/libjingle_peerconnection_so.so", elf)
                apk.writestr("classes.dex", b"dex")
                apk.writestr("assets/legal/NOTICE", notice)
            with zipfile.ZipFile(apks, "w") as archive:
                archive.writestr("splits/base.apk", encoded.getvalue())
            with mock.patch.object(d8, "CURRENT_NOTICE_BYTES", len(notice)), mock.patch.object(
                    d8, "CURRENT_NOTICE_SHA256", digest):
                d8.include_reviewed_notice_asset(root / "current", aar, notice_profile="m159-m160")
                self.assertEqual((root / "current" / d8.NOTICE_ASSET).read_bytes(), notice)
                self.assertEqual(d8.inspect_arm64_bundle(
                    aab, expected_native_sha256=native_digest, notice_profile="m159-m160"
                )["verified_notice_aab_sha256"], digest)
                self.assertEqual(d8.inspect_device_apk_set(
                    apks, sdk=34, expected_native_sha256=native_digest, notice_profile="m159-m160"
                )["verified_notice_sha256"], digest)
                for profile in ("m157.4", "unknown"):
                    with self.assertRaises(d8.D8ResearchError):
                        d8.include_reviewed_notice_asset(root / "wrong", aar, notice_profile=profile)
                    with self.assertRaises(d8.D8ResearchError):
                        d8.inspect_arm64_bundle(aab, notice_profile=profile)
                    with self.assertRaises(d8.D8ResearchError):
                        d8.inspect_device_apk_set(apks, sdk=34, notice_profile=profile)
                with self.assertRaises(d8.D8ResearchError):
                    d8.inspect_device_apk_set(apks, sdk=34, expected_native_sha256="0" * 64,
                                              notice_profile="m159-m160")

    def test_explicit_notice_rejects_missing_archive_member(self):
        with tempfile.TemporaryDirectory() as temp:
            vendor = Path(temp) / "vendor.aar"
            with zipfile.ZipFile(vendor, "w") as archive:
                archive.writestr("classes.jar", b"fake")
            with self.assertRaisesRegex(d8.D8ResearchError, "NOTICE"):
                d8.include_reviewed_notice_asset(Path(temp) / "fixture", vendor)

    def test_newer_patch_uses_independent_pinned_asset_and_never_builds_on_old_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            wrapper = Path(temp) / "gradlew"
            wrapper.write_text("#!/bin/sh\n")

            def stale_download(url, target, *, max_bytes):
                self.assertEqual(url, d8.m157.PATCH_RELEASE_URL)
                target.write_bytes(b"wrong candidate")
                return d8.m157.EXPECTED_SHA256, d8.m157.EXPECTED_SIZE

            with mock.patch.object(d8, "subprocess") as process:
                with self.assertRaises(d8.m157.CandidateProbeError):
                    d8.collect(wrapper, downloader=stale_download, tag=d8.m157.PATCH_TAG)
                process.run.assert_not_called()

    def test_newer_patch_rejects_unreviewed_tag_before_download(self):
        with tempfile.TemporaryDirectory() as temp:
            wrapper = Path(temp) / "gradlew"
            wrapper.write_text("#!/bin/sh\n")
            with mock.patch.object(d8, "subprocess") as process:
                with self.assertRaises(d8.m157.CandidateProbeError):
                    d8.collect(wrapper, tag="m158.unreviewed")
                process.run.assert_not_called()

    def test_wrong_release_digest_never_starts_gradle(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "gradlew"
            p.write_text("#!/bin/sh\n")
            def invalid(_url, target, *, max_bytes):
                target.write_bytes(b"wrong")
                return "0" * 64, len(b"wrong")
            with mock.patch.object(d8, "subprocess") as process:
                with self.assertRaises(d8.m157.CandidateProbeError):
                    d8.collect(p, downloader=invalid)
                process.run.assert_not_called()


    def test_disposable_aab_notice_bound_to_exact_hash_and_arm64(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "app-debug.aab"
            notice = b"publisher NOTICE exact binary fixture"
            with zipfile.ZipFile(bundle, "w") as archive:
                archive.writestr(d8.AAB_JNI_ENTRY, b"E" * 128)
                archive.writestr("base/dex/classes.dex", b"dex-fixture")
                archive.writestr(d8.AAB_NOTICE_ENTRY, notice)
            with mock.patch.object(d8, "NOTICE_BYTES", len(notice)), mock.patch.object(
                    d8, "NOTICE_SHA256", hashlib.sha256(notice).hexdigest()):
                result = d8.inspect_arm64_bundle(bundle)
                self.assertEqual(result["verified_notice_aab_path"], d8.AAB_NOTICE_ENTRY)
                self.assertEqual(result["native_aab_paths"], [d8.AAB_JNI_ENTRY])
                self.assertFalse(result["JNI_executed"])
            with mock.patch.object(d8, "NOTICE_BYTES", len(notice)):
                with self.assertRaisesRegex(d8.D8ResearchError, "SHA-256"):
                    d8.inspect_arm64_bundle(bundle)

    def test_disposable_aab_rejects_missing_notice_and_wrong_abi(self):
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "app-debug.aab"
            with zipfile.ZipFile(bundle, "w") as archive:
                archive.writestr(d8.AAB_JNI_ENTRY, b"E" * 128)
                archive.writestr("base/dex/classes.dex", b"dex-fixture")
            with self.assertRaisesRegex(d8.D8ResearchError, "NOTICE"):
                d8.inspect_arm64_bundle(bundle)
            with zipfile.ZipFile(bundle, "w") as archive:
                archive.writestr("base/lib/x86_64/libjingle_peerconnection_so.so", b"E" * 128)
                archive.writestr("base/dex/classes.dex", b"dex-fixture")
                archive.writestr(d8.AAB_NOTICE_ENTRY, b"fixture")
            with self.assertRaisesRegex(d8.D8ResearchError, "ABI"):
                d8.inspect_arm64_bundle(bundle)

    def test_disposable_aab_rejects_duplicate_entries_and_missing_dex(self):
        import warnings
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "app-debug.aab"
            with zipfile.ZipFile(bundle, "w") as archive:
                archive.writestr(d8.AAB_JNI_ENTRY, b"E" * 128)
                archive.writestr(d8.AAB_NOTICE_ENTRY, b"fixture")
            with self.assertRaisesRegex(d8.D8ResearchError, "DEX"):
                d8.inspect_arm64_bundle(bundle)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                with zipfile.ZipFile(bundle, "w") as archive:
                    archive.writestr(d8.AAB_JNI_ENTRY, b"E" * 128)
                    archive.writestr("base/dex/classes.dex", b"dex-fixture")
                    archive.writestr(d8.AAB_NOTICE_ENTRY, b"fixture")
                    archive.writestr(d8.AAB_NOTICE_ENTRY, b"duplicate")
            with self.assertRaisesRegex(d8.D8ResearchError, "inventory"):
                d8.inspect_arm64_bundle(bundle)


    def test_bundletool_digest_validation_blocks_unreviewed_jar(self):
        with tempfile.TemporaryDirectory() as temp:
            tool = Path(temp) / "bundletool.jar"
            tool.write_bytes(b"synthetic bundletool payload")
            with self.assertRaisesRegex(d8.D8ResearchError, "toolchain"):
                d8.verify_pinned_bundletool(tool)
            with mock.patch.object(d8, "BUNDLETOOL_BYTES", tool.stat().st_size):
                with self.assertRaisesRegex(d8.D8ResearchError, "SHA-256"):
                    d8.verify_pinned_bundletool(tool)

    def test_device_split_apk_notice_and_abi_checks(self):
        import hashlib
        import io
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "device.apks"
            notice = b"publisher synthetic NOTICE"
            with mock.patch.object(d8, "NOTICE_BYTES", len(notice)), mock.patch.object(
                    d8, "NOTICE_SHA256", hashlib.sha256(notice).hexdigest()):
                def make_archive(*, valid=True, abi=d8.RESEARCH_ABI, second_notice=False):
                    with zipfile.ZipFile(target, "w") as outer:
                        for index, members in enumerate([
                            [("classes.dex", b"dex"), ("assets/legal/NOTICE", notice)],
                            [(f"lib/{abi}/libjingle_peerconnection_so.so", b"E" * 128)],
                        ]):
                            if index == 1 and second_notice:
                                members.append(("assets/legal/NOTICE", notice))
                            encoded = io.BytesIO()
                            with zipfile.ZipFile(encoded, "w") as apk:
                                for name, content in members:
                                    apk.writestr(name, content)
                            outer.writestr(f"splits/base-{index}.apk", encoded.getvalue())
                make_archive()
                report = d8.inspect_device_apk_set(target, sdk=29)
                self.assertEqual(report["split_apk_count"], 2)
                self.assertFalse(report["device_installed"])
                make_archive(abi="x86_64")
                with self.assertRaisesRegex(d8.D8ResearchError, "JNI/ABI"):
                    d8.inspect_device_apk_set(target, sdk=34)
                make_archive(second_notice=True)
                with self.assertRaisesRegex(d8.D8ResearchError, "NOTICE"):
                    d8.inspect_device_apk_set(target, sdk=29)
                with self.assertRaisesRegex(d8.D8ResearchError, "Unreviewed"):
                    d8.inspect_device_apk_set(target, sdk=28)

    def test_device_delivery_never_invokes_unverified_bundletool(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            candidate = root / "bundletool.jar"
            candidate.write_bytes(b"wrong")
            with mock.patch.object(d8, "subprocess") as process:
                with self.assertRaises(d8.D8ResearchError):
                    d8.inspect_device_delivery(root / "not-a-bundle.aab",
                                              tool=candidate, root=root,
                                              expected_native_sha256="0" * 64)
                process.run.assert_not_called()

    def test_aab_and_split_reject_native_sha_mismatch(self):
        import hashlib
        import io
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            notice = b"synthetic publisher NOTICE"
            elf = b"E" * 128
            digest = hashlib.sha256(elf).hexdigest()
            with mock.patch.object(d8, "NOTICE_BYTES", len(notice)), mock.patch.object(
                    d8, "NOTICE_SHA256", hashlib.sha256(notice).hexdigest()):
                bundle = root / "fixture.aab"
                with zipfile.ZipFile(bundle, "w") as archive:
                    archive.writestr(d8.AAB_JNI_ENTRY, elf)
                    archive.writestr("base/dex/classes.dex", b"stub")
                    archive.writestr(d8.AAB_NOTICE_ENTRY, notice)
                self.assertEqual(d8.inspect_arm64_bundle(
                    bundle, expected_native_sha256=digest)["native_jni_sha256"], digest)
                with self.assertRaisesRegex(d8.D8ResearchError, "exact pinned AAR ELF"):
                    d8.inspect_arm64_bundle(bundle, expected_native_sha256="0" * 64)
                apkset = root / "fixture.apks"
                with zipfile.ZipFile(apkset, "w") as outer:
                    for index, members in enumerate((
                        [("classes.dex", b"stub"), ("assets/legal/NOTICE", notice)],
                        [("lib/arm64-v8a/libjingle_peerconnection_so.so", elf)],
                    )):
                        encoded = io.BytesIO()
                        with zipfile.ZipFile(encoded, "w") as inner:
                            for name, data in members:
                                inner.writestr(name, data)
                        outer.writestr(f"splits/base-{index}.apk", encoded.getvalue())
                self.assertEqual(d8.inspect_device_apk_set(
                    apkset, sdk=34, expected_native_sha256=digest)["native_jni_sha256"], digest)
                with self.assertRaisesRegex(d8.D8ResearchError, "exact pinned AAR ELF"):
                    d8.inspect_device_apk_set(
                        apkset, sdk=34, expected_native_sha256="0" * 64)


if __name__ == "__main__":
    unittest.main()
