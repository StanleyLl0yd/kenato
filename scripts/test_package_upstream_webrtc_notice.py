#!/usr/bin/env python3
"""Synthetic ZIP fixtures only; no native or Java execution."""
import tempfile
import unittest
from pathlib import Path
import zipfile

import package_upstream_webrtc_notice as pack
import upstream_webrtc_supplemental_notices as supplements


class NoticePackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.aar = root / "input.aar"
        self.notice = root / "LICENSE.md"
        self.output = root / "derived.aar"
        self.notice.write_bytes(b"Exact generated license text\r\n")
        self.patents = root / "PATENTS"
        self.patch_notice = root / "patch.NOTICE"
        self.patch_license = root / "patch.LICENSE"
        self.patents.write_bytes(b"Exact patents grant\n")
        self.patch_notice.write_bytes(b"Exact attribution\n")
        self.patch_license.write_bytes(b"Exact patch license\n")
        self.supplemental = {row[0]: (row[0] + " exact text\n").encode() for row in supplements.RECORDS}
        with zipfile.ZipFile(self.aar, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr("classes.jar", b"java")
            archive.writestr(pack.NATIVE, b"native")

    def package(self, aar, output):
        return pack.package(aar, self.notice, output, self.patents,
                            self.patch_notice, self.patch_license, self.supplemental)

    def test_exact_members_and_deterministic_notice(self):
        original = self.aar.read_bytes()
        report = self.package(self.aar, self.output)
        another = self.output.with_name("second.aar")
        self.assertEqual(report, self.package(self.aar, another))
        self.assertEqual(self.output.read_bytes(), another.read_bytes())
        self.assertEqual(self.aar.read_bytes(), original)
        with zipfile.ZipFile(self.output) as archive:
            notice = archive.read(pack.NOTICE)
            self.assertTrue(notice.startswith(self.notice.read_bytes()))
            for path in (self.patents, self.patch_notice, self.patch_license):
                self.assertIn(path.read_bytes(), notice)
            for data in self.supplemental.values():
                self.assertIn(data, notice)
            self.assertEqual(archive.namelist(), sorted(archive.namelist()))
            self.assertEqual(archive.read(pack.NATIVE), b"native")
            self.assertEqual(archive.read("classes.jar"), b"java")
        self.assertFalse(report["license_approved"])
        self.assertFalse(report["release_approved"])
        with self.assertRaises(FileExistsError):
            self.package(self.aar, self.output)

    def test_timestamp_order_and_compression_do_not_change_package(self):
        first = self.package(self.aar, self.output)
        variant = self.aar.with_name("variant.aar")
        with zipfile.ZipFile(self.aar) as source, zipfile.ZipFile(variant, "w") as target:
            for name in reversed(source.namelist()):
                info = zipfile.ZipInfo(name, date_time=(2026, 12, 9, 20, 0, 0))
                info.comment = b"alternate metadata"
                target.writestr(info, source.read(name), compress_type=zipfile.ZIP_DEFLATED)
        other = self.output.with_name("other.aar")
        second = self.package(variant, other)
        self.assertNotEqual(first["original_aar"], second["original_aar"])
        self.assertEqual(first["derived_aar"], second["derived_aar"])
        self.assertEqual(self.output.read_bytes(), other.read_bytes())

    def test_missing_supplement_is_rejected(self):
        self.patch_license.unlink()
        with self.assertRaises(ValueError):
            self.package(self.aar, self.output)
        self.assertFalse(self.output.exists())

    def test_incomplete_supplemental_inventory_rejected(self):
        self.supplemental.pop("dav1d-COPYING")
        with self.assertRaises(ValueError):
            self.package(self.aar, self.output)
        self.assertFalse(self.output.exists())

    def test_exact_supplemental_text_rejects_modified_file(self):
        import hashlib
        path = self.output.with_name("supplement")
        path.write_bytes(b"exact\n")
        digest = hashlib.sha256(b"exact\n").hexdigest()
        self.assertEqual(supplements.checked_text(path, digest), b"exact\n")
        path.write_bytes(b"changed\n")
        with self.assertRaises(ValueError):
            supplements.checked_text(path, digest)

    def test_existing_notice_is_not_replaced(self):
        with zipfile.ZipFile(self.aar, "a") as archive:
            archive.writestr(pack.NOTICE, b"original notice")
        with self.assertRaises(ValueError):
            self.package(self.aar, self.output)
        self.assertFalse(self.output.exists())

    def test_other_abi_rejected(self):
        with zipfile.ZipFile(self.aar, "a") as archive:
            archive.writestr("jni/x86_64/libjingle_peerconnection_so.so", b"other")
        with self.assertRaises(ValueError):
            self.package(self.aar, self.output)
        self.assertFalse(self.output.exists())

    def test_invalid_license_rejected(self):
        self.notice.write_bytes(b"not\x00text")
        with self.assertRaises(ValueError):
            self.package(self.aar, self.output)
        self.assertFalse(self.output.exists())

    def test_signed_archive_rejected(self):
        with zipfile.ZipFile(self.aar, "a") as archive:
            archive.writestr("META-INF/SIGNER.SF", b"signature")
        with self.assertRaises(ValueError):
            self.package(self.aar, self.output)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
