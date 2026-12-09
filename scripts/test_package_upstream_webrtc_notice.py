#!/usr/bin/env python3
"""Synthetic ZIP fixtures only; no native or Java execution."""
import tempfile
import unittest
from pathlib import Path
import zipfile

import package_upstream_webrtc_notice as pack


class NoticePackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.aar = root / "input.aar"
        self.notice = root / "LICENSE.md"
        self.output = root / "derived.aar"
        self.notice.write_bytes(b"Exact generated license text\r\n")
        with zipfile.ZipFile(self.aar, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr("classes.jar", b"java")
            archive.writestr(pack.NATIVE, b"native")

    def test_exact_members_and_deterministic_notice(self):
        original = self.aar.read_bytes()
        report = pack.package(self.aar, self.notice, self.output)
        another = self.output.with_name("second.aar")
        self.assertEqual(report, pack.package(self.aar, self.notice, another))
        self.assertEqual(self.output.read_bytes(), another.read_bytes())
        self.assertEqual(self.aar.read_bytes(), original)
        with zipfile.ZipFile(self.output) as archive:
            self.assertEqual(archive.read(pack.NOTICE), self.notice.read_bytes())
            self.assertEqual(archive.read(pack.NATIVE), b"native")
            self.assertEqual(archive.read("classes.jar"), b"java")
        self.assertFalse(report["license_approved"])
        self.assertFalse(report["release_approved"])
        with self.assertRaises(FileExistsError):
            pack.package(self.aar, self.notice, self.output)

    def test_existing_notice_is_not_replaced(self):
        with zipfile.ZipFile(self.aar, "a") as archive:
            archive.writestr(pack.NOTICE, b"original notice")
        with self.assertRaises(ValueError):
            pack.package(self.aar, self.notice, self.output)
        self.assertFalse(self.output.exists())

    def test_other_abi_rejected(self):
        with zipfile.ZipFile(self.aar, "a") as archive:
            archive.writestr("jni/x86_64/libjingle_peerconnection_so.so", b"other")
        with self.assertRaises(ValueError):
            pack.package(self.aar, self.notice, self.output)
        self.assertFalse(self.output.exists())

    def test_invalid_license_rejected(self):
        self.notice.write_bytes(b"not\x00text")
        with self.assertRaises(ValueError):
            pack.package(self.aar, self.notice, self.output)
        self.assertFalse(self.output.exists())

    def test_signed_archive_rejected(self):
        with zipfile.ZipFile(self.aar, "a") as archive:
            archive.writestr("META-INF/SIGNER.SF", b"signature")
        with self.assertRaises(ValueError):
            pack.package(self.aar, self.notice, self.output)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
