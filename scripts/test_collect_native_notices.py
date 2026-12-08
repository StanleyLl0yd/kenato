import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

from collect_native_notices import collect
from verify_native_notices import ASSET, verify


class NativeNoticesTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.package = {"name": "example", "version": "1.0.0", "source": "registry+https://example.invalid",
                        "manifest_path": str(self.root / "Cargo.toml"), "license": "MIT"}

    def test_exact_text_and_stable_order(self):
        data = b"Copyright 2026\nPermission granted.\n"
        (self.root / "LICENSE-MIT").write_bytes(data)
        (self.root / "NOTICE").write_text("Notice\n", encoding="utf-8")
        metadata = {"packages": [self.package, {"name": "local", "version": "0.1.0", "source": None}]}
        first = collect(metadata, b"lock")
        second = collect({"packages": list(reversed(metadata["packages"]))}, b"lock")
        self.assertEqual(first, second)
        self.assertIn(data, first)
        self.assertIn(hashlib.sha256(data).hexdigest().encode(), first)
        self.assertIn(hashlib.sha256(b"lock").hexdigest().encode(), first)

    def test_missing_text_is_explicit(self):
        self.assertIn(b"OPEN: no license text found", collect({"packages": [self.package]}, b"lock"))

    def test_duplicate_and_invalid_declared_file_rejected(self):
        with self.assertRaises(ValueError):
            collect({"packages": [self.package, self.package]}, b"lock")
        with self.assertRaises(ValueError):
            collect({"packages": [dict(self.package, license_file="../outside")]}, b"lock")

    def test_oversized_bundle_rejected(self):
        (self.root / "LICENSE").write_text("license\n", encoding="utf-8")
        with patch("collect_native_notices.MAX_BUNDLE", 100), self.assertRaises(ValueError):
            collect({"packages": [self.package]}, b"lock")

    def test_packaging_exact_bytes_and_duplicate_rejection(self):
        expected = b"notice"
        for suffix, name in ((".apk", ASSET), (".aab", "base/" + ASSET)):
            archive = self.root / ("app" + suffix)
            with zipfile.ZipFile(archive, "w") as package:
                package.writestr(name, expected)
            verify(expected, archive)
            with self.assertRaises(ValueError):
                verify(b"wrong!", archive)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                with zipfile.ZipFile(archive, "a") as package:
                    package.writestr(name, expected)
            with self.assertRaises(ValueError):
                verify(expected, archive)


if __name__ == "__main__":
    unittest.main()
