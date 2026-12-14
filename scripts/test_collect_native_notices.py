import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

from collect_native_notices import collect, collect_ndk_notices, collect_rust_std_notices
from verify_native_notices import ASSET, verify


class NativeNoticesTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.package = {"name": "example", "version": "1.0.0", "source": "registry+https://example.invalid",
                        "manifest_path": str(self.root / "Cargo.toml"), "license": "MIT"}
        self.lock = (
            '[[package]]\nname = "example"\nversion = "1.0.0"\n'
            'source = "registry+https://example.invalid"\n'
            f'checksum = "{"a" * 64}"\n'
        ).encode()

    def test_exact_text_and_stable_order(self):
        data = b"Copyright 2026\nPermission granted.\n"
        (self.root / "LICENSE-MIT").write_bytes(data)
        (self.root / "NOTICE").write_text("Notice\n", encoding="utf-8")
        metadata = {"packages": [self.package, {"name": "local", "version": "0.1.0", "source": None}]}
        first = collect(metadata, self.lock)
        second = collect({"packages": list(reversed(metadata["packages"]))}, self.lock)
        self.assertEqual(first, second)
        self.assertIn(data, first)
        self.assertIn(hashlib.sha256(data).hexdigest().encode(), first)
        self.assertIn(hashlib.sha256(self.lock).hexdigest().encode(), first)

    def test_metadata_requires_exact_locked_identity(self):
        for changed in (
            dict(self.package, version="2.0.0"),
            dict(self.package, source="registry+https://other.invalid"),
        ):
            with self.assertRaisesRegex(ValueError, "missing from Cargo.lock"):
                collect({"packages": [changed]}, self.lock)
        for bad in (self.lock + self.lock, self.lock.replace(b"a" * 64, b"x" * 64)):
            with self.assertRaisesRegex(ValueError, "invalid locked dependency"):
                collect({"packages": [self.package]}, bad)

    def test_lock_only_package_is_reported_without_claiming_linkage(self):
        optional = self.lock.replace(b'name = "example"', b'name = "optional"')
        data = collect({"packages": [self.package]}, self.lock + optional)
        self.assertIn(b"Locked registry checksum " + b"a" * 64, data)
        self.assertIn(b"Locked but not resolved in metadata: optional@1.0.0", data)

    def test_missing_text_is_explicit(self):
        self.assertIn(b"OPEN: no license text found", collect({"packages": [self.package]}, self.lock))

    def test_source_notice_requires_exact_crate_checksum_and_revision(self):
        checksum = "a" * 64
        revision = "b" * 40
        lock = (
            '[[package]]\nname = "example"\nversion = "1.0.0"\n'
            'source = "registry+https://example.invalid"\n'
            f'checksum = "{checksum}"\n'
        ).encode()
        record = {"example@1.0.0": (checksum, "https://example.invalid/revision",
                                     revision, "crate", ("LICENSE-UPSTREAM",))}
        vcs = self.root / ".cargo_vcs_info.json"
        notice_root = self.root / "upstream"
        notice_root.mkdir()
        (notice_root / "LICENSE-UPSTREAM").write_bytes(b"Upstream license\n")
        vcs.write_text(json.dumps({"git": {"sha1": revision}, "path_in_vcs": "crate"}))
        metadata = {"packages": [self.package]}
        with patch("collect_native_notices.SOURCE_NOTICES", record), \
                patch("collect_native_notices.SOURCE_NOTICE_ROOT", notice_root):
            data = collect(metadata, lock)
            self.assertIn(b"Upstream license\n", data)
            self.assertNotIn(b"OPEN: no license text found", data)
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                collect(metadata, lock.replace(checksum.encode(), b"c" * 64))
            vcs.write_text(json.dumps({"git": {"sha1": revision, "dirty": True}, "path_in_vcs": "crate"}))
            with self.assertRaisesRegex(ValueError, "revision mismatch"):
                collect(metadata, lock)
            vcs.unlink()
            with self.assertRaisesRegex(ValueError, "Missing crate source revision"):
                collect(metadata, lock)

    def test_duplicate_and_invalid_declared_file_rejected(self):
        with self.assertRaises(ValueError):
            collect({"packages": [self.package, self.package]}, self.lock)
        with self.assertRaises(ValueError):
            collect({"packages": [dict(self.package, license_file="../outside")]}, self.lock)

    def test_oversized_bundle_rejected(self):
        (self.root / "LICENSE").write_text("license\n", encoding="utf-8")
        with patch("collect_native_notices.MAX_BUNDLE", 100), self.assertRaises(ValueError):
            collect({"packages": [self.package]}, self.lock)

    def test_rust_std_distribution_document_and_exact_license_text(self):
        html = (b"<h1>Copyright notices for The Rust Standard Library</h1>"
                b"<h2>In-tree files</h2><p>A &amp; B</p>"
                b"<h2>Out-of-tree dependencies</h2>"
                b"<details><summary>Notice</summary><pre>line one\nline two</pre></details>"
                b'<a href="https://example.invalid/license">License</a>')
        (self.root / "COPYRIGHT-library.html").write_bytes(html)
        licenses = self.root / "licenses"
        licenses.mkdir()
        data = b"Exact license\n"
        (licenses / "MIT.txt").write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        with patch("collect_native_notices.RUST_LICENSE_SHA256", {"MIT.txt": digest}):
            notice = collect_rust_std_notices(self.root)
            self.assertEqual(notice, collect_rust_std_notices(self.root))
            self.assertIn(b"A & B", notice)
            self.assertIn(b"line one\nline two", notice)
            self.assertIn(b"https://example.invalid/license", notice)
            self.assertIn(data, notice)
            self.assertIn(hashlib.sha256(html).hexdigest().encode(), notice)
            self.assertNotIn(b"<details>", notice)
            (licenses / "MIT.txt").write_bytes(b"Changed")
            with self.assertRaisesRegex(ValueError, "differs from pinned source"):
                collect_rust_std_notices(self.root)
            (licenses / "MIT.txt").write_bytes(data)
            (licenses / "extra.txt").write_bytes(data)
            with self.assertRaisesRegex(ValueError, "Unexpected Rust distribution license inventory"):
                collect_rust_std_notices(self.root)
            (licenses / "extra.txt").unlink()
            (self.root / "COPYRIGHT-library.html").write_bytes(b"<h1>Wrong document</h1>")
            with self.assertRaisesRegex(ValueError, "Unexpected Rust standard library copyright document"):
                collect_rust_std_notices(self.root)
            (self.root / "COPYRIGHT-library.html").unlink()
            with self.assertRaisesRegex(ValueError, "Missing or unsafe Rust distribution notice"):
                collect_rust_std_notices(self.root)

    def test_ndk_distribution_notice_texts_and_revision(self):
        properties = self.root / "source.properties"
        properties.write_text("Pkg.Desc = Android NDK\nPkg.Revision = 28.2.13676358\n", encoding="utf-8")
        notice = self.root / "NOTICE"
        toolchain = self.root / "NOTICE.toolchain"
        notice.write_bytes(b"NDK notice\n")
        toolchain.write_bytes(b"Toolchain notice\n")
        data = collect_ndk_notices(self.root)
        self.assertEqual(data, collect_ndk_notices(self.root))
        for path in (notice, toolchain):
            self.assertIn(path.read_bytes(), data)
            self.assertIn(hashlib.sha256(path.read_bytes()).hexdigest().encode(), data)
        self.assertNotIn(str(self.root).encode(), data)
        for bad in ("Pkg.Revision = 28.0.0\n", "Pkg.Revision = 28.2.13676358\nPkg.Revision = 28.2.13676358\n"):
            properties.write_text(bad, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Unexpected NDK distribution revision"):
                collect_ndk_notices(self.root)
        properties.write_text("Pkg.Revision = 28.2.13676358\n", encoding="utf-8")
        with patch("collect_native_notices.MAX_BUNDLE", 100), self.assertRaisesRegex(ValueError, "notices exceed limit"):
            collect_ndk_notices(self.root)
        toolchain.unlink()
        with self.assertRaisesRegex(ValueError, "Missing or unsafe NDK distribution notice"):
            collect_ndk_notices(self.root)
        toolchain.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "Empty or oversized NDK distribution notice"):
            collect_ndk_notices(self.root)
        toolchain.unlink()
        toolchain.symlink_to(notice)
        with self.assertRaisesRegex(ValueError, "Missing or unsafe NDK distribution notice"):
            collect_ndk_notices(self.root)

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
