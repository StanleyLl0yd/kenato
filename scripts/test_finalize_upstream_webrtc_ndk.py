#!/usr/bin/env python3
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import finalize_upstream_webrtc_ndk as ndk
import package_upstream_webrtc_notice as pack


class NdkNoticeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.aar = self.root / "base.aar"
        self.output = self.root / "final.aar"
        self.crt = self.root / "crt.txt"
        self.crt.write_text(ndk.CRT_HASHES, encoding="ascii")
        self.base = b"base notice\n"
        self.texts = {"NOTICE": b"runtime\n", "prebuilt-NOTICE": b"llvm\n"}
        self.members = {"AndroidManifest.xml": b"manifest", "classes.jar": b"java",
                        pack.NATIVE: b"native", pack.NOTICE: self.base}
        self.aar.write_bytes(pack.canonical_zip(self.members))
        rows = []
        combined = self.base
        for label, name, _, _ in ndk.NDK_NOTICES:
            data = self.texts[name]
            (self.root / name).write_bytes(data)
            rows.append((label, name, *ndk.identity(data)))
            combined += b"\n\n=== " + label.encode("ascii") + b" ===\n" + data
        ndk_combined = combined
        for label, name, size, digest in ndk.RUST_NOTICES:
            data = (ndk.RUST_NOTICE_DIR / name).read_bytes()
            self.assertEqual(ndk.identity(data), (size, digest))
            (self.root / name).write_bytes(data)
            combined += b"\n\n=== " + label.encode("ascii") + b" ===\n" + data
        self.combined = combined
        expected = pack.canonical_zip({**self.members, pack.NOTICE: combined})
        for name, value in (("NDK_NOTICES", tuple(rows)),
                            ("NDK_FINAL_NOTICE", ndk.identity(ndk_combined)),
                            ("RUST_NOTICE_DIR", self.root),
                            ("FINAL_NOTICE", ndk.identity(combined)),
                            ("FINAL_AAR_SIZE", len(expected))):
            context = patch.object(ndk, name, value)
            context.start()
            self.addCleanup(context.stop)

    def test_exact_members_and_deterministic_output(self):
        original = self.aar.read_bytes()
        result = ndk.finalize(self.aar, self.output, self.root, self.crt)
        other = self.root / "other.aar"
        self.assertEqual(result, ndk.finalize(self.aar, other, self.root, self.crt))
        self.assertEqual(self.output.read_bytes(), other.read_bytes())
        self.assertEqual(self.aar.read_bytes(), original)
        with zipfile.ZipFile(self.output) as archive:
            for name, data in self.members.items():
                self.assertEqual(archive.read(name), self.combined if name == pack.NOTICE else data)
        self.assertEqual(result[1], hashlib.sha256(self.output.read_bytes()).hexdigest())

    def test_modified_notice_fails_closed(self):
        (self.root / "NOTICE").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            ndk.finalize(self.aar, self.output, self.root, self.crt)
        self.assertFalse(self.output.exists())

    def test_modified_rust_notice_fails_closed(self):
        for _, name, _, _ in ndk.RUST_NOTICES:
            with self.subTest(name=name):
                path = self.root / name
                original = path.read_bytes()
                path.write_bytes(b"changed")
                try:
                    with self.assertRaises(ValueError):
                        ndk.finalize(self.aar, self.output, self.root, self.crt)
                    self.assertFalse(self.output.exists())
                finally:
                    path.write_bytes(original)

    def test_missing_rust_notice_fails_closed(self):
        for _, name, _, _ in ndk.RUST_NOTICES:
            with self.subTest(name=name):
                path = self.root / name
                original = path.read_bytes()
                path.unlink()
                try:
                    with self.assertRaises(ValueError):
                        ndk.finalize(self.aar, self.output, self.root, self.crt)
                    self.assertFalse(self.output.exists())
                finally:
                    path.write_bytes(original)

    def test_changed_crt_fails_closed(self):
        self.crt.write_text("changed")
        with self.assertRaises(ValueError):
            ndk.finalize(self.aar, self.output, self.root, self.crt)
        self.assertFalse(self.output.exists())

    def test_changed_baseline_notice_fails_closed(self):
        self.aar.write_bytes(pack.canonical_zip({**self.members, pack.NOTICE: b"wrong"}))
        with self.assertRaises(ValueError):
            ndk.finalize(self.aar, self.output, self.root, self.crt)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
