#!/usr/bin/env python3
"""Exercise the actual JDK JAR verifier with disposable signing fixtures."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import warnings
import zipfile

VERIFIER = Path(__file__).resolve().with_name("VerifyAabSignatures.java")
PASSWORD = "fixture-only-password"


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=60)


class AabSignaturesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="kenato-aab-test-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.store = cls.root / "fixture.p12"
        for alias in ("fixture", "other"):
            run("keytool", "-genkeypair", "-alias", alias, "-keyalg", "RSA", "-keysize", "2048",
                "-dname", f"CN={alias}", "-validity", "2", "-keystore", str(cls.store),
                "-storepass", PASSWORD, "-keypass", PASSWORD)
        cert = cls.root / "fixture.der"
        run("keytool", "-exportcert", "-alias", "fixture", "-keystore", str(cls.store),
            "-storepass", PASSWORD, "-file", str(cert))
        cls.fingerprint = hashlib.sha256(cert.read_bytes()).hexdigest()
        cls.unsigned = cls.root / "unsigned.aab"
        with zipfile.ZipFile(cls.unsigned, "w") as archive:
            archive.writestr("BundleConfig.pb", b"fixture")
            archive.writestr("base/dex/classes.dex", b"payload")
            archive.writestr("META-INF/example.kotlin_module", b"signed metadata")
        cls.signed = cls.root / "signed.aab"
        shutil.copyfile(cls.unsigned, cls.signed)
        cls.sign(cls.signed, "fixture")

    @classmethod
    def sign(cls, path, alias):
        run("jarsigner", "-keystore", str(cls.store), "-storepass", PASSWORD, str(path), alias)

    def verify(self, path, success=False, fingerprint=None):
        result = subprocess.run(["java", str(VERIFIER), str(path), fingerprint or self.fingerprint],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)

    def copy(self, name):
        target = self.root / name
        shutil.copyfile(self.signed, target)
        return target

    def test_valid(self):
        self.verify(self.signed, success=True)

    def test_unsigned(self):
        self.verify(self.unsigned)

    def test_wrong_certificate(self):
        self.verify(self.signed, fingerprint="0" * 64)

    def test_added_unsigned_payload(self):
        target = self.copy("added.aab")
        with zipfile.ZipFile(target, "a") as archive:
            archive.writestr("base/assets/added", b"unsigned")
        # The old release check succeeds on this exact fixture.
        self.assertIn("jar verified.", run("jarsigner", "-verify", str(target)).stdout)
        self.verify(target)

    def test_modified_signed_payload(self):
        target = self.root / "modified.aab"
        with zipfile.ZipFile(self.signed) as source, zipfile.ZipFile(target, "w") as dest:
            for entry in source.infolist():
                data = b"changed" if entry.filename == "BundleConfig.pb" else source.read(entry)
                dest.writestr(entry, data)
        self.verify(target)

    def test_duplicate_entry(self):
        target = self.copy("duplicate.aab")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(target, "a") as archive:
                archive.writestr("BundleConfig.pb", b"fixture")
        self.verify(target)

    def test_second_signer(self):
        target = self.copy("second.aab")
        self.sign(target, "other")
        self.verify(target)

    def test_unsigned_metadata_alias(self):
        target = self.copy("alias.aab")
        with zipfile.ZipFile(target, "a") as archive:
            archive.writestr("META-INF/SIG-EXTRA", b"not a signing record")
        self.verify(target)


if __name__ == "__main__":
    unittest.main()
