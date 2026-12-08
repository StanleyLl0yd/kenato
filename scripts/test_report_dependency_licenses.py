import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from report_dependency_licenses import go_records, json_stream, license_files, rust_records


class DependencyLicenseEvidenceTests(unittest.TestCase):
    def test_json_stream(self):
        self.assertEqual(list(json_stream(' {"a":1}\n {"a":2} ')), [{"a": 1}, {"a": 2}])
        with self.assertRaises(json.JSONDecodeError):
            list(json_stream("{}bad"))

    def test_license_paths_and_bounds(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            root = parent / "module"
            root.mkdir()
            (parent / "outside").write_text("outside")
            (root / "LICENSE-MIT").write_bytes(b"MIT License\n\nExample\n")
            (root / "custom").write_bytes(b"Custom")
            (root / "COPYING-large").write_bytes(b"x" * (1024 * 1024 + 1))
            (root / "NOTICE-link").symlink_to(parent / "outside")
            found = {record["file"]: record for record in license_files(root, "custom")}
            self.assertEqual(set(found), {"LICENSE-MIT", "custom", "COPYING-large"})
            self.assertEqual(found["LICENSE-MIT"]["sha256"],
                             hashlib.sha256(b"MIT License\n\nExample\n").hexdigest())
            self.assertEqual(found["COPYING-large"]["status"], "OPEN: oversized")
            self.assertEqual(license_files(root, "../outside"), license_files(root))

    def test_rust_metadata_and_go_missing_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "LICENSE").write_text("MIT License")
            metadata = {"packages": [
                {"name": "local", "version": "1", "source": None},
                {"name": "dep", "version": "2", "source": "registry+example",
                 "manifest_path": str(root / "Cargo.toml"), "license": "MIT"},
            ]}
            records = list(rust_records(metadata))
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["declared"], "MIT")
            self.assertEqual(records[0]["files"][0]["file"], "LICENSE")
            go = list(go_records([{"Path": "example.org/missing", "Version": "v1", "Error": "not found"}]))
            self.assertEqual(go[0]["files"], [])
            self.assertEqual(go[0]["error"], "not found")


if __name__ == "__main__":
    unittest.main()
