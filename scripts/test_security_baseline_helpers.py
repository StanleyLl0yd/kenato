#!/usr/bin/env python3
"""Local synthetic XML and Git index policy regressions."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

from security_baseline_helpers import MAX_POLICY_XML_BYTES, read_policy_xml, tracked_sensitive_paths


class SecurityBaselineHelpersTest(unittest.TestCase):
    def test_valid_xml_encodings(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "manifest.xml"
            for encoding in ("utf-8", "utf-8-sig", "utf-16", "utf-16le", "utf-16be"):
                with self.subTest(encoding=encoding):
                    path.write_bytes('<manifest><application /></manifest>'.encode(encoding))
                    self.assertEqual("manifest", read_policy_xml(path).tag)

    def test_dtd_is_rejected_in_every_supported_encoding(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "manifest.xml"
            for encoding in ("utf-8", "utf-8-sig", "utf-16", "utf-16le", "utf-16be"):
                with self.subTest(encoding=encoding):
                    path.write_bytes('<!DOCTYPE manifest [<!ENTITY x "fixture">]><manifest>&x;</manifest>'.encode(encoding))
                    with self.assertRaisesRegex(ValueError, "DTD or entity"):
                        read_policy_xml(path)

    def test_malformed_and_oversized_xml(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "manifest.xml"
            path.write_bytes(b"<manifest>")
            with self.assertRaises(ET.ParseError):
                read_policy_xml(path)
            path.write_bytes(b" " * (MAX_POLICY_XML_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "size limit"):
                read_policy_xml(path)

    def test_git_index_checks_literal_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            blocked = {"synthetic-é.key", ".env", ".ENV.EXAMPLE", "nested/secrets.properties"}
            if os.name != "nt":
                blocked.update({"tab\tname.PEM", "line\nname.jks"})
            allowed = {".env.example", "README.md", "ordinary-é.txt"}
            for name in blocked | allowed:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"synthetic fixture")
            subprocess.run(["git", "-C", str(root), "add", "--", "."], check=True)
            self.assertEqual(blocked, set(tracked_sensitive_paths(root)))


if __name__ == "__main__":
    unittest.main()
