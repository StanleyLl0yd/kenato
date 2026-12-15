#!/usr/bin/env python3
"""Synthetic evidence fixtures; no archived executable is run."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import capture_upstream_lld_reproduce as capture


class LldEvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.files = {
            "main.o": b"main", "regular.a": b"!<arch>\nfixture",
            "thin.a": b"!<thin>\nfixture", "thin.o": b"thin member",
            "crtbegin_so.o": b"begin", "crtend_so.o": b"end",
        }
        for name, data in self.files.items():
            (self.root / name).write_bytes(data)
        self.ar = self.root / "llvm-ar"
        self.ar.write_bytes(b"mock tool")
        self.archive = self.root / (capture.PREFIX + ".tar")
        self.map = self.root / "link.map"
        self.map.write_text("VMA LMA Size Align Out In Symbol\n" + "".join(
            f" 0 0 1 4         {label}:(.text)\n" for label in (
                "main.o", "regular.a(regular.o)", "thin.a(thin.o)",
                "crtbegin_so.o", "crtend_so.o", "<internal>")) +
            " 0 0 0 4                 fake.o:(symbol)\n")
        self.graph = self.root / "graph.json"
        self.graph.write_text(json.dumps({"unresolved_inputs": 0, "build_elf_matches_aar": True,
            "inputs": [{"path": name, "status": "HASHED", **capture.file_identity(self.root / name)}
                       for name in ("main.o", "regular.a", "thin.a")]}))
        self.crt = self.root / "crt.txt"
        self.crt.write_text("".join(f"{hashlib.sha256(self.files[name]).hexdigest()}  {name}\n"
                                    for name in ("crtbegin_so.o", "crtend_so.o")))
        self.write_archive()

    def write_archive(self, duplicate=False, omitted=None):
        with tarfile.open(self.archive, "w") as archive:
            entries = [("response.txt", b"-o " + capture.TARGET.encode()), ("version.txt", b"LLD test")]
            entries.extend((str(self.root / name).lstrip("/"), data) for name, data in self.files.items()
                           if name != omitted)
            if duplicate:
                entries.append(entries[0])
            for name, data in entries:
                member = tarfile.TarInfo(capture.PREFIX + "/" + name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))

    def ar_output(self, args, **kwargs):
        if args[1] == "p":
            return b"regular member"
        return b"regular.o\n" if Path(args[2]).name == "regular.a" else str(self.root / "thin.o").encode() + b"\n"

    def collect(self):
        return capture.collect(self.archive, self.map, self.root, self.root, self.ar, self.graph, self.crt)

    def test_exact_snapshot_and_member_digests(self):
        with patch.object(capture.subprocess, "check_output", side_effect=self.ar_output):
            result = self.collect()
        self.assertEqual(len(result["captured_inputs"]), 6)
        self.assertEqual(len(result["mapped_member_bytes"]), 5)
        self.assertEqual(result["graph_correspondence"]["matched_crt_paths"], 2)
        for label, data in (("regular.a(regular.o)", b"regular member"), ("thin.a(thin.o)", b"thin member")):
            self.assertEqual(result["mapped_member_bytes"][label]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertFalse(result["full_archive_member_closure_verified"])
        self.assertFalse(result["release_approved"])

    def test_duplicate_and_changed_snapshot_fail(self):
        self.write_archive(duplicate=True)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            capture.snapshot(self.archive, self.root)
        self.write_archive()
        (self.root / "main.o").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "differs from local"):
            capture.snapshot(self.archive, self.root)

    def test_thin_member_must_be_captured(self):
        self.write_archive(omitted="thin.o")
        with patch.object(capture.subprocess, "check_output", side_effect=self.ar_output):
            with self.assertRaisesRegex(ValueError, "thin member"):
                self.collect()

    def test_ambiguous_regular_member_fails(self):
        with patch.object(capture.subprocess, "check_output", return_value=b"regular.o\nregular.o\n"):
            with self.assertRaisesRegex(ValueError, "ambiguous regular"):
                self.collect()

    def test_graph_and_crt_hash_mismatch_fail(self):
        graph = json.loads(self.graph.read_text())
        graph["inputs"][0]["sha256"] = "0" * 64
        with patch.object(capture.subprocess, "check_output", side_effect=self.ar_output):
            self.graph.write_text(json.dumps(graph))
            with self.assertRaisesRegex(ValueError, "differs from graph"):
                self.collect()
            graph["inputs"][0]["sha256"] = capture.file_identity(self.root / "main.o")["sha256"]
            self.graph.write_text(json.dumps(graph))
            self.crt.write_text(self.crt.read_text().replace(hashlib.sha256(b"begin").hexdigest(), "0" * 64))
            with self.assertRaisesRegex(ValueError, "CRT hash mismatch"):
                self.collect()


if __name__ == "__main__":
    unittest.main()
