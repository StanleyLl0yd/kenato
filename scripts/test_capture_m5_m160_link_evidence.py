import argparse
from pathlib import Path
import tempfile
import unittest
import zipfile

import capture_m5_m160_link_evidence as capture


QUERY = capture.TARGET + ":\n  input: solink\n    a.o\n    | b.a\n    || c.stamp\n  outputs:\n"


def native(payload=b"native"):
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    header[16:24] = b"\x03\x00\xb7\x00\x01\x00\x00\x00"
    header[52:54] = b"\x40\x00"
    return bytes(header) + payload


class CaptureTests(unittest.TestCase):
    def test_query_types(self):
        rule, rows = capture.parse_query(QUERY)
        self.assertEqual(rule, "solink")
        self.assertEqual([x["kind"] for x in rows], ["explicit", "implicit", "order_only"])

    def test_explicit_and_order_only_same_input(self):
        query = QUERY.replace("c.stamp", "a.o")
        _, rows = capture.parse_query(query)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.o").write_bytes(b"a")
            (root / "b.a").write_bytes(b"b")
            self.assertEqual(capture.inventory_inputs(rows, root, root), (2, 0))
            self.assertEqual(rows[0]["status"], "HASHED")
            self.assertEqual(rows[2]["status"], "ORDER_ONLY_NOT_HASHED")
        with self.assertRaises(ValueError):
            capture.parse_query(query.replace("  outputs:", "    || a.o\n  outputs:"))

    def test_invalid_queries(self):
        for query in (QUERY.replace("solink", "phony"), QUERY.replace(capture.TARGET, "other"),
                      QUERY.replace("b.a", "a.o"), QUERY.replace("  outputs:\n", ""),
                      QUERY.replace("| b.a", "|@ b.a")):
            with self.subTest(query=query), self.assertRaises(ValueError):
                capture.parse_query(query)

    def test_unresolved_and_outside(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "src"
            source.mkdir()
            (root / "outside.o").write_bytes(b"outside")
            (source / "a.o").write_bytes(b"a")
            (source / "b.a").symlink_to(root / "outside.o")
            _, rows = capture.parse_query(QUERY)
            total, unresolved = capture.inventory_inputs(rows, source, source)
            self.assertEqual((total, unresolved), (1, 1))
            self.assertEqual(rows[1]["status"], "UNRESOLVED")
            self.assertEqual(rows[2]["status"], "ORDER_ONLY_NOT_HASHED")

    def test_collect_never_attests(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, value in (("a.o", b"a"), ("b.a", b"b"), (capture.TARGET, native()),
                                ("args.gn", b"target_cpu = \"arm64\"\ntarget_os = \"android\"\n"), ("query", QUERY.encode()),
                                ("command", capture.TARGET.encode())):
                (root / name).write_bytes(value)
            aar = root / "local.aar"
            with zipfile.ZipFile(aar, "w") as archive:
                archive.writestr(capture.MEMBER, native())
            args = argparse.Namespace(source_root=root, build_dir=root, aar=aar,
                                      query=root / "query", command=root / "command",
                                      response=None, link_map=None)
            result = capture.collect(args)
            self.assertTrue(result["build_elf_matches_aar"])
            self.assertEqual(result["unresolved_inputs"], 0)
            self.assertFalse(result["elf_matches_published"])
            self.assertFalse(result["final_binary_vex_verified"])
            self.assertFalse(result["vendor_approved"])
            (root / capture.TARGET).write_bytes(native(b"changed"))
            self.assertFalse(capture.collect(args)["build_elf_matches_aar"])
            (root / "args.gn").write_text('target_cpu = "x64"\ntarget_os = "android"\n')
            with self.assertRaises(ValueError):
                capture.collect(args)

    def test_non_elf_member(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "test.aar"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(capture.MEMBER, b"not an ELF")
            with self.assertRaises(ValueError):
                capture.aar_elf(path)

    def test_aar_duplicate_or_missing(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "test.aar"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("other", b"native")
            with self.assertRaises(ValueError):
                capture.aar_elf(path)
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(capture.MEMBER, b"one")
                with self.assertWarns(UserWarning):
                    archive.writestr(capture.MEMBER, b"two")
            with self.assertRaises(ValueError):
                capture.aar_elf(path)


if __name__ == "__main__":
    unittest.main()
