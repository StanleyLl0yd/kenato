import tempfile
from pathlib import Path
import unittest

from collect_server_notices import binary_modules, collect


class ServerNoticeTests(unittest.TestCase):
    def test_build_info(self):
        info = "server: go1.27.4\n\tdep\texample.org/dep\tv1.0.0\th1:example\n"
        self.assertEqual(binary_modules(info), {("example.org/dep", "v1.0.0")})
        for invalid in ("", info + "\t=>\tother\tv1\th1:x\n", info + info, info.replace("h1:", "")):
            with self.assertRaises(ValueError):
                binary_modules(invalid)

    def test_exact_closure_and_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            go = root / "go"
            dep = root / "dep"
            nested = dep / "nested"
            nested.mkdir(parents=True)
            go.mkdir()
            (go / "LICENSE").write_bytes(b"Go license\n")
            (go / "PATENTS").write_bytes(b"Go patents\n")
            (dep / "LICENSE").write_bytes(b"Dependency license\n")
            (nested / "NOTICE").write_bytes(b"Nested attribution\n")
            (dep / "unused").mkdir()
            (dep / "unused" / "LICENSE").write_bytes(b"Unused license")
            packages = [{"Dir": str(go)}, {"Dir": str(nested), "Module": {
                "Path": "example.org/dep", "Version": "v1", "Dir": str(dep)}}]
            expected = {("example.org/dep", "v1")}
            data = collect(packages, go, expected)
            for value in (b"Go license", b"Go patents", b"Dependency license", b"Nested attribution"):
                self.assertIn(value, data)
            self.assertNotIn(b"Unused license", data)
            self.assertEqual(data, collect(reversed(packages), go, expected))
            with self.assertRaises(ValueError):
                collect(packages, go, set())
            (dep / "LICENSE").unlink()
            with self.assertRaises(ValueError):
                collect(packages, go, expected)

    def test_reject_outside_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            go = Path(tmp) / "go"
            go.mkdir()
            with self.assertRaises(ValueError):
                collect([{"Dir": tmp}], go, set())


if __name__ == "__main__":
    unittest.main()
