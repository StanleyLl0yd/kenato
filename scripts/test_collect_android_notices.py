import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

from collect_android_notices import collect


class AndroidNoticesTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def archive(self, name, entries):
        path = self.root / name
        with zipfile.ZipFile(path, "w") as archive:
            for entry, content in entries:
                archive.writestr(entry, content)
        return path

    def test_exact_jar_notice_and_missing_text(self):
        notice = b"Copyright and license\n"
        first = self.archive("first.jar", [("META-INF/LICENSE.txt", notice), ("LICENSE.class", b"ignored")])
        second = self.archive("second.jar", [("example.class", b"ignored")])
        artifacts = [("g:first:1", first), ("g:second:2", second)]
        report = []
        data = collect(artifacts, report)
        self.assertEqual([entry["embedded"] for entry in report], [1, 0])
        self.assertEqual(data, collect(list(reversed(artifacts))))
        self.assertIn(notice, data)
        self.assertIn(hashlib.sha256(notice).hexdigest().encode(), data)
        self.assertIn(hashlib.sha256(first.read_bytes()).hexdigest().encode(), data)
        self.assertIn(b"OPEN: no embedded license text detected", data)
        self.assertNotIn(b"ignored", data)
        self.assertNotIn(str(self.root).encode(), data)

    def test_aar_nested_runtime_jars(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as archive:
            archive.writestr("META-INF/NOTICE", b"Nested notice\n")
        path = self.archive("library.aar", [("LICENSE", b"Root license\n"),
                            ("classes.jar", inner.getvalue()), ("libs/extra.jar", inner.getvalue()),
                            ("lint.jar", inner.getvalue())])
        data = collect([("g:library:1", path)])
        self.assertIn(b"classes.jar!META-INF/NOTICE", data)
        self.assertIn(b"libs/extra.jar!META-INF/NOTICE", data)
        self.assertIn(b"Root license\n", data)
        self.assertNotIn(b"lint.jar!", data)

    def test_ambiguous_archive_entries_rejected(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            path = self.archive("duplicate.jar", [("LICENSE", b"one"), ("LICENSE", b"two")])
        with self.assertRaises(ValueError):
            collect([("g:duplicate:1", path)])

    def test_identical_repeated_artifacts_deduplicated(self):
        path = self.archive("normal.jar", [("LICENSE", b"one")])
        other = self.root / "other" / path.name
        other.parent.mkdir()
        other.write_bytes(path.read_bytes())
        label = "g:normal:1"
        report = []
        self.assertEqual(collect([(label, path), (label, other)], report), collect([(label, path)]))
        self.assertEqual(len(report), 1)
        self.assertEqual(collect([(label, other), (label, path)]), collect([(label, path)]))
        self.assertNotEqual(collect([(label, path), ("g:different:1", other)]), collect([(label, path)]))
        with zipfile.ZipFile(other, "w") as archive:
            archive.writestr("LICENSE", b"two")
        for pairs in ([(label, path), (label, other)], [(label, other), (label, path)]):
            with self.assertRaisesRegex(ValueError, "Conflicting runtime artifact bytes"):
                collect(pairs)

    def test_bounds_and_unknown_archive_type(self):
        path = self.archive("large.jar", [("LICENSE", b"text")])
        with patch("collect_android_notices.MAX_TEXT", 3), self.assertRaises(ValueError):
            collect([("g:large:1", path)])
        with patch("collect_android_notices.MAX_BUNDLE", 100), self.assertRaises(ValueError):
            collect([("g:large:1", path)])
        path = self.archive("unknown.zip", [("LICENSE", b"text")])
        with self.assertRaises(ValueError):
            collect([("g:unknown:1", path)])


if __name__ == "__main__":
    unittest.main()
