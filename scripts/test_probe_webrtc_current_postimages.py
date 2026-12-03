#!/usr/bin/env python3
import unittest

import probe_webrtc_current_postimages as probe


class PostimageTests(unittest.TestCase):
    def test_classify(self):
        for before, after, actual, status in (
            ("a", "b", "b", "EXACT_FIX_POSTIMAGE"),
            ("a", "b", "a", "EXACT_PRE_FIX_IMAGE"),
            ("a", "b", "c", "DIVERGED_REVIEW_REQUIRED"),
            ("a", "a", "a", "INCONCLUSIVE"),
            (None, "b", "b", "INCONCLUSIVE"),
            ("a", "b", None, "INCONCLUSIVE"),
        ):
            self.assertEqual(probe.classify(before, after, actual), status)

    def test_full_series(self):
        report = probe.collect_sources(lambda rev, path: probe.sha((rev + path).encode()))
        self.assertEqual(len(report["rows"]), 32)
        self.assertFalse(report["retrieval_errors"])
        self.assertFalse(report["source_cve_clearance"])
        self.assertTrue(all(c["status"] == "DIVERGED_REVIEW_REQUIRED"
                            for row in report["rows"] for c in row["candidates"].values()))

    def test_missing_source(self):
        def missing(rev, path):
            raise ValueError("fixture")
        report = probe.collect_sources(missing)
        self.assertEqual(len(report["retrieval_errors"]), len(probe.requests()))
        self.assertTrue(all(c["status"] == "INCONCLUSIVE"
                            for row in report["rows"] for c in row["candidates"].values()))

    def test_notice(self):
        report = probe.notice_inventory(b"# alpha\nCopyright A\n# beta\nCopyright B\n")
        self.assertEqual(set(report["sections"]), {"alpha", "beta"})
        self.assertFalse(report["license_clearance"])
        self.assertTrue(all(s["license_concluded_spdx"] == "NOASSERTION"
                            for s in report["sections"].values()))

    def test_bad_notice(self):
        for value in (b"nothing", b"# alpha\nA\n# alpha\nB\n", b"# alpha\n"):
            with self.assertRaises(ValueError):
                probe.notice_inventory(value)


if __name__ == "__main__":
    unittest.main()
