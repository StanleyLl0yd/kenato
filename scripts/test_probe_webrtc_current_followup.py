#!/usr/bin/env python3
import unittest

import probe_webrtc_current_followup as probe


class FollowupTests(unittest.TestCase):
    def test_scope(self):
        self.assertEqual(sum(len(x[-1]) for x in probe.tasks("hunks")), 18)
        self.assertEqual(sum(len(x[-1]) for x in probe.tasks("sctp")), 14)

    def test_retained_window(self):
        before = "a\nb\nc\nold\nd\ne\nf\nz\n"
        after = before.replace("old", "new")
        current = after + "later\n"
        self.assertEqual(probe.review_hunks(before, after, current)["status"],
                         "ALL_FIX_WINDOWS_RETAINED_NOT_SEMANTIC_PROOF")

    def test_lost_window(self):
        before = "a\nb\nc\nold\nd\ne\nf\nz\n"
        after = before.replace("old", "new")
        result = probe.review_hunks(before, after, before + "later\n")
        self.assertEqual(result["status"], "HUNK_REVIEW_REQUIRED")
        self.assertEqual(result["hunks"][0]["status"], "UNIQUE_PRE_WINDOW_PRESENT")

    def test_deletion(self):
        before = "a\nb\nc\nold\nd\ne\nf\nz\n"
        after = before.replace("old\n", "")
        result = probe.review_hunks(before, after, after + "later\n")
        self.assertEqual(result["status"], "ALL_FIX_WINDOWS_RETAINED_NOT_SEMANTIC_PROOF")

    def test_missing_and_no_change(self):
        self.assertEqual(probe.review_hunks(None, "x", "y")["status"], "INCONCLUSIVE")
        self.assertEqual(probe.review_hunks("x", "x", "y")["status"], "NO_FIX_DELTA")

    def test_license_markers(self):
        self.assertIn("MIT-family", probe.text_markers(
            "Permission is hereby granted, free of charge,\n to deal in the software without restriction"))
        self.assertNotIn("Apache-2.0", probe.text_markers("Apache License"))
        self.assertEqual(probe.text_markers("unknown terms"), [])


if __name__ == "__main__":
    unittest.main()
