#!/usr/bin/env python3
import json
import unittest
from unittest.mock import patch

import probe_webrtc_current_followup as probe


class FollowupTests(unittest.TestCase):
    def test_scope(self):
        self.assertEqual(sum(len(x[-1]) for x in probe.tasks("hunks")), 18)
        self.assertEqual(sum(len(x[-1]) for x in probe.tasks("sctp")), 14)
        self.assertEqual(sum(len(x[-1]) for x in probe.tasks("observer")), 58)
        self.assertEqual(sum(len(x[-1]) for x in probe.tasks("observer-detail")), 7)
        self.assertEqual(sum(len(x[-1]) for x in probe.tasks("teardown")), 20)
        self.assertTrue(all(x[-1] == ("M160",) for x in probe.tasks("teardown")))
        self.assertTrue(all(x[-1] == ("M160",) for x in probe.tasks("observer-detail")))
        self.assertEqual(sum(x[3] == probe.OBSERVER_ADDED for x in probe.tasks("observer")), 1)
        with self.assertRaises(ValueError):
            probe.tasks("unknown")

    def test_added_file_states(self):
        for before, after, actual, status in (
            ("", "new", "", "ADDED_FILE_ABSENT_AT_CANDIDATE"),
            ("", "new", "new", "EXACT_ADDED_FILE_POSTIMAGE"),
            ("", "new", "later", "ADDED_FILE_DIVERGED_REVIEW_REQUIRED"),
            (None, "new", "new", "INCONCLUSIVE"),
            ("old", "new", "new", "INCONCLUSIVE"),
            ("", "new", None, "INCONCLUSIVE"),
        ):
            self.assertEqual(probe.review_added_file(before, after, actual)["status"], status)

    def test_added_file_absence_requires_valid_directory(self):
        build = {"name": "BUILD.gn", "type": "blob", "id": "c" * 40}
        def directory(entries):
            return b")]}'\n" + json.dumps({"id": "a" * 40, "entries": [build, *entries]}).encode()
        entry = {"name": probe.OBSERVER_ADDED.rsplit("/", 1)[1],
                 "type": "blob", "id": "b" * 40}
        self.assertTrue(probe.added_file_present(directory([entry])))
        self.assertFalse(probe.added_file_present(directory([])))
        for data in (b"not a directory", directory([entry, entry]),
                     directory([{**entry, "type": "tree"}])):
            with self.assertRaises(ValueError):
                probe.added_file_present(data)
        before = probe.OBSERVER_SERIES[1][1]
        with patch.object(probe, "bounded_get", return_value=directory([])) as get:
            self.assertEqual(probe.retrieve(before, probe.OBSERVER_ADDED), "")
            get.assert_called_once_with(
                f"https://webrtc.googlesource.com/src/+/{before}/pc/?format=JSON")
        with patch.object(probe, "bounded_get", side_effect=ValueError("network failure")):
            with self.assertRaises(ValueError):
                probe.retrieve(before, probe.OBSERVER_ADDED)
        with self.assertRaises(ValueError):
            probe.retrieve("0" * 40, probe.OBSERVER_ADDED)

    def test_observer_report_never_grants_clearance(self):
        def fetch(revision, path):
            if path == probe.OBSERVER_ADDED:
                return "" if revision == probe.OBSERVER_SERIES[1][1] else "added\n"
            return revision + "\n"
        report = probe.collect("observer", fetch=fetch)
        self.assertEqual(len(report["rows"]), 58)
        self.assertEqual(report["retrieval_errors"], {})
        self.assertFalse(report["native_cve_clearance"])
        self.assertFalse(report["concurrency_proof"])
        self.assertFalse(report["upstream_tests_executed"])
        self.assertFalse(report["vendor_approved"])
        added = [row for row in report["rows"] if row["path"] == probe.OBSERVER_ADDED]
        self.assertTrue(all(row["source_present"]["before"] is False for row in added))
        self.assertTrue(all(row["source_sha256"]["before"] is None for row in added))

    def test_complete_detail_has_no_silent_truncation(self):
        import hashlib
        before = "old\n"
        after = "fixed\n"
        actual = after + ("later change " * 1200) + "\n"
        self.assertTrue(probe.review_hunks(before, after, actual)["later_diff_truncated"])
        result = probe.complete_delta(after, actual, "fix", "candidate")
        self.assertIn("later change " * 1200, result["text"])
        self.assertGreater(result["bytes"], 12000)
        self.assertEqual(result["sha256"], hashlib.sha256(result["text"].encode()).hexdigest())
        with patch.object(probe, "DETAIL_DIFF_BYTES", 100):
            with self.assertRaisesRegex(ValueError, "byte bound"):
                probe.complete_delta(after, actual, "fix", "candidate")

    def test_observer_detail_archives_both_deltas(self):
        report = probe.collect("observer-detail", fetch=lambda revision, path: revision + "\n")
        self.assertEqual(len(report["rows"]), 7)
        self.assertEqual(report["retrieval_errors"], {})
        self.assertFalse(report["concurrency_proof"])
        self.assertTrue(all("complete_upstream_fix_delta" in row
                            and "complete_later_delta" in row
                            and "later_diff_truncated" not in row for row in report["rows"]))
        with patch.object(probe, "DETAIL_DIFF_BYTES", 1):
            failed = probe.collect("observer-detail", fetch=lambda revision, path: revision + "\n")
            self.assertEqual(len(failed["retrieval_errors"]), 7)
            self.assertFalse(failed["vendor_approved"])

    def test_teardown_exact_scope_and_snapshots(self):
        import hashlib
        revision = probe.prior.CANDIDATES["M160"]
        report = probe.collect("teardown", fetch=lambda rev, path: rev + "\n" + path + "\n")
        expected = {x[3] for x in probe.tasks("teardown")} | set(probe.TEARDOWN_CONTEXT)
        self.assertTrue({"sdk/android/src/java/org/webrtc/NativeLifecycleLock.java",
                         "api/ref_counted_base.h", "api/scoped_refptr.h",
                         "pc/peer_connection_factory_proxy.h",
                         "sdk/android/api/org/webrtc/PeerConnectionDependencies.java",
                         "api/environment/environment.h",
                         "api/environment/environment_factory.h",
                         "api/environment/environment_factory.cc",
                         "sdk/android/src/jni/environment.cc"} <= expected)
        self.assertEqual(len(report["rows"]), 20)
        self.assertEqual(report["retrieval_errors"], {})
        self.assertEqual(set(report["source_snapshots"]), expected)
        self.assertEqual(report["source_snapshot_count"], len(expected))
        for path, row in report["source_snapshots"].items():
            encoded = row["text"].encode("utf-8")
            self.assertEqual(row["revision"], revision)
            self.assertEqual(row["bytes"], len(encoded))
            self.assertEqual(row["sha256"], hashlib.sha256(encoded).hexdigest())
            self.assertIn((revision, path), probe.allowed_requests())
        self.assertNotIn((probe.prior.CANDIDATES["M159"], probe.TEARDOWN_CONTEXT[0]),
                         probe.allowed_requests())
        self.assertTrue(all("complete_upstream_fix_delta" in row
                            and "complete_later_delta" in row for row in report["rows"]))
        for key in ("native_cve_clearance", "concurrency_proof", "upstream_tests_executed",
                    "producer_patch_application_verified", "vendor_approved"):
            self.assertFalse(report[key])

    def test_teardown_missing_and_oversized_context(self):
        def fetch(rev, path):
            if path == probe.TEARDOWN_CONTEXT[0]:
                raise ValueError("Missing context")
            return rev + "\n"
        report = probe.collect("teardown", fetch=fetch)
        self.assertTrue(report["retrieval_errors"])
        self.assertNotIn(probe.TEARDOWN_CONTEXT[0], report["source_snapshots"])
        with patch.object(probe, "TEARDOWN_SOURCE_BYTES", 1):
            report = probe.collect("teardown", fetch=lambda rev, path: rev + "\n")
            self.assertIn("teardown/source_snapshots", report["retrieval_errors"])
            self.assertEqual(report["source_snapshots"], {})
            self.assertFalse(report["vendor_approved"])

    def test_android_proxy_patch_identity_and_paths(self):
        import hashlib
        data = "\n".join(sorted(
            f"diff --git a/{path} b/{path}" for path in probe.ANDROID_PROXY_PATCH_PATHS
        )).encode()
        with (patch.object(probe, "ANDROID_PROXY_PATCH_BYTES", len(data)),
              patch.object(probe, "ANDROID_PROXY_PATCH_SHA256", hashlib.sha256(data).hexdigest())):
            probe.validate_android_proxy_patch(data)
            with self.assertRaisesRegex(ValueError, "patch size"):
                probe.validate_android_proxy_patch(data + b"x")
            with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
                probe.validate_android_proxy_patch(b"x" + data[1:])
        extra = data + b"\ndiff --git a/other b/other"
        with (patch.object(probe, "ANDROID_PROXY_PATCH_BYTES", len(extra)),
              patch.object(probe, "ANDROID_PROXY_PATCH_SHA256", hashlib.sha256(extra).hexdigest())):
            with self.assertRaisesRegex(ValueError, "patch paths"):
                probe.validate_android_proxy_patch(extra)

    def test_android_proxy_source_replay_exact_source(self):
        import hashlib
        paths = probe.ANDROID_PROXY_REPLAY_PATHS
        self.assertEqual(len(paths), 5)
        self.assertTrue(set(probe.ANDROID_PROXY_JAVA_PATHS) <= set(paths))
        revision = probe.prior.CANDIDATES["M160"]
        old = b"old\n"
        snapshots = {path: {"revision": revision, "text": old.decode(), "bytes": len(old),
                            "sha256": hashlib.sha256(old).hexdigest()} for path in paths}
        data = "".join(f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
                       "@@ -1 +1 @@\n-old\n+new\n"
                       for path in paths).encode()
        with (patch.object(probe, "ANDROID_PROXY_PATCH_BYTES", len(data)),
              patch.object(probe, "ANDROID_PROXY_PATCH_SHA256", hashlib.sha256(data).hexdigest()),
              patch.object(probe, "ANDROID_PROXY_PATCH_PATHS", set(paths))):
            report = probe.replay_android_proxy_sources(snapshots, get=lambda url: data)
            self.assertEqual(set(report["rows"]), set(paths))
            self.assertEqual(report["status"],
                             "EXACT_ANDROID_SOURCE_PATCH_REPLAY_NOT_PRODUCER_ATTESTATION")
            self.assertTrue(all(row["after_text"] == "new\n" for row in report["rows"].values()))
            self.assertFalse(report["actual_producer_postimages_verified"])
            self.assertFalse(report["compiled_binary_verified"])
            bad = {**snapshots, paths[0]: {**snapshots[paths[0]], "sha256": "0" * 64}}
            with self.assertRaisesRegex(ValueError, "snapshot mismatch"):
                probe.replay_android_proxy_sources(bad, get=lambda url: data)
            bad = {**snapshots, paths[0]: {**snapshots[paths[0]], "revision": "0" * 40}}
            with self.assertRaisesRegex(ValueError, "exact Android source"):
                probe.replay_android_proxy_sources(bad, get=lambda url: data)
            missing = {path: row for path, row in snapshots.items()
                       if path != probe.ANDROID_PROXY_JAVA_PATHS[0]}
            with self.assertRaisesRegex(ValueError, "exact Android source"):
                probe.replay_android_proxy_sources(missing, get=lambda url: data)

    def test_teardown_independent_replay_preserves_failure(self):
        snapshots = {"source": {"text": "exact"}}
        report = {"source_snapshots": snapshots, "retrieval_errors": {"diff": "missing"},
                  "vendor_approved": False}
        replayed = {"status": "EXACT_ANDROID_SOURCE_PATCH_REPLAY_NOT_PRODUCER_ATTESTATION",
                    "actual_producer_postimages_verified": False}
        def replay(source):
            self.assertIs(source, snapshots)
            return replayed
        probe.attach_android_proxy_replay(report, replay=replay)
        self.assertEqual(report["android_proxy_source_replay"], replayed)
        self.assertEqual(report["retrieval_errors"], {"diff": "missing"})
        self.assertFalse(report["vendor_approved"])

    def test_teardown_replay_failure_preserves_existing_errors(self):
        report = {"source_snapshots": {}, "retrieval_errors": {"diff": "missing"},
                  "vendor_approved": False}
        def fail(_):
            raise ValueError("Invalid snapshot")
        probe.attach_android_proxy_replay(report, replay=fail)
        self.assertEqual(report["retrieval_errors"], {
            "diff": "missing", "android_proxy_source_replay": "ValueError"})
        self.assertNotIn("android_proxy_source_replay", report)
        self.assertFalse(report["vendor_approved"])

    def test_retrieval_exit_code_without_response_body(self):
        import subprocess
        revision, path = probe.TEARDOWN_SERIES[0][1], "pc/BUILD.gn"
        def fetch(rev, name):
            if (rev, name) == (revision, path):
                raise subprocess.CalledProcessError(22, ["curl"], stderr=b"untrusted response")
            return rev + "\n" + name + "\n"
        report = probe.collect("teardown", fetch=fetch)
        self.assertEqual(report["retrieval_errors"][f"{revision}/{path}"],
                         "CalledProcessError (exit 22)")
        self.assertNotIn("untrusted response", str(report["retrieval_errors"]))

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
