#!/usr/bin/env python3
"""Narrow follow-up for divergent fix hunks, SCTP lifetime and NOTICE text."""
import argparse
import base64
import concurrent.futures
import difflib
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

import probe_webrtc_current_postimages as prior
import probe_shiguredo_m158_sctp_scope as lifecycle
import probe_shiguredo_m158_patch_security as m158

SCTP_BEFORE = "4f576e6cbdd401c3fbbb4b50c1a1f25ed4598d3a"
SCTP_AFTER = "973b847ae1aabe072c405341dbd566c62bd44a0a"
SCTP_PATHS = (
    "pc/data_channel_controller.cc", "pc/data_channel_controller.h",
    "pc/data_channel_controller_unittest.cc", "pc/sctp_data_channel.cc",
    "pc/sctp_data_channel.h", "pc/sctp_data_channel_unittest.cc",
    "pc/test/fake_data_channel_controller.h",
)
OBSERVER_ADDED = "pc/media_stream_observer_unittest.cc"
OBSERVER_SERIES = (
    ("transport_ready_send", "2fb589378b07f42eaf97a3017032b395080d514f",
     "8bb5e8c5c41ac5ee8c4268a2982d2630be1a3fa7",
     ("pc/BUILD.gn", "pc/data_channel_controller.cc",
      "pc/data_channel_integrationtest.cc", "pc/sctp_data_channel.cc",
      "pc/sctp_data_channel.h", "pc/test/integration_test_helpers.cc",
      "pc/test/integration_test_helpers.h")),
    ("observer_close_release", "afef16afa42fb248d85c717bfbd88d612a37722a",
     "844fbd437ff4fcfb62e0b988484af8cabeec9973",
     ("api/peer_connection_interface.h", "pc/BUILD.gn",
      "pc/data_channel_controller.cc", "pc/data_channel_controller_unittest.cc",
      "pc/media_stream_observer.cc", "pc/media_stream_observer.h",
      OBSERVER_ADDED, "pc/peer_connection.cc", "pc/peer_connection.h",
      "pc/peer_connection_internal.h", "pc/peer_connection_signaling_unittest.cc",
      "pc/peer_connection_tracer_unittest.cc", "pc/rtp_transceiver.cc",
      "pc/rtp_transceiver.h", "pc/rtp_transmission_manager.cc",
      "pc/rtp_transmission_manager.h", "pc/sdp_offer_answer.cc",
      "pc/sdp_offer_answer.h", "pc/test/fake_peer_connection_base.h",
      "pc/test/mock_peer_connection_internal.h",
      "sdk/android/src/jni/pc/media_stream.cc", "sdk/android/src/jni/pc/media_stream.h")),
)
OBSERVER_DETAIL = {
    ("transport_ready_send", "pc/BUILD.gn"),
    ("observer_close_release", "pc/BUILD.gn"),
    ("observer_close_release", "pc/peer_connection.cc"),
    ("observer_close_release", "pc/peer_connection.h"),
    ("observer_close_release", "pc/sdp_offer_answer.cc"),
    ("observer_close_release", "pc/sdp_offer_answer.h"),
    ("observer_close_release", "pc/test/mock_peer_connection_internal.h"),
}
TEARDOWN_SERIES = (
    ("batcher_thread_shutdown", "cbb1563acf067943d2205ed46f55aa7417eb7179",
     "bb4170df2e7fbff9e55745d7110b419f6f1ba4ba",
     ("pc/BUILD.gn", "pc/proxy.h", "pc/proxy_unittest.cc",
      "pc/scoped_operations_batcher.cc", "pc/scoped_operations_batcher_unittest.cc")),
    ("batcher_error_finalizer", "454ceb5e242aaae5ace6b3fdf217290aaea88e4b",
     "d2b0fd523642260d445c236bf87c65718f6c72d9",
     ("pc/jsep_transport_controller.cc", "pc/peer_connection.cc", "pc/rtp_sender.cc",
      "pc/rtp_transceiver.cc", "pc/scoped_operations_batcher.cc",
      "pc/scoped_operations_batcher.h", "pc/scoped_operations_batcher_unittest.cc")),
    ("single_channel_teardown", "d760c00893c4bcf2c713014869483742c2ab0258",
     "a54fe1bbd94b8b0ec04a2a0ce9a6ddfc6f633f5b",
     ("pc/peer_connection.cc", "pc/peer_connection.h", "pc/rtc_stats_collector_unittest.cc",
      "pc/rtp_transceiver.cc", "pc/rtp_transceiver.h", "pc/rtp_transceiver_unittest.cc",
      "pc/sdp_offer_answer.cc", "pc/sdp_offer_answer.h")),
)
ANDROID_PROXY_PATCH_COMMIT = "0e4ac19e375bd93004d6ea14daeab3f50afcb04d"
ANDROID_PROXY_PATCH_BLOB = "6169d6ab52ddbcfc747f8bacdeed5816c565a524"
ANDROID_PROXY_PATCH_BYTES = 20491
ANDROID_PROXY_PATCH_SHA256 = "5d1068cf20755c093aa28f1aa63034224bac89250dcf214afb8a7a26d88cf719"
ANDROID_PROXY_PATCH_URL = (
    "https://raw.githubusercontent.com/shiguredo-webrtc-build/webrtc-build/"
    + ANDROID_PROXY_PATCH_COMMIT + "/patches/android_proxy.patch"
)
ANDROID_PROXY_JNI_PATHS = (
    "sdk/android/src/jni/pc/owned_factory_and_threads.cc",
    "sdk/android/src/jni/pc/owned_factory_and_threads.h",
    "sdk/android/src/jni/pc/peer_connection_factory.cc",
)
ANDROID_PROXY_JAVA_PATHS = (
    "sdk/android/api/org/webrtc/PeerConnectionDependencies.java",
    "sdk/android/api/org/webrtc/PeerConnectionFactory.java",
)
ANDROID_PROXY_REPLAY_PATHS = (*ANDROID_PROXY_JNI_PATHS, *ANDROID_PROXY_JAVA_PATHS)
ANDROID_PROXY_PATCH_PATHS = {
    *ANDROID_PROXY_REPLAY_PATHS,
    "sdk/android/BUILD.gn",
    "sdk/android/api/org/webrtc/ProxyType.java",
}
TEARDOWN_CONTEXT = (
    "pc/channel.cc", "pc/channel.h", "pc/audio_rtp_receiver.cc",
    "pc/video_rtp_receiver.cc", "api/task_queue/pending_task_safety_flag.h",
    "api/task_queue/pending_task_safety_flag.cc", "pc/connection_context.cc",
    "pc/connection_context.h", "pc/peer_connection_factory.cc",
    "pc/peer_connection_factory.h", "rtc_base/thread.cc", "rtc_base/thread.h",
    "sdk/android/src/java/org/webrtc/NativeLifecycleLock.java",
    "api/ref_counted_base.h", "api/scoped_refptr.h",
    "pc/peer_connection_factory_proxy.h",
    "api/environment/environment.h",
    "api/environment/environment_factory.h",
    "api/environment/environment_factory.cc",
    "sdk/android/src/jni/environment.cc",
    *ANDROID_PROXY_REPLAY_PATHS,
)
TEARDOWN_SOURCE_BYTES = 4 * 1024 * 1024
DETAIL_DIFF_BYTES = 512 * 1024
# Only previously divergent paths; exact postimages need not be fetched again.
DIVERGENCES = {
    ("130921", "pc/BUILD.gn"): ("M159", "M160"),
    ("130921", "pc/jsep_transport.cc"): ("M159", "M160"),
    ("130921", "pc/jsep_transport_unittest.cc"): ("M160",),
    ("130958", "common_video/BUILD.gn"): ("M159", "M160"),
    ("131086", "video/corruption_detection/BUILD.gn"): ("M159", "M160"),
    ("131086", "api/video/i010_buffer.cc"): ("M159", "M160"),
    ("131086", "api/video/i210_buffer.cc"): ("M159", "M160"),
    ("131086", "api/video/test/i422_buffer_unittest.cc"): ("M160",),
    ("131086", "common_video/BUILD.gn"): ("M159", "M160"),
    ("131086", "common_video/video_frame_unittest.cc"): ("M159", "M160"),
}


def tasks(scope):
    if scope == "teardown":
        return [(name, before, after, path, ("M160",))
                for name, before, after, paths in TEARDOWN_SERIES for path in paths]
    if scope == "observer-detail":
        return [(name, before, after, path, ("M160",))
                for name, before, after, paths in OBSERVER_SERIES for path in paths
                if (name, path) in OBSERVER_DETAIL]
    if scope == "observer":
        return [(name, before, after, path, tuple(prior.CANDIDATES))
                for name, before, after, paths in OBSERVER_SERIES for path in paths]
    if scope == "sctp":
        return [( "9962_lifetime_redesign", SCTP_BEFORE, SCTP_AFTER, path,
                  tuple(prior.CANDIDATES)) for path in SCTP_PATHS]
    if scope != "hunks":
        raise ValueError("Unreviewed source scope")
    return [(cve, before, after, path, DIVERGENCES[cve, path])
            for cve, before, after, paths in prior.SERIES for path in paths
            if (cve, path) in DIVERGENCES]


def allowed_requests():
    return ({(rev, path) for scope in ("hunks", "sctp", "observer", "teardown")
             for _, before, after, path, labels in tasks(scope)
             for rev in (before, after, *(prior.CANDIDATES[x] for x in labels))}
            | {(prior.CANDIDATES["M160"], path) for path in TEARDOWN_CONTEXT}
            | {(prior.CANDIDATES["M160"], path) for path in (
                "p2p/client/basic_port_allocator.cc", "p2p/client/basic_port_allocator.h")})


def bounded_get(url):
    result = subprocess.run(
        ["curl", "--silent", "--show-error", "--fail", "--proto", "=https",
         "--connect-timeout", "10", "--max-time", "25", "--retry", "2",
         "--retry-max-time", "45", "--max-filesize", str(prior.LIMIT), "--url", url],
        capture_output=True, check=True, timeout=75,
    )
    if not result.stdout or len(result.stdout) > prior.LIMIT:
        raise ValueError("Missing or oversized response")
    return result.stdout


def added_file_present(data):
    if not data.startswith(b")]}'\n"):
        raise ValueError("Invalid Gitiles directory response")
    tree = json.loads(data[5:])
    if not isinstance(tree, dict) or not isinstance(tree.get("entries"), list):
        raise ValueError("Missing Gitiles directory entries")
    if not isinstance(tree.get("id"), str) or not re.fullmatch(r"[0-9a-f]{40}", tree["id"]):
        raise ValueError("Invalid Gitiles tree identity")
    names = set()
    present = False
    for entry in tree["entries"]:
        if (not isinstance(entry, dict) or not isinstance(entry.get("name"), str)
                or not isinstance(entry.get("id"), str)
                or not re.fullmatch(r"[0-9a-f]{40}", entry["id"])
                or entry["name"] in names):
            raise ValueError("Invalid or duplicate directory entry")
        names.add(entry["name"])
        if entry["name"] == OBSERVER_ADDED.rsplit("/", 1)[1]:
            if entry.get("type") != "blob":
                raise ValueError("Expected added source blob")
            present = True
    if "BUILD.gn" not in names:
        raise ValueError("Unexpected pc directory")
    return present


def retrieve(revision, path):
    if (revision, path) not in allowed_requests():
        raise ValueError("Unreviewed source request")
    root = f"https://webrtc.googlesource.com/src/+/{revision}/"
    if path == OBSERVER_ADDED and not added_file_present(
            bounded_get(root + "pc/?format=JSON")):
        return ""
    data = base64.b64decode(b"".join(bounded_get(root + path + "?format=TEXT").split()),
                            validate=True)
    if not data or len(data) > prior.LIMIT:
        raise ValueError("Missing or oversized source")
    return data.decode("utf-8", "strict")


def occurrences(lines, block):
    if not block:
        return 0
    return sum(lines[i:i + len(block)] == block
               for i in range(len(lines) - len(block) + 1))


def review_hunks(before, after, actual):
    if not before or not after or not actual:
        return {"status": "INCONCLUSIVE", "hunks": []}
    if before == after:
        return {"status": "NO_FIX_DELTA", "hunks": []}
    if actual == after:
        return {"status": "EXACT_FIX_POSTIMAGE", "hunks": []}
    if actual == before:
        return {"status": "EXACT_PRE_FIX_IMAGE", "hunks": []}
    old, fixed, current = [value.splitlines(keepends=True)
                           for value in (before, after, actual)]
    if max(map(len, (old, fixed, current))) > 30000:
        raise ValueError("Source exceeds bounded diff line count")
    changes = difflib.SequenceMatcher(None, old, fixed, autojunk=False)
    hunks = []
    for group in changes.get_grouped_opcodes(n=3):
        i1, i2 = group[0][1], group[-1][2]
        j1, j2 = group[0][3], group[-1][4]
        before_window, after_window = old[i1:i2], fixed[j1:j2]
        post_count = occurrences(current, after_window)
        pre_count = occurrences(current, before_window)
        status = ("UNIQUE_POST_WINDOW_PRESENT" if post_count == 1 and pre_count == 0
                  else "UNIQUE_PRE_WINDOW_PRESENT" if pre_count == 1 and post_count == 0
                  else "CONTEXT_REVIEW_REQUIRED")
        hunks.append({"fixed_line_start": j1 + 1, "fixed_line_end": j2,
                      "post_window_count": post_count, "pre_window_count": pre_count,
                      "status": status})
    status = ("ALL_FIX_WINDOWS_RETAINED_NOT_SEMANTIC_PROOF"
              if hunks and all(h["status"] == "UNIQUE_POST_WINDOW_PRESENT" for h in hunks)
              else "HUNK_REVIEW_REQUIRED")
    # Keep exact bounded later edits for review, not a vulnerability verdict.
    delta = "".join(difflib.unified_diff(fixed, current, fromfile="fix", tofile="candidate", n=3))
    return {"status": status, "hunks": hunks, "later_diff": delta[:12000],
            "later_diff_truncated": len(delta) > 12000}


def review_added_file(before, after, actual):
    if before != "" or not after or actual is None:
        return {"status": "INCONCLUSIVE", "hunks": []}
    if actual == "":
        return {"status": "ADDED_FILE_ABSENT_AT_CANDIDATE", "hunks": []}
    if actual == after:
        return {"status": "EXACT_ADDED_FILE_POSTIMAGE", "hunks": []}
    delta = "".join(difflib.unified_diff(after.splitlines(keepends=True),
                                         actual.splitlines(keepends=True),
                                         fromfile="added", tofile="candidate", n=3))
    return {"status": "ADDED_FILE_DIVERGED_REVIEW_REQUIRED", "hunks": [],
            "later_diff": delta[:12000], "later_diff_truncated": len(delta) > 12000}


def complete_delta(before, after, fromfile, tofile):
    if not before or not after:
        raise ValueError("Missing complete delta source")
    old, new = (value.splitlines(keepends=True) for value in (before, after))
    if max(len(old), len(new)) > 30000:
        raise ValueError("Complete delta exceeds line bound")
    delta = "".join(difflib.unified_diff(old, new, fromfile=fromfile, tofile=tofile, n=5))
    encoded = delta.encode("utf-8")
    if len(encoded) > DETAIL_DIFF_BYTES:
        raise ValueError("Complete delta exceeds byte bound")
    return {"text": delta, "bytes": len(encoded), "sha256": hashlib.sha256(encoded).hexdigest()}


def collect(scope, fetch=retrieve):
    items = tasks(scope)
    keys = {(rev, path) for _, before, after, path, labels in items
            for rev in (before, after, *(prior.CANDIDATES[x] for x in labels))}
    if scope == "teardown":
        keys.update((prior.CANDIDATES["M160"], path) for path in TEARDOWN_CONTEXT)
    texts, errors = {}, {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(fetch, *key): key for key in sorted(keys)}
        for future in concurrent.futures.as_completed(futures):
            key = futures[future]
            try:
                value = future.result()
                if not isinstance(value, str) or (not value and key[1] != OBSERVER_ADDED):
                    raise ValueError("Missing source")
                texts[key] = value
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                reason = type(error).__name__
                if isinstance(error, subprocess.CalledProcessError):
                    reason += f" (exit {error.returncode})"
                errors["/".join(key)] = reason
    rows = []
    for cve, before, after, path, labels in items:
        for label in labels:
            revision = prior.CANDIDATES[label]
            try:
                inputs = tuple(texts.get((rev, path)) for rev in (before, after, revision))
                reviewer = review_added_file if path == OBSERVER_ADDED else review_hunks
                result = reviewer(*inputs)
                if scope in ("observer-detail", "teardown"):
                    result["complete_upstream_fix_delta"] = complete_delta(
                        inputs[0], inputs[1], "parent", "fix")
                    result["complete_later_delta"] = complete_delta(
                        inputs[1], inputs[2], "fix", "candidate")
                    result.pop("later_diff", None)
                    result.pop("later_diff_truncated", None)
                if scope in ("observer", "observer-detail", "teardown"):
                    result["source_sha256"] = {
                        name: hashlib.sha256(value.encode()).hexdigest() if value else None
                        for name, value in zip(("before", "after", "candidate"), inputs)}
                    result["source_present"] = {
                        name: bool(value) if value is not None else None
                        for name, value in zip(("before", "after", "candidate"), inputs)}
                    if result["status"] in ("INCONCLUSIVE", "NO_FIX_DELTA"):
                        errors[f"{revision}/{path}/comparison"] = result["status"]
            except ValueError as error:
                errors[f"{cve}/{revision}/{path}/diff"] = str(error)
                result = {"status": "INCONCLUSIVE", "hunks": []}
            rows.append({"cve": cve, "path": path, "candidate": label,
                         "revision": revision, **result})
    report = {"scope": scope, "rows": rows, "retrieval_errors": errors,
              "native_cve_clearance": False, "vendor_approved": False}
    if scope in ("observer", "observer-detail", "teardown"):
        report["concurrency_proof"] = False
        report["upstream_tests_executed"] = False
        report["producer_patch_application_verified"] = False
    if scope == "teardown":
        revision = prior.CANDIDATES["M160"]
        snapshots = {}
        total = 0
        for rev, path in sorted(keys):
            if rev != revision or (rev, path) not in texts:
                continue
            source = texts[rev, path]
            encoded = source.encode("utf-8")
            total += len(encoded)
            if total > TEARDOWN_SOURCE_BYTES:
                errors["teardown/source_snapshots"] = "Source snapshot byte bound exceeded"
                snapshots = {}
                break
            snapshots[path] = {"revision": revision, "text": source, "bytes": len(encoded),
                               "sha256": hashlib.sha256(encoded).hexdigest()}
        report["source_snapshots"] = snapshots
        report["source_snapshot_count"] = len(snapshots)
    if scope == "sctp":
        report["lifecycle_markers"] = {}
        for label, rev in prior.CANDIDATES.items():
            try:
                source = texts[rev, "pc/sctp_data_channel.cc"]
                send = lifecycle.bounded_context(source, "void SctpDataChannel::SendAsync(",
                                                 limit=4096, unique=True)
                boundary = send.find("\nvoid SctpDataChannel::", 1)
                if boundary < 0:
                    raise ValueError("Missing SendAsync method boundary")
                state = lifecycle.bounded_context(source, "void SctpDataChannel::SetState(",
                                                  limit=1100, unique=True)
                report["lifecycle_markers"][label] = {
                    "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
                    "lifetime": lifecycle.inspect_postfix_lifetime_markers(send[:boundary], state),
                    "transfer": lifecycle.inspect_controller_owner_transfer(
                        texts[rev, "pc/data_channel_controller.cc"],
                        texts[rev, "pc/data_channel_controller.h"]),
                }
            except (KeyError, ValueError, m158.M158EvidenceError) as error:
                report["lifecycle_markers"][label] = {
                    "status": "MARKERS_UNRESOLVED", "reason": str(error)[:160]}
        report["concurrency_proof"] = False
    return report


def validate_android_proxy_patch(data):
    if (not isinstance(data, bytes) or len(data) != ANDROID_PROXY_PATCH_BYTES
            or not 1 <= len(data) <= DETAIL_DIFF_BYTES):
        raise ValueError("Invalid Android proxy patch size")
    if hashlib.sha256(data).hexdigest() != ANDROID_PROXY_PATCH_SHA256:
        raise ValueError("Android proxy patch SHA256 mismatch")
    patch = data.decode("utf-8", "strict")
    headers = [line for line in patch.splitlines() if line.startswith("diff --git ")]
    expected = {f"diff --git a/{path} b/{path}" for path in ANDROID_PROXY_PATCH_PATHS}
    if len(headers) != len(expected) or set(headers) != expected:
        raise ValueError("Unexpected Android proxy patch paths")


def replay_android_proxy_sources(snapshots, get=bounded_get):
    data = get(ANDROID_PROXY_PATCH_URL)
    validate_android_proxy_patch(data)
    paths = ANDROID_PROXY_REPLAY_PATHS
    before = {}
    revision = prior.CANDIDATES["M160"]
    for path in paths:
        row = snapshots.get(path)
        if not isinstance(row, dict) or row.get("revision") != revision:
            raise ValueError("Missing exact Android source")
        source = row.get("text")
        if not isinstance(source, str):
            raise ValueError("Missing Android source text")
        encoded = source.encode("utf-8")
        if (not 1 <= len(encoded) <= prior.LIMIT or len(encoded) != row.get("bytes")
                or hashlib.sha256(encoded).hexdigest() != row.get("sha256")):
            raise ValueError("Android source snapshot mismatch")
        before[path] = encoded
    with tempfile.TemporaryDirectory(prefix="kenato-m160-source-patch-") as root:
        work = Path(root)
        for path, source in before.items():
            dest = work / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(source)
        patch_path = work / "publisher.patch"
        patch_path.write_bytes(data)
        command = ["git", "apply", "--whitespace=nowarn",
                   *(f"--include={path}" for path in paths)]
        for flags in (["--check"], []):
            subprocess.run(command + flags + [str(patch_path)], cwd=work, check=True,
                           capture_output=True, timeout=30)
        rows = {}
        for path in paths:
            after = (work / path).read_bytes()
            if after == before[path] or not 1 <= len(after) <= prior.LIMIT:
                raise ValueError("Unchanged or oversized Android postimage")
            rows[path] = {
                "before_sha256": hashlib.sha256(before[path]).hexdigest(),
                "after_sha256": hashlib.sha256(after).hexdigest(),
                "after_bytes": len(after), "after_text": after.decode("utf-8", "strict"),
            }
    return {
        "status": "EXACT_ANDROID_SOURCE_PATCH_REPLAY_NOT_PRODUCER_ATTESTATION",
        "patch_commit": ANDROID_PROXY_PATCH_COMMIT, "declared_git_blob": ANDROID_PROXY_PATCH_BLOB,
        "patch_bytes": len(data), "patch_sha256": hashlib.sha256(data).hexdigest(),
        "source_revision": revision,
        "rows": rows, "actual_producer_postimages_verified": False,
        "compiled_binary_verified": False,
    }


def attach_android_proxy_replay(report, replay=replay_android_proxy_sources):
    # This independent evidence can be collected even if an upstream diff fails.
    # Preserve every existing retrieval error and the overall fail-closed exit.
    try:
        report["android_proxy_source_replay"] = replay(report["source_snapshots"])
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        report["retrieval_errors"]["android_proxy_source_replay"] = type(error).__name__


# Positive text markers are candidate families, never an SPDX conclusion.
LICENSE_MARKERS = {
    "Apache-2.0": ("apache license", "version 2.0", "grant of patent license"),
    "BSD-2-Clause-family": ("redistributions of source code", "redistributions in binary form",
                            "this software is provided"),
    "BSD-3-Clause-family": ("redistributions of source code", "redistributions in binary form",
                            "endorse or promote products"),
    "MIT-family": ("permission is hereby granted, free of charge",
                   "to deal in the software without restriction"),
    "ISC-family": ("permission to use, copy, modify, and/or distribute",
                   "with or without fee"),
    "Zlib-family": ("the origin of this software must not be misrepresented",
                    "altered source versions must be plainly marked"),
    "Unicode-family": ("unicode, inc.", "permission is hereby granted"),
    "LLVM-exception": ("llvm exceptions to the apache 2.0 license",),
    "OpenSSL-legacy-family": ("openssl project", "this product includes software developed"),
    "IJG-family": ("independent jpeg group", "this software is based in part"),
    "Public-domain-marker": ("public domain",),
    "GPL-family-review": ("gnu general public license",),
    "LGPL-family-review": ("gnu lesser general public license",),
    "MPL-family-review": ("mozilla public license",),
    "Patent-terms-review": ("patent license",),
}


def text_markers(body):
    normalized = " ".join(body.lower().split())
    return sorted(name for name, needles in LICENSE_MARKERS.items()
                  if all(needle in normalized for needle in needles))


def notice_text(data):
    inventory = prior.notice_inventory(data)
    if (inventory["notice_sha256"] != prior.M160_NOTICE or
            inventory["notice_bytes"] != 202764 or len(inventory["sections"]) != 33):
        raise ValueError("NOTICE identity changed")
    text = data.decode("utf-8", "strict")
    headers = list(re.finditer(r"^# ([^\r\n]+)\r?$", text, re.M))
    for i, match in enumerate(headers):
        body = text[match.end():headers[i + 1].start() if i + 1 < len(headers) else len(text)]
        row = inventory["sections"][match.group(1)]
        row["candidate_license_text_families_NOT_SPDX"] = text_markers(body)
        row["section_bytes"] = len(body.encode("utf-8"))
        row["license_concluded_spdx"] = "NOASSERTION"
        row["actual_upstream_revision_license_verified"] = False
    return inventory


def collect_notice():
    label = prior.NOTICE_VENDORS[0]
    with tempfile.TemporaryDirectory(prefix="kenato-current-license-text-") as root:
        path = Path(root) / "m160.aar"
        url, _, _ = prior.CURRENT_VENDORS[label]
        digest, size = prior.download_snapshot(url, path, max_bytes=prior.MAX_AAR_BYTES)
        prior.verify_pinned(label, digest, size)
        prior.verify_pinned(label, prior.sha(path.read_bytes()), path.stat().st_size)
        with zipfile.ZipFile(path) as archive:
            if archive.namelist().count("META-INF/NOTICE") != 1:
                raise ValueError("Missing or duplicate NOTICE")
            entry = archive.getinfo("META-INF/NOTICE")
            if entry.file_size != 202764:
                raise ValueError("Unexpected NOTICE size")
            with archive.open(entry) as stream:
                data = stream.read(202765)
        return {"aar_sha256": digest, **notice_text(data),
                "M159_identical_notice_observed_in_run": 47064358638,
                "license_clearance": False, "vendor_approved": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=("hunks", "sctp", "observer", "observer-detail", "teardown", "license-text"), required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = collect_notice() if args.scope == "license-text" else collect(args.scope)
        if args.scope == "teardown":
            attach_android_proxy_replay(report)
    except (ValueError, OSError, RuntimeError, zipfile.BadZipFile) as error:
        report = {"retrieval_errors": {args.scope: str(error)[:160]}, "vendor_approved": False}
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.scope in ("observer-detail", "teardown"):
        print(json.dumps({
            "scope": args.scope, "retrieval_errors": report.get("retrieval_errors"),
            "rows": [{key: value for key, value in row.items()
                      if key not in ("complete_upstream_fix_delta", "complete_later_delta", "hunks")}
                     for row in report.get("rows", [])],
            "source_snapshot_count": report.get("source_snapshot_count"),
            "android_proxy_source_replay_status": report.get(
                "android_proxy_source_replay", {}).get("status"),
            "vendor_approved": False,
        }, sort_keys=True))
    else:
        print(json.dumps(report, sort_keys=True))
    return int(bool(report.get("retrieval_errors")))


if __name__ == "__main__":
    raise SystemExit(main())
