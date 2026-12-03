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
    if scope == "sctp":
        return [( "9962_lifetime_redesign", SCTP_BEFORE, SCTP_AFTER, path,
                  tuple(prior.CANDIDATES)) for path in SCTP_PATHS]
    return [(cve, before, after, path, DIVERGENCES[cve, path])
            for cve, before, after, paths in prior.SERIES for path in paths
            if (cve, path) in DIVERGENCES]


def allowed_requests():
    return {(rev, path) for scope in ("hunks", "sctp")
            for _, before, after, path, labels in tasks(scope)
            for rev in (before, after, *(prior.CANDIDATES[x] for x in labels))}


def retrieve(revision, path):
    if (revision, path) not in allowed_requests():
        raise ValueError("Unreviewed source request")
    url = f"https://webrtc.googlesource.com/src/+/{revision}/{path}?format=TEXT"
    result = subprocess.run(
        ["curl", "--silent", "--show-error", "--fail", "--proto", "=https",
         "--connect-timeout", "10", "--max-time", "25", "--retry", "2",
         "--retry-max-time", "45", "--max-filesize", str(prior.LIMIT), "--url", url],
        capture_output=True, check=True, timeout=75,
    )
    if not result.stdout or len(result.stdout) > prior.LIMIT:
        raise ValueError("Missing or oversized response")
    data = base64.b64decode(b"".join(result.stdout.split()), validate=True)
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


def collect(scope, fetch=retrieve):
    items = tasks(scope)
    keys = {(rev, path) for _, before, after, path, labels in items
            for rev in (before, after, *(prior.CANDIDATES[x] for x in labels))}
    texts, errors = {}, {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(fetch, *key): key for key in sorted(keys)}
        for future in concurrent.futures.as_completed(futures):
            key = futures[future]
            try:
                value = future.result()
                if not value:
                    raise ValueError("Missing source")
                texts[key] = value
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                errors["/".join(key)] = type(error).__name__
    rows = []
    for cve, before, after, path, labels in items:
        for label in labels:
            revision = prior.CANDIDATES[label]
            try:
                result = review_hunks(texts.get((before, path)), texts.get((after, path)),
                                      texts.get((revision, path)))
            except ValueError as error:
                errors[f"{revision}/{path}/diff"] = str(error)
                result = {"status": "INCONCLUSIVE", "hunks": []}
            rows.append({"cve": cve, "path": path, "candidate": label,
                         "revision": revision, **result})
    report = {"scope": scope, "rows": rows, "retrieval_errors": errors,
              "native_cve_clearance": False, "vendor_approved": False}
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
    parser.add_argument("--scope", choices=("hunks", "sctp", "license-text"), required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = collect_notice() if args.scope == "license-text" else collect(args.scope)
    except (ValueError, OSError, RuntimeError, zipfile.BadZipFile) as error:
        report = {"retrieval_errors": {args.scope: str(error)[:160]}, "vendor_approved": False}
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True))
    return int(bool(report.get("retrieval_errors")))


if __name__ == "__main__":
    raise SystemExit(main())
