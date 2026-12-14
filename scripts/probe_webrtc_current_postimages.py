#!/usr/bin/env python3
"""Compare exact upstream fix postimages and current NOTICE, without native execution."""
import argparse
import base64
import concurrent.futures
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

from compare_webrtc_video_vendors import CURRENT_VENDORS, verify_pinned, MAX_AAR_BYTES
from collect_webrtc_candidate_evidence import download_snapshot

CANDIDATES = {
    "M160": "af168e84bf68c2224eb4646cb142d0552276cf8e",
    "M159": "a9a462f4232b49f63ed3b22b0ff57725c82625ec",
}
SERIES = (
    ("130921", "1f8124c03a21c29182335aacbefc547f11cbdb3a",
     "326fd06bb4d93900ed6947205b94cefd2413afca",
     ("pc/BUILD.gn", "pc/jsep_transport.cc", "pc/jsep_transport_unittest.cc")),
    ("130958", "35de85922d5bd2bd0a6d8b935a8f5717c6d1906d",
     "f30a911f678645a72c09bb319922f73ee0035411",
     ("api/video/i010_buffer.cc", "api/video/i010_buffer.h",
      "api/video/i210_buffer.cc", "api/video/i210_buffer.h",
      "common_video/BUILD.gn", "common_video/video_frame_buffer_pool.cc",
      "common_video/video_frame_buffer_pool_unittest.cc")),
    ("131086", "ff1c351065505980baff04323980bcd8740b3ede",
     "ad255b4e05288681bb95e861788dc63722c0112e",
     ("video/corruption_detection/BUILD.gn",
      "video/corruption_detection/halton_frame_sampler.cc",
      "video/corruption_detection/halton_frame_sampler_unittest.cc",
      "video/corruption_detection/video_frame_sampler.cc",
      "video/corruption_detection/video_frame_sampler_unittest.cc")),
    ("131086", "ad255b4e05288681bb95e861788dc63722c0112e",
     "3cdeaaaff3ad6dd1a23f6eacc8daacbc1fe14226",
     ("modules/video_coding/codecs/av1/dav1d_decoder.cc",
      "modules/video_coding/codecs/av1/dav1d_decoder_unittest.cc",
      "modules/video_coding/codecs/h264/h264_decoder_impl.cc",
      "modules/video_coding/codecs/vp9/libvpx_vp9_decoder.cc")),
    ("131086", "3cdeaaaff3ad6dd1a23f6eacc8daacbc1fe14226",
     "f7126d621eb47305291a912939d064f9cacdc4fa",
     ("api/video/i010_buffer.cc", "api/video/i210_buffer.cc",
      "api/video/i410_buffer.cc", "api/video/i420_buffer.cc",
      "api/video/i422_buffer.cc", "api/video/i444_buffer.cc",
      "api/video/nv12_buffer.cc", "api/video/test/i422_buffer_unittest.cc",
      "api/video/test/i444_buffer_unittest.cc", "api/video/video_frame_buffer.cc",
      "common_video/BUILD.gn", "common_video/video_frame_buffer.cc",
      "common_video/video_frame_unittest.cc")),
)
LIMIT = 5 * 1024 * 1024
M160_NOTICE = "5a1e540270fef7b87844cc78d198025f9943f1d46bb5f356cd79cf158a7c0ef1"
NOTICE_VENDORS = ("shiguredo_m160_8195_0_0", "shiguredo_m159_8154_0_0")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def classify(before, after, actual):
    if not before or not after or not actual or before == after:
        return "INCONCLUSIVE"
    if actual == after:
        return "EXACT_FIX_POSTIMAGE"
    if actual == before:
        return "EXACT_PRE_FIX_IMAGE"
    return "DIVERGED_REVIEW_REQUIRED"


def requests():
    return {(rev, path) for _, before, after, paths in SERIES
            for path in paths for rev in (before, after, *CANDIDATES.values())}


def retrieve(revision, path):
    if (revision, path) not in requests():
        raise ValueError("Unreviewed source request")
    url = f"https://webrtc.googlesource.com/src/+/{revision}/{path}?format=TEXT"
    result = subprocess.run(
        ["curl", "--silent", "--show-error", "--fail", "--proto", "=https",
         "--connect-timeout", "10", "--max-time", "25", "--retry", "2",
         "--retry-max-time", "45", "--max-filesize", str(LIMIT), "--url", url],
        capture_output=True, check=True, timeout=75,
    )
    if not result.stdout or len(result.stdout) > LIMIT:
        raise ValueError("Missing or oversized response")
    data = base64.b64decode(b"".join(result.stdout.split()), validate=True)
    if not data or len(data) > LIMIT:
        raise ValueError("Missing or oversized source")
    return sha(data)


def collect_sources(fetch=retrieve):
    hashes, errors = {}, {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(fetch, *key): key for key in sorted(requests())}
        for future in concurrent.futures.as_completed(futures):
            rev, path = futures[future]
            try:
                digest = future.result()
                if not re.fullmatch(r"[a-f0-9]{64}", digest):
                    raise ValueError("Invalid source digest")
                hashes[(rev, path)] = digest
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                errors[f"{rev}/{path}"] = type(error).__name__
    rows = []
    for cve, before, after, paths in SERIES:
        for path in paths:
            old, new = hashes.get((before, path)), hashes.get((after, path))
            row = {"cve": cve, "path": path, "before": before, "after": after,
                   "before_sha256": old, "after_sha256": new, "candidates": {}}
            for label, rev in CANDIDATES.items():
                actual = hashes.get((rev, path))
                row["candidates"][label] = {
                    "source_commit": rev, "sha256": actual,
                    "status": classify(old, new, actual),
                }
            rows.append(row)
    return {"rows": rows, "retrieval_errors": errors,
            "source_cve_clearance": False, "native_binary_clearance": False,
            "vendor_approved": False}


def notice_inventory(data):
    text = data.decode("utf-8", "strict")
    headers = list(re.finditer(r"^# ([^\r\n]+)\r?$", text, re.M))
    names = [m.group(1) for m in headers]
    if not names or len(names) != len(set(names)):
        raise ValueError("Missing or duplicate NOTICE headings")
    sections = {}
    for i, match in enumerate(headers):
        body = text[match.end():headers[i + 1].start() if i + 1 < len(headers) else len(text)]
        if not body.strip():
            raise ValueError("Empty NOTICE section")
        sections[names[i]] = {"section_sha256": sha(body.encode("utf-8")),
                              "copyright_marker": "copyright" in body.lower(),
                              "license_concluded_spdx": "NOASSERTION"}
    return {"notice_sha256": sha(data), "notice_bytes": len(data),
            "sections": sections, "license_clearance": False,
            "native_linkage_verified": False, "vendor_approved": False}


def collect_notices():
    reports, errors = {}, {}
    with tempfile.TemporaryDirectory(prefix="kenato-current-notice-") as root:
        for label in NOTICE_VENDORS:
            try:
                url, _, _ = CURRENT_VENDORS[label]
                path = Path(root) / (label + ".aar")
                digest, size = download_snapshot(url, path, max_bytes=MAX_AAR_BYTES)
                verify_pinned(label, digest, size)
                verify_pinned(label, sha(path.read_bytes()), path.stat().st_size)
                with zipfile.ZipFile(path) as archive:
                    names = archive.namelist()
                    if names.count("META-INF/NOTICE") != 1:
                        raise ValueError("Missing or duplicate embedded NOTICE")
                    entry = archive.getinfo("META-INF/NOTICE")
                    if not 1 <= entry.file_size <= LIMIT:
                        raise ValueError("Invalid NOTICE size")
                    with archive.open(entry) as stream:
                        data = stream.read(LIMIT + 1)
                    if len(data) != entry.file_size:
                        raise ValueError("Invalid NOTICE payload length")
                report = notice_inventory(data)
                if label == NOTICE_VENDORS[0] and (
                    report["notice_sha256"] != M160_NOTICE or
                    report["notice_bytes"] != 202764 or len(report["sections"]) != 33
                ):
                    raise ValueError("M160 NOTICE differs from verified producer evidence")
                reports[label] = {"aar_sha256": digest, **report}
            except (ValueError, OSError, zipfile.BadZipFile, RuntimeError) as error:
                errors[label] = type(error).__name__
    return {"candidates": reports, "errors": errors, "license_clearance": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=("sources", "notices"), required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = collect_sources() if args.scope == "sources" else collect_notices()
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True))
    return int(bool(report.get("retrieval_errors") or report.get("errors")))


if __name__ == "__main__":
    raise SystemExit(main())
