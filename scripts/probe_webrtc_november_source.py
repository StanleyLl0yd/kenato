#!/usr/bin/env python3
"""November 2026 WebRTC source fingerprints; never native clearance."""
import argparse
import base64
import concurrent.futures
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time

import audit_webrtc_sdk_m150_04 as legacy

GITILES = "https://webrtc.googlesource.com/src/+/"
RAW = "https://raw.githubusercontent.com/"
SOURCES = {
    "shiguredo_m160": (GITILES, "af168e84bf68c2224eb4646cb142d0552276cf8e", True),
    "shiguredo_m159": (GITILES, "a9a462f4232b49f63ed3b22b0ff57725c82625ec", True),
    "getstream_m156": (RAW + "GetStream/webrtc/", "3302e8dcc4bffd5c7779e7d81fb61ce097d32822", False),
    "webrtc_sdk_m150_09": (RAW + "livekit/libwebrtc/", "bcc1cac333ec91dde4fbc7ae5bc92008ed76c85e", False),
}
JSEP = "pc/jsep_transport.cc"
POOL = "common_video/video_frame_buffer_pool.cc"
I010 = "api/video/i010_buffer.cc"
I210 = "api/video/i210_buffer.cc"
DECODERS = (
    "modules/video_coding/codecs/av1/dav1d_decoder.cc",
    "modules/video_coding/codecs/vp9/libvpx_vp9_decoder.cc",
    "modules/video_coding/codecs/h264/h264_decoder_impl.cc",
)
PATHS = (JSEP, POOL, I010, I210, *DECODERS)
LIMIT = 5 * 1024 * 1024
FIX = "UPSTREAM_FIX_MARKERS_PRESENT"
OLD = "LEGACY_MARKERS_PRESENT"
UNKNOWN = "INCONCLUSIVE"


LEGACY_CANDIDATE = "webrtc_sdk_m150_09"
LEGACY_CVES = (
    "CVE-2026-78891", "CVE-2026-103631", "CVE-2026-106268",
    "CVE-2026-106357", "CVE-2026-118328", "CVE-2026-9962",
)


def paths_for(candidate):
    if candidate not in SOURCES:
        raise ValueError("Unreviewed source candidate")
    return (*PATHS, *legacy.SOURCES) if candidate == LEGACY_CANDIDATE else PATHS


def pinned_url(candidate, path):
    if path not in paths_for(candidate):
        raise ValueError("Unreviewed source candidate or path")
    root, commit, encoded = SOURCES[candidate]
    return root + commit + "/" + path + ("?format=TEXT" if encoded else "")


def fetch(candidate, path):
    url = pinned_url(candidate, path)
    for attempt in range(3):
        reply = subprocess.run(
            ["curl", "--silent", "--show-error", "--proto", "=https",
             "--connect-timeout", "10", "--max-time", "25",
             "--max-filesize", str(LIMIT), "--write-out", "\n@@STATUS:%{http_code}",
             "--url", url],
            capture_output=True, timeout=30, check=False,
        )
        body, sep, status = reply.stdout.rpartition(b"\n@@STATUS:")
        if reply.returncode == 0 and sep and status == b"200":
            if not body or len(body) > LIMIT:
                raise ValueError("Missing or oversized response")
            if SOURCES[candidate][2]:
                body = base64.b64decode(b"".join(body.split()), validate=True)
            if not body or len(body) > LIMIT:
                raise ValueError("Missing or oversized decoded source")
            return body
        if status not in (b"429", b"502", b"503", b"504") or attempt == 2:
            raise ValueError("Pinned retrieval failed: HTTP " +
                             status.decode("ascii", "replace")[:3])
        time.sleep(2 ** attempt)
    raise ValueError("Pinned retrieval exhausted")


def uncomment(source):
    return re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.S)


def method(source, name):
    if not source:
        return ""
    # Review a conventional, non-indented C++ method body; unknown layout is inconclusive.
    found = re.search(re.escape(name) + r"\s*\([^;{}]*\)\s*\{(.*?)^\}",
                      uncomment(source), re.M | re.S)
    return found.group(1) if found else ""


def rtcp_status(source):
    body = method(source, "JsepTransport::ActivateRtcpMux")
    if not body:
        return UNKNOWN
    enable = re.search(r"->SetRtcpMuxEnabled\s*\(\s*true\s*\)", body)
    dtls = re.search(r"->SetDtlsTransports\s*\([^;]*nullptr\s*\)", body)
    packet = re.search(r"->SetRtcpPacketTransport\s*\(\s*nullptr\s*\)", body)
    if not dtls or not packet:
        return UNKNOWN
    return FIX if enable and enable.start() < min(dtls.start(), packet.start()) else OLD


def buffer_status(sources):
    pool = sources.get(POOL, "")
    bodies = [method(pool, "VideoFrameBufferPool::Create" + name + "Buffer")
              for name in ("I010", "I210", "I410")]
    if not all(bodies) or not sources.get(I010) or not sources.get(I210):
        return UNKNOWN
    init = [method(sources[path], name + "Buffer::InitializeData")
            for path, name in ((I010, "I010"), (I210, "I210"))]
    checks = [bool(re.search(r"if\s*\(\s*zero_initialize_\s*\)\s*\{?\s*\w+->InitializeData\s*\(\s*\)", b))
              for b in bodies]
    zero_fill = [bool(re.search(r"(?:ranges::fill|std::fill|memset)\s*\([^;]*,\s*0\s*\)", b))
                 for b in init]
    if all(checks) and all(zero_fill):
        return FIX
    if not any(checks) and not any(init) and all("buffers_.push_back(" in b for b in bodies):
        return OLD
    return UNKNOWN


def decoder_screen(sources):
    result = {}
    for path in DECODERS:
        source = sources.get(path)
        # This is only the decoder-dimension subset of the issue's patch series.
        result[path] = ("DIMENSION_GUARD_MARKER_PRESENT"
                        if source and re.search(r"(?:>|>=|<=|<)\s*kMaxFrameSidePixels\b",
                                                uncomment(source))
                        else "DIMENSION_GUARD_MARKER_NOT_OBSERVED" if source else UNKNOWN)
    return result


def inspect(sources):
    return {
        "CVE-2026-130921": rtcp_status(sources.get(JSEP, "")),
        "CVE-2026-130958": buffer_status(sources),
        "CVE-2026-131086_decoder_subset": decoder_screen(sources),
        "CVE-2026-131086_full_series": UNKNOWN,
        "native_binary_clearance": False,
        "vendor_approved": False,
    }


def legacy_source_screen(sources):
    report = {"scope": "M150_09_LEGACY_SOURCE_ONLY",
              "status": "INCONCLUSIVE", "findings": {},
              "native_binary_clearance": False, "vendor_approved": False}
    if not all(sources.get(path) for path in legacy.SOURCES):
        return {**report, "reason": "Missing exact source"}
    try:
        # Reuse only source predicates, not the older release/producer verdict.
        findings = legacy.inspect_source(sources)
    except legacy.AuditError:
        return {**report, "reason": "Legacy signature differs; review required"}
    return {**report, "status": "FIVE_LEGACY_SOURCE_FINDINGS_NOT_BINARY_PROOF",
            "findings": {key: findings[key] for key in LEGACY_CVES}}


def collect(fetcher=fetch):
    report = {"scope": "PINNED_SOURCE_MARKERS_ONLY_NOT_VENDOR_APPROVAL",
              "vendor_approved": False, "candidates": {}}
    for candidate, (_, commit, _) in SOURCES.items():
        sources, hashes, errors = {}, {}, {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            pending = {executor.submit(fetcher, candidate, path): path
                       for path in paths_for(candidate)}
            for future in concurrent.futures.as_completed(pending):
                path = pending[future]
                try:
                    data = future.result()
                    if not data or len(data) > LIMIT:
                        raise ValueError("Missing or oversized source")
                    sources[path] = data.decode("utf-8", "strict")
                    hashes[path] = hashlib.sha256(data).hexdigest()
                except (ValueError, OSError, subprocess.SubprocessError) as error:
                    errors[path] = {"type": type(error).__name__, "detail": str(error)[:160]}
        report["candidates"][candidate] = {"source_commit": commit, "source_sha256": hashes,
                                           "retrieval_errors": errors, **inspect(sources)}
        if candidate == LEGACY_CANDIDATE:
            report["candidates"][candidate]["legacy_source_screen"] = legacy_source_screen(sources)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = collect()
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for candidate, item in report["candidates"].items():
        print(candidate, "130921", item["CVE-2026-130921"],
              "130958", item["CVE-2026-130958"], "retrieval errors", len(item["retrieval_errors"]))
    # The research workflow can complete with a confirmed negative source result;
    # missing evidence is a failed collection, never a clearance.
    return int(any(item["retrieval_errors"] for item in report["candidates"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
