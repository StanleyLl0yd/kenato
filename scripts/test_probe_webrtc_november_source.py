#!/usr/bin/env python3
import unittest
from unittest import mock

import probe_webrtc_november_source as target


def rtcp(enable=""):
    return ("void JsepTransport::ActivateRtcpMux() {\n" + enable +
            "  transport->SetDtlsTransports(rtp, nullptr);\n"
            "  transport->SetRtcpPacketTransport(nullptr);\n}\n")


def pool(fixed=False):
    return "".join(
        "auto VideoFrameBufferPool::Create" + name + "Buffer(int width, int height) {\n"
        "  auto buffer = " + name + "Buffer::Create(width, height);\n" +
        ("  if (zero_initialize_) { buffer->InitializeData(); }\n" if fixed else "") +
        "  buffers_.push_back(buffer);\n  return buffer;\n}\n"
        for name in ("I010", "I210", "I410")
    )


def buffers(fixed):
    return {target.POOL: pool(fixed),
            **{path: ("void " + name + "Buffer::InitializeData() {\n"
                      "  std::ranges::fill(std::span(data, length), 0);\n}\n"
                      if fixed else "int legacy;\n")
               for path, name in ((target.I010, "I010"), (target.I210, "I210"))}}


class SourceTests(unittest.TestCase):
    def test_exact_pins(self):
        for candidate, (_, sha, _) in target.SOURCES.items():
            for path in target.PATHS:
                self.assertIn(sha, target.pinned_url(candidate, path))
        for candidate, path in (("other", target.JSEP), ("shiguredo_m160", "../other")):
            with self.assertRaises(ValueError):
                target.pinned_url(candidate, path)

    def test_rtcp_order(self):
        self.assertEqual(target.rtcp_status(rtcp()), target.OLD)
        self.assertEqual(target.rtcp_status(rtcp("  transport->SetRtcpMuxEnabled(true);\n")),
                         target.FIX)
        self.assertEqual(target.rtcp_status(rtcp().replace("\n}", "\n  transport->SetRtcpMuxEnabled(true);\n}")), target.OLD)
        self.assertEqual(target.rtcp_status(rtcp("  // transport->SetRtcpMuxEnabled(true);\n")),
                         target.OLD)
        self.assertEqual(target.rtcp_status(""), target.UNKNOWN)

    def test_buffer_coverage(self):
        self.assertEqual(target.buffer_status(buffers(False)), target.OLD)
        self.assertEqual(target.buffer_status(buffers(True)), target.FIX)
        changed = buffers(True)
        changed[target.I210] = "int unknown;\n"
        self.assertEqual(target.buffer_status(changed), target.UNKNOWN)
        self.assertEqual(target.buffer_status({}), target.UNKNOWN)

    def test_decoder_partial_not_clearance(self):
        result = target.inspect({path: "if (width > kMaxFrameSidePixels) return error;"
                                 for path in target.DECODERS})
        self.assertTrue(all(x == "DIMENSION_GUARD_MARKER_PRESENT"
                            for x in result["CVE-2026-131086_decoder_subset"].values()))
        self.assertEqual(result["CVE-2026-131086_full_series"], target.UNKNOWN)
        self.assertFalse(result["vendor_approved"])

    def test_missing_source_preserves_results(self):
        def fake(candidate, path):
            if candidate == "webrtc_sdk_m150_09":
                raise ValueError("not available")
            return rtcp().encode() if path == target.JSEP else b"int unknown;"
        report = target.collect(fake)
        self.assertEqual(set(report["candidates"]), set(target.SOURCES))
        missing = report["candidates"]["webrtc_sdk_m150_09"]
        self.assertEqual(len(missing["retrieval_errors"]), len(target.PATHS))
        self.assertEqual(missing["CVE-2026-130921"], target.UNKNOWN)
        self.assertEqual(report["candidates"]["getstream_m156"]["CVE-2026-130921"], target.OLD)
        self.assertFalse(report["vendor_approved"])


if __name__ == "__main__":
    unittest.main()
