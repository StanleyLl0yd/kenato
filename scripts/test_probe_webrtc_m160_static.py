#!/usr/bin/env python3
"""Offline APS2 and exact identity regressions."""
import unittest
import struct
import probe_webrtc_m160_controlflow as controlflow

import probe_webrtc_m160_static as probe


def encode(value):
    out = bytearray()
    while True:
        byte = value & 127
        value >>= 7
        done = (value == 0 and not byte & 64) or (value == -1 and byte & 64)
        out.append(byte if done else byte | 128)
        if done:
            return bytes(out)


def packed(*values):
    return b"APS2" + b"".join(encode(value) for value in values)


class StaticTests(unittest.TestCase):
    def test_signed_leb(self):
        for value in (0, 63, 64, -1, -64, -65, 1027, -(1 << 63), (1 << 63) - 1):
            data = encode(value)
            self.assertEqual(probe.sleb(data, 0), (value, len(data)))
        for data in (b"\x80", b"\x80" * 11, encode(1 << 63)):
            with self.assertRaises(ValueError):
                probe.sleb(data, 0)

    def test_grouped_delta_and_addend(self):
        self.assertEqual(probe.aps2(packed(3, 100, 2, 15, 8, 1027, 10,
                                          1, 3, 16, 1027)),
                         [(108, 1027, 10), (116, 1027, 20), (132, 1027, 0)])

    def test_ungrouped_and_signed_delta(self):
        self.assertEqual(probe.aps2(packed(2, 100, 2, 8, 8, 1027, -4,
                                          -8, 1027, 7)),
                         [(108, 1027, -4), (100, 1027, 3)])

    def test_malformed_stream_rejected(self):
        for data in (b"BAD!", packed(0, 0), packed(1, 0, 2, 0),
                     packed(1, 0, 1, 4), packed(1, 0, 1, 16),
                     packed(1, 0, 1, 3, 8), packed(1, 0, 1, 3, -8, 1027),
                     packed(1, 0, 1, 3, 8, 1027) + b"x"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                probe.aps2(data)

    def test_exact_identity(self):
        self.assertEqual(probe.require(b"x", (1, probe.identity(b"x")["sha256"]))["bytes"], 1)
        with self.assertRaises(ValueError):
            probe.require(b"x", (1, "0" * 64))
        with self.assertRaises(ValueError):
            probe.inspect_elf(b"x")

    def test_source_pins(self):
        for path in probe.ALLOCATOR_PATHS:
            self.assertIn((probe.source.prior.CANDIDATES["M160"], path),
                          probe.source.allowed_requests())
            self.assertNotIn((probe.source.prior.CANDIDATES["M159"], path),
                             probe.source.allowed_requests())


    def test_controlflow_conditional_bypass(self):
        body = struct.pack("<IIII", 0x54000040, 0xd503201f, 0xd503201f, 0xd65f03c0)
        graph = controlflow.cfg(body, 0x1000)
        self.assertEqual(graph[0x1000], (0x1004, 0x1008))
        self.assertIn(0x1008, controlflow.reachable(graph, 0x1000, omit=0x1004))

    def test_controlflow_normal_return_calls_and_loop(self):
        body = struct.pack("<IIII", 0x94000010, 0x35ffffe0, 0xd63f0100, 0xd65f03c0)
        graph = controlflow.cfg(body, 0x1000)
        self.assertEqual(graph[0x1000], (0x1004,))
        self.assertEqual(graph[0x1004], (0x1008, 0x1000))
        self.assertEqual(graph[0x1008], (0x100c,))
        self.assertNotIn(0x100c, controlflow.reachable(graph, 0x1000, omit=0x1008))
        self.assertEqual(controlflow.branch_target(0x1004, 0x17ffffff), 0x1000)

    def test_controlflow_rejects_unknown_transfer_and_extent(self):
        for word in (0xd61f0100, 0xd4000001, 0x14000002, 0x54000050):
            with self.subTest(word=word), self.assertRaises(ValueError):
                controlflow.cfg(struct.pack("<II", word, 0xd65f03c0), 0x1000)
        with self.assertRaises(ValueError):
            controlflow.cfg(b"x", 0x1000)
        with self.assertRaises(ValueError):
            controlflow.verify(b"\0" * 2348, 0x8e2664, b"\0" * 76, 0x158180)


if __name__ == "__main__":
    unittest.main()
