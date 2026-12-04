#!/usr/bin/env python3
"""Exact M160 static JNI/APS2/relative RTTI evidence; never load the ELF."""
import argparse
import hashlib
import io
import json
import struct
import tempfile
import zipfile
from pathlib import Path

import collect_webrtc_candidate_evidence as evidence
import probe_webrtc_current_followup as source
import probe_webrtc_m160_controlflow as controlflow

URL = ("https://github.com/shiguredo-webrtc-build/webrtc-build/releases/"
       "download/m160.8195.0.0/libwebrtc.aar")
AAR = (14972622, "64745b4a6b98dd0e57bfc3ea56f15f152a4b2328fbfb0309fdff3b4e6db4fbc5")
ELF = (13459488, "c1698ac13b354f401082d1a18bcb550e2a2cd1e28ee344b0dfc064c5ae177d2b")
JAR = (1309237, "fca34e1f3feacfaeba7f5e289967bbdd48ef3cca4ecaf87ef38af95aa4f836fc")
CLASSES = {
    "org/jni_zero/GEN_JNI.class": (37040, "d9f5e62cfc22ec557e46faa26be466e32d2055c5aa440b67c2088dffbcdafc46"),
    "J/N.class": (12803, "16c5325745ad054f17a7f97c5ba43f699a030e80b91e47bd32135839b7e5aac0"),
}
ENTRY = "Java_J_N_MVC3KkDy"
FUNCTION = (2348, "11d05a42f19da1774fffed74177f81792645b8025d1035917317d57b6f51b541")
TYPE_NAME = b"N6webrtc18BasicPortAllocatorE\0"
ALLOCATOR_PATHS = ("p2p/client/basic_port_allocator.cc", "p2p/client/basic_port_allocator.h")


def identity(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def require(data, expected):
    if (len(data), hashlib.sha256(data).hexdigest()) != expected:
        raise ValueError("Pinned payload identity mismatch")
    return identity(data)


def member(archive, name, expected):
    if archive.namelist().count(name) != 1:
        raise ValueError("Missing or duplicate archive member")
    item = archive.getinfo(name)
    if item.file_size != expected[0]:
        raise ValueError("Unexpected archive member size")
    data = archive.read(item)
    require(data, expected)
    return data


def sleb(data, pos):
    value = 0
    for shift in range(0, 70, 7):
        if pos >= len(data):
            raise ValueError("Truncated SLEB128")
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if not byte & 128:
            if byte & 64:
                value -= 1 << (shift + 7)
            if not -(1 << 63) <= value < (1 << 63):
                raise ValueError("SLEB128 overflow")
            return value, pos
    raise ValueError("Overlong SLEB128")


def aps2(data):
    if not data.startswith(b"APS2") or len(data) > 1024 * 1024:
        raise ValueError("Invalid APS2 section")
    pos = 4

    def read():
        nonlocal pos
        value, pos = sleb(data, pos)
        return value

    count, offset = read(), read()
    if not 0 < count <= 100000 or offset < 0:
        raise ValueError("Invalid APS2 header")
    rows = []
    addend = 0
    while len(rows) < count:
        size, flags = read(), read()
        if not 0 < size <= count - len(rows) or not 0 <= flags <= 15:
            raise ValueError("Invalid APS2 group")
        if flags & 4 and not flags & 8:
            raise ValueError("Grouped addend without addend flag")
        delta = read() if flags & 2 else None
        info = read() if flags & 1 else None
        adelta = read() if flags & 8 and flags & 4 else None
        if not flags & 8:
            addend = 0
        for _ in range(size):
            offset += delta if delta is not None else read()
            entry_info = info if info is not None else read()
            if flags & 8:
                addend += adelta if adelta is not None else read()
            if not 0 <= offset < 1 << 64 or not 0 <= entry_info < 1 << 64:
                raise ValueError("Invalid APS2 relocation")
            if not -(1 << 63) <= addend < 1 << 63:
                raise ValueError("APS2 addend overflow")
            rows.append((offset, entry_info, addend))
    if pos != len(data):
        raise ValueError("Unconsumed APS2 bytes")
    return rows


def sections(data):
    if len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError("Expected little-endian ELF64")
    if struct.unpack_from("<HH", data, 16) != (3, 183):
        raise ValueError("Expected ARM64 ET_DYN")
    start = struct.unpack_from("<Q", data, 40)[0]
    entsize, count, names = struct.unpack_from("<HHH", data, 58)
    if entsize != 64 or not 1 <= count <= 256 or names >= count:
        raise ValueError("Invalid section header table")
    if start < 64 or start + entsize * count > len(data):
        raise ValueError("Out-of-range section table")
    result = []
    for index in range(count):
        name, kind, flags, va, off, size, link, _, _, entry = struct.unpack_from(
            "<IIQQQQIIQQ", data, start + index * entsize)
        if kind != 8 and off + size > len(data):
            raise ValueError("Out-of-range section payload")
        result.append({"name_offset": name, "kind": kind, "flags": flags, "va": va,
                       "off": off, "size": size, "link": link, "entry": entry})

    def payload(row):
        return data[row["off"]:row["off"] + row["size"]]

    strings = payload(result[names])
    for row in result:
        row["name"] = cstring(strings, row["name_offset"]).decode("ascii", "strict")
    return result


def cstring(data, start):
    if not 0 <= start < len(data):
        raise ValueError("Invalid string offset")
    end = data.find(b"\0", start)
    if end < 0 or end - start > 4096:
        raise ValueError("Invalid ELF string")
    return data[start:end]


def inspect_elf(data):
    require(data, ELF)
    sec = sections(data)

    def payload(row):
        return data[row["off"]:row["off"] + row["size"]]

    def unique(name):
        found = [row for row in sec if row["name"] == name]
        if len(found) != 1:
            raise ValueError("Missing or ambiguous section " + name)
        return found[0]

    def executable(va):
        return any(row["flags"] & 4 and row["va"] <= va < row["va"] + row["size"]
                   for row in sec)

    dyn = unique(".dynsym")
    if dyn["entry"] != 24 or dyn["size"] % 24 or dyn["link"] >= len(sec):
        raise ValueError("Invalid dynsym layout")
    strings = payload(sec[dyn["link"]])
    hits = []
    for name, info, visibility, index, va, size in struct.iter_unpack("<IBBHQQ", payload(dyn)):
        if cstring(strings, name) == ENTRY.encode():
            if info != 0x12 or visibility & 3 or not 0 < index < len(sec):
                raise ValueError("JNI export is not a defined public global FUNC")
            row = sec[index]
            delta = va - row["va"]
            if not row["flags"] & 4 or delta < 0 or delta + size > row["size"]:
                raise ValueError("JNI function outside executable section")
            function = payload(row)[delta:delta + size]
            hits.append({"symbol": ENTRY, "va": va, "section": row["name"],
                         **require(function, FUNCTION)})
    if len(hits) != 1:
        raise ValueError("Missing or ambiguous JNI entry")
    packed = [row for row in sec if row["kind"] == 0x60000002]
    if len(packed) != 1:
        raise ValueError("Missing or ambiguous Android RELA section")
    raw = payload(packed[0])
    rows = aps2(raw)
    if len(raw) != 51588 or len(rows) != 16148:
        raise ValueError("Unexpected exact APS2 extent")
    relative = [(offset, addend) for offset, info, addend in rows if info == 1027]
    rodata = unique(".rodata")
    data_ro = payload(rodata)
    locations = []
    start = 0
    while (index := data_ro.find(TYPE_NAME, start)) >= 0:
        locations.append(rodata["va"] + index)
        start = index + len(TYPE_NAME)
    if not locations:
        raise ValueError("Missing BasicPortAllocator RTTI name")
    types = sorted({offset - 8 for offset, addend in relative if addend in locations})
    proxies = sorted({offset for offset, addend in relative if addend in types})
    tables = []
    for index in range(4, len(data_ro) - 7, 4):
        address_point = rodata["va"] + index + 4
        top, displacement, first = struct.unpack_from("<iii", data_ro, index - 4)
        if top == 0 and address_point + displacement in proxies:
            target = address_point + first
            if executable(target):
                tables.append({"address_point": address_point,
                               "rtti_proxy": address_point + displacement,
                               "first_virtual_target": target})
    if len(locations) != 1 or len(types) != 1 or len(proxies) != 1 or len(tables) != 1:
        raise ValueError("Relative RTTI chain is missing or ambiguous")
    text = unique(".text")
    def at(va, size):
        offset = va - text["va"]
        if offset < 0 or offset + size > text["size"]:
            raise ValueError("Reviewed code outside text section")
        return data[text["off"] + offset:text["off"] + offset + size]

    ordering = controlflow.verify(at(hits[0]["va"], hits[0]["bytes"]), hits[0]["va"],
                                  at(0xa9d04c, 76), tables[0]["address_point"])
    return {"elf": identity(data), "jni": hits[0],
            "aps2": {"section": packed[0]["name"], **identity(raw),
                     "relocations": len(rows), "relative_relocations": len(relative),
                     "all_bytes_consumed": True},
            "rtti_candidates": {"name_addresses": locations, "typeinfo_addresses": types,
                                "proxy_addresses": proxies, "primary_vtable_candidates": tables},
            "normal_return_allocator_ordering": ordering,
            "complete_native_control_flow_or_lifetime_proven": False}


def collect(aar, fetch=source.retrieve):
    report = {"status": "RESEARCH_ONLY_NOT_APPROVAL", "vendor_approved": False,
              "native_code_executed": False, "final_binary_vex": False,
              "errors": {}}
    try:
        if aar.stat().st_size != AAR[0]:
            raise ValueError("Unexpected AAR size")
        report["aar"] = require(aar.read_bytes(), AAR)
        with zipfile.ZipFile(aar) as archive:
            jar = member(archive, "classes.jar", JAR)
            elf = member(archive, "jni/arm64-v8a/libjingle_peerconnection_so.so", ELF)
        report["classes_jar"] = identity(jar)
        with zipfile.ZipFile(io.BytesIO(jar)) as archive:
            report["jni_classes"] = {name: identity(member(archive, name, expected))
                                     for name, expected in CLASSES.items()}
        report["native"] = inspect_elf(elf)
    except (OSError, ValueError, zipfile.BadZipFile, struct.error) as error:
        report["errors"]["binary"] = str(error)[:200]
    revision = source.prior.CANDIDATES["M160"]
    report["allocator_source"] = {}
    for path in ALLOCATOR_PATHS:
        try:
            body = fetch(revision, path)
            data = body.encode("utf-8")
            if not data or len(data) > source.prior.LIMIT:
                raise ValueError("Unexpected source size")
            report["allocator_source"][path] = {
                "revision": revision, **identity(data), "text": body}
        except Exception as error:  # retain independent binary evidence on retrieval failure
            report["errors"][path] = type(error).__name__
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kenato-m160-static-") as directory:
        aar = Path(directory) / "candidate.aar"
        try:
            digest, size = evidence.download_snapshot(URL, aar, max_bytes=AAR[0])
            if (size, digest) != AAR:
                raise ValueError("Pinned download mismatch")
        except (OSError, ValueError, evidence.EvidenceError) as error:
            report = {"status": "RESEARCH_ONLY_NOT_APPROVAL", "vendor_approved": False,
                      "errors": {"download": type(error).__name__}}
        else:
            report = collect(aar)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return int(bool(report["errors"]))


if __name__ == "__main__":
    raise SystemExit(main())
