#!/usr/bin/env python3
"""Inventory a local M160 research link edge; never execute build or vendor code."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import zipfile

TARGET = "libjingle_peerconnection_so.so"
MEMBER = "jni/arm64-v8a/" + TARGET
RELEASE_AAR = "64745b4a6b98dd0e57bfc3ea56f15f152a4b2328fbfb0309fdff3b4e6db4fbc5"
RELEASE_ELF = "c1698ac13b354f401082d1a18bcb550e2a2cd1e28ee344b0dfc064c5ae177d2b"
TEXT_LIMIT = 32 * 1024 * 1024
FILE_LIMIT = 2 * 1024**3
TOTAL_LIMIT = 24 * 1024**3
MAX_INPUTS = 20000


def digest_stream(stream, limit):
    size = 0
    digest = hashlib.sha256()
    while chunk := stream.read(1024 * 1024):
        size += len(chunk)
        if size > limit:
            raise ValueError("Byte limit exceeded")
        digest.update(chunk)
    return {"bytes": size, "sha256": digest.hexdigest()}


def digest_file(path, limit=FILE_LIMIT):
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError("Not a bounded regular file")
    with path.open("rb") as stream:
        result = digest_stream(stream, limit)
    if result["bytes"] != info.st_size:
        raise ValueError("File size changed during read")
    return result


def read_text(path):
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("Not a regular text file")
    with path.open("rb") as stream:
        data = stream.read(TEXT_LIMIT + 1)
    if not data or len(data) > TEXT_LIMIT:
        raise ValueError("Missing or oversized text")
    return data.decode("utf-8", "strict"), {
        "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def parse_query(text):
    lines = text.splitlines()
    if len(lines) < 3 or lines[0] not in (TARGET + ":", "./" + TARGET + ":"):
        raise ValueError("Unexpected Ninja target")
    rule = re.fullmatch(r"  input: (\S+)", lines[1])
    if not rule or rule[1] == "phony":
        raise ValueError("No concrete Ninja edge")
    rows = []
    seen = set()
    for line in lines[2:]:
        if line == "  outputs:":
            if not rows:
                raise ValueError("Empty link edge")
            return rule[1], rows
        if not line.startswith("    "):
            raise ValueError("Malformed Ninja query")
        value = line[4:]
        if value.startswith("|| "):
            kind, value = "order_only", value[3:]
        elif value.startswith("| "):
            kind, value = "implicit", value[2:]
        else:
            kind = "explicit"
        # A real input can also occur as an order-only dependency.
        # Preserve both roles; never skip hashing the real input.
        if (not value or value.startswith("|") or "\x00" in value or
                (kind, value) in seen or
                (kind != "order_only" and any((other, value) in seen
                                              for other in ("explicit", "implicit")))):
            raise ValueError("Invalid or duplicate Ninja input")
        seen.add((kind, value))
        rows.append({"kind": kind, "path": value})
        if len(rows) > MAX_INPUTS:
            raise ValueError("Too many Ninja inputs")
    raise ValueError("Missing Ninja outputs delimiter")


def inventory_inputs(rows, source, build):
    total = 0
    unresolved = 0
    for row in rows:
        if row["kind"] == "order_only":
            row["status"] = "ORDER_ONLY_NOT_HASHED"
            continue
        try:
            path = (build / row["path"]).resolve(strict=True)
            if not path.is_relative_to(source):
                raise ValueError("Outside source root")
            evidence = digest_file(path, min(FILE_LIMIT, TOTAL_LIMIT - total))
            total += evidence["bytes"]
            row.update(status="HASHED", **evidence)
        except (ValueError, OSError, RuntimeError) as error:
            row["status"] = "UNRESOLVED"
            row["reason"] = type(error).__name__
            unresolved += 1
    return total, unresolved


def require_arm64_elf(stream):
    header = stream.read(64)
    if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
            or header[16:20] != b"\x03\x00\xb7\x00"
            or header[20:24] != b"\x01\x00\x00\x00"
            or header[52:54] != b"\x40\x00"):
        raise ValueError("Not an ELF64 little-endian AArch64 ET_DYN header")
    stream.seek(0)


def aar_elf(path):
    with zipfile.ZipFile(path) as archive:
        members = [item for item in archive.infolist() if item.filename == MEMBER]
        if len(members) != 1 or members[0].file_size > 32 * 1024**2:
            raise ValueError("Missing, duplicate or oversized ARM64 member")
        with archive.open(members[0]) as stream:
            require_arm64_elf(stream)
            result = digest_stream(stream, 32 * 1024**2)
        if result["bytes"] != members[0].file_size:
            raise ValueError("Unexpected native member length")
        return result


def collect(args):
    source = args.source_root.resolve(strict=True)
    build = args.build_dir.resolve(strict=True)
    if not source.is_dir() or not build.is_dir() or not build.is_relative_to(source):
        raise ValueError("Build directory must be within source root")
    query, query_hash = read_text(args.query)
    rule, rows = parse_query(query)
    command, command_hash = read_text(args.command)
    if TARGET not in command:
        raise ValueError("Final command does not name expected target")
    args_path = (build / "args.gn").resolve(strict=True)
    elf_path = (build / TARGET).resolve(strict=True)
    if not args_path.is_relative_to(source) or not elf_path.is_relative_to(source):
        raise ValueError("Build evidence resolves outside source root")
    gn_args, args_hash = read_text(args_path)
    for key, value in (("target_cpu", "arm64"), ("target_os", "android")):
        if re.findall(rf'^\s*{key}\s*=\s*"([^"\n]+)"\s*$', gn_args, re.M) != [value]:
            raise ValueError("Unexpected Android GN target")
    total, unresolved = inventory_inputs(rows, source, build)
    aar = digest_file(args.aar, 64 * 1024**2)
    packaged = aar_elf(args.aar)
    elf = digest_file(elf_path, 32 * 1024**2)
    with elf_path.open("rb") as stream:
        require_arm64_elf(stream)
    optional = {}
    for key in ("response", "link_map"):
        path = getattr(args, key)
        optional[key] = read_text(path)[1] if path is not None else None
    return {
        "scope": "M160_LOCAL_RESEARCH_LINK_EDGE",
        "target": TARGET, "rule": rule,
        "query": query_hash, "command": command_hash, "args_gn": args_hash,
        "inputs": rows, "hashed_input_bytes": total, "unresolved_inputs": unresolved,
        "aar": aar, "aar_elf": packaged, "build_elf": elf,
        "build_elf_matches_aar": elf == packaged,
        "aar_matches_published": aar["sha256"] == RELEASE_AAR,
        "elf_matches_published": packaged["sha256"] == RELEASE_ELF,
        "operator_supplied_evidence": optional,
        "actual_link_execution_attested": False,
        "archive_member_closure_verified": False,
        "source_to_binary_provenance_verified": False,
        "final_binary_vex_verified": False,
        "vendor_approved": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source-root", "build-dir", "aar", "query", "command", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("response", "link-map"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    try:
        report = collect(args)
    except (ValueError, OSError, RuntimeError, zipfile.BadZipFile) as error:
        report = {"scope": "M160_LOCAL_RESEARCH_LINK_EDGE", "error": type(error).__name__,
                  "vendor_approved": False}
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return int(bool(report.get("error") or report.get("unresolved_inputs")
                    or not report.get("build_elf_matches_aar")))


if __name__ == "__main__":
    raise SystemExit(main())
