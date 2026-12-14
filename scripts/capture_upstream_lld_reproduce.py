#!/usr/bin/env python3
"""Hash actual LLD reproduce inputs and contributing map members without extraction."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile

MAX_TAR = 2 * 1024**3
MAX_MEMBER = 256 * 1024**2
MAX_RECORDS = 20000
PREFIX = "kenato-libjingle-link"
TARGET = "libjingle_peerconnection_so.so"
MAP_ROW = re.compile(r"^\s*[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+\d+ {9}(\S.*?):\(")
ARCHIVE_MEMBER = re.compile(r"(.+\.(?:a|rlib))\(([^()]+)\)")


def digest(stream, limit):
    size = 0
    sha = hashlib.sha256()
    while chunk := stream.read(1024 * 1024):
        size += len(chunk)
        if size > limit:
            raise ValueError("Oversized evidence input")
        sha.update(chunk)
    return {"bytes": size, "sha256": sha.hexdigest()}


def file_identity(path, limit=MAX_MEMBER):
    if not path.is_file() or not 0 <= path.stat().st_size <= limit:
        raise ValueError("Missing or oversized evidence file")
    with path.open("rb") as stream:
        return digest(stream, limit)


def within(path, root):
    path = path.resolve(strict=True)
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError("Link input outside pinned source tree")
    return path


def snapshot(archive_path, source):
    if archive_path.is_symlink() or not 0 < archive_path.stat().st_size <= MAX_TAR:
        raise ValueError("Invalid LLD reproduce archive")
    records, metadata, names = {}, {}, set()
    with tarfile.open(archive_path, "r:") as archive:
        for entry in archive:
            parts = PurePosixPath(entry.name).parts
            if (not entry.isfile() or not 0 <= entry.size <= MAX_MEMBER or
                    not parts or parts[0] != PREFIX or len(parts) < 2 or
                    ".." in parts or "\\" in entry.name or entry.name != "/".join(parts) or entry.name in names):
                raise ValueError("Unsafe or duplicate LLD reproduce entry")
            names.add(entry.name)
            if len(names) > MAX_RECORDS:
                raise ValueError("Too many LLD reproduce entries")
            stream = archive.extractfile(entry)
            if stream is None:
                raise ValueError("Unreadable LLD reproduce entry")
            relative = "/".join(parts[1:])
            with stream:
                if relative in {"response.txt", "version.txt"}:
                    if not 0 < entry.size <= 8 * 1024**2:
                        raise ValueError("Invalid LLD reproduce metadata size")
                    data = stream.read(entry.size + 1)
                    marker = TARGET.encode() if relative == "response.txt" else b"LLD"
                    if len(data) != entry.size or marker not in data:
                        raise ValueError("Unexpected LLD reproduce metadata")
                    metadata[relative] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                    continue
                identity = digest(stream, MAX_MEMBER)
            if identity["bytes"] != entry.size:
                raise ValueError("Truncated LLD reproduce entry")
            path = within(Path("/") / relative, source)
            if file_identity(path) != identity or (path in records and records[path] != identity):
                raise ValueError("LLD snapshot differs from local input")
            records[path] = identity
    if set(metadata) != {"response.txt", "version.txt"} or not records:
        raise ValueError("Incomplete LLD reproduce snapshot")
    return records, metadata


def map_labels(path):
    if not 0 < path.stat().st_size <= 128 * 1024**2:
        raise ValueError("Missing or oversized LLD map")
    labels = set()
    with path.open(encoding="utf-8") as stream:
        if stream.readline().split() != ["VMA", "LMA", "Size", "Align", "Out", "In", "Symbol"]:
            raise ValueError("Unexpected LLD map header")
        for line in stream:
            match = MAP_ROW.match(line)
            if match and match[1] != "<internal>":
                labels.add(match[1])
                if len(labels) > MAX_RECORDS:
                    raise ValueError("Too many LLD map labels")
    if not labels:
        raise ValueError("No LLD input-section labels")
    return sorted(labels)


def linked_members(labels, build, source, records, ar):
    result, tables, used_archives = {}, {}, set()
    for label in labels:
        match = ARCHIVE_MEMBER.fullmatch(label)
        if not match and not label.endswith(".o"):
            raise ValueError(f"Unclassified map input: {label}")
        path = within(build / (match[1] if match else label), source)
        if path not in records:
            raise ValueError(f"Mapped input absent from LLD snapshot: {label}")
        if not match:
            result[label] = records[path]
            continue
        if path not in tables:
            with path.open("rb") as stream:
                magic = stream.read(8)
            if magic not in {b"!<arch>\n", b"!<thin>\n"}:
                raise ValueError("Unexpected archive format")
            names = subprocess.check_output([str(ar), "t", str(path)], timeout=30).decode("utf-8").splitlines()
            if len(names) > MAX_RECORDS:
                raise ValueError("Too many archive members")
            tables[path] = magic, names
        magic, names = tables[path]
        if magic == b"!<thin>\n":
            member = within(path.parent / match[2], source)
            matches = [name for name in names if (path.parent / name).resolve() == member]
            if len(matches) != 1 or member not in records:
                raise ValueError("Missing or ambiguous captured thin member")
            result[label] = records[member]
        else:
            if names.count(match[2]) != 1:
                raise ValueError("Missing or ambiguous regular archive member")
            data = subprocess.check_output([str(ar), "p", str(path), match[2]], timeout=30)
            if not 0 < len(data) <= MAX_MEMBER:
                raise ValueError("Invalid selected archive member size")
            result[label] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        used_archives.add(path)
    for path in used_archives:
        if file_identity(path) != records[path]:
            raise ValueError("Archive changed during member inventory")
    return result


def graph_correspondence(path, crt_path, labels, build, source, records):
    graph_identity = file_identity(path, 32 * 1024**2)
    graph = json.loads(path.read_text(encoding="utf-8"))
    if graph.get("unresolved_inputs") != 0 or graph.get("build_elf_matches_aar") is not True:
        raise ValueError("Unresolved graph or mismatched AAR ELF")
    hashed = {}
    for row in graph["inputs"]:
        if row["status"] == "HASHED":
            target = within(build / row["path"], source)
            identity = {key: row[key] for key in ("bytes", "sha256")}
            if target in hashed and hashed[target] != identity:
                raise ValueError("Conflicting graph input identities")
            hashed[target] = identity
    overlap = records.keys() & hashed.keys()
    if not overlap or any(records[p] != hashed[p] for p in overlap):
        raise ValueError("Actual LLD snapshot differs from graph input hashes")
    crt = {}
    file_identity(crt_path, 1024)
    for line in crt_path.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (crtbegin_so\.o|crtend_so\.o)", line)
        if not match or match[2] in crt:
            raise ValueError("Malformed official CRT evidence")
        crt[match[2]] = match[1]
    if set(crt) != {"crtbegin_so.o", "crtend_so.o"}:
        raise ValueError("Incomplete official CRT evidence")
    mapped = set()
    for label in labels:
        match = ARCHIVE_MEMBER.fullmatch(label)
        mapped.add(within(build / (match[1] if match else label), source))
    extras = mapped - hashed.keys()
    if (len(extras) != len(crt) or {p.name for p in extras} != set(crt) or
            any(records[p]["sha256"] != crt[p.name] for p in extras)):
        raise ValueError("Unexpected map input outside graph or CRT hash mismatch")
    return {"graph": graph_identity, "snapshot_graph_overlap": len(overlap),
            "mapped_graph_paths": len(mapped & hashed.keys()), "matched_crt_paths": len(extras)}


def collect(archive, map_path, source, build, ar, graph_path, crt_path):
    source = source.resolve(strict=True)
    build = build.resolve(strict=True)
    if not build.is_relative_to(source) or not ar.is_file():
        raise ValueError("Invalid isolated build evidence inputs")
    records, metadata = snapshot(archive, source)
    labels = map_labels(map_path)
    members = linked_members(labels, build, source, records, ar.resolve())
    graph = graph_correspondence(graph_path, crt_path, labels, build, source, records)
    return {
        "scope": "ACTUAL_LLD_REPRODUCE_AND_MAPPED_MEMBER_BYTES",
        "graph_correspondence": graph, "reproduce_tar": file_identity(archive, MAX_TAR),
        "snapshot_metadata": metadata, "map": file_identity(map_path, 128 * 1024**2),
        "llvm_ar": file_identity(ar),
        "captured_inputs": {str(p.relative_to(source)): v for p, v in sorted(records.items())},
        "mapped_member_bytes": members,
        "source_to_binary_provenance_verified": False,
        "full_archive_member_closure_verified": False,
        "final_binary_vex_verified": False, "release_approved": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "map", "source", "build", "ar", "graph", "crt", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    report = collect(args.archive, args.map, args.source, args.build, args.ar, args.graph, args.crt)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, sort_keys=True, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
