#!/usr/bin/env python3
"""Retain the five exact missing source notices from the pinned local SDK checkout."""
import argparse
import hashlib
from pathlib import Path
import subprocess

# Source roots and SHA-256 values independently matched to run 48396056049
# and prior license-root artifact 15724521185. No network lookup or fallback.
RECORDS = (
    ("dav1d-COPYING", "third_party/dav1d/libdav1d", "918e7a67461da56f9c7b5c20842ea1d81b613945",
     "COPYING", "dd92c3c2247c5651606fc23a5e2d6a1ebc5ace9a3e49cbde0e12f05ad1cb1ee5"),
    ("libaom-PATENTS", "third_party/libaom/source/libaom", "93f371ba7baebeb7086aed440996274e6dc020a6",
     "PATENTS", "661fb8e504744e95587b556b94a58343448300606a41bea8c7a9b97125696e61"),
    ("libjpeg-turbo-README.ijg", "third_party/libjpeg_turbo", "640f254ad0fa03f6b1f29f89b7dd9366f2f6e533",
     "README.ijg", "75815e3bf6484201a3c3d17a1bbf10f2e8e3237f84df10a2357ea896db2a81d6"),
    ("libvpx-PATENTS", "third_party/libvpx/source/libvpx", "0c7afa13cc76906a0895eb8661703373561b37c7",
     "PATENTS", "cc3273e0694ea5896145e0677699b53471b03ea43021ddc50e7923fbb9f5023c"),
    ("libyuv-PATENTS", "third_party/libyuv", "1e2e3a35993609da1d89ac170b907719d555f4b3",
     "PATENTS", "4da84211f947c6f9f7dd8fbce513e1522e01833407ae732b8c9a2bbb75fed495"),
)
LIMIT = 128 * 1024


def checked_text(path, expected):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= LIMIT:
        raise ValueError(f"Missing or invalid supplemental notice: {path.name}")
    data = path.read_bytes()
    if not 0 < len(data) <= LIMIT or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"Supplemental notice digest mismatch: {path.name}")
    if not data.decode("utf-8", "strict").strip() or b"\0" in data:
        raise ValueError("Invalid supplemental notice text")
    return data


def collect(source, destination):
    texts = {}
    root = source.resolve(strict=True)
    for name, mount, revision, filename, digest in RECORDS:
        repo = root / mount
        if not repo.resolve(strict=True).is_relative_to(root):
            raise ValueError("Unexpected notice checkout path")
        actual = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True,
            check=True, timeout=30,
        ).stdout.decode("ascii", "strict").strip()
        if actual != revision:
            raise ValueError(f"Unexpected notice source revision: {name}")
        texts[name] = checked_text(repo / filename, digest)
    destination.mkdir(mode=0o700)
    for name, data in texts.items():
        with (destination / name).open("xb") as stream:
            stream.write(data)


def load(directory):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Missing supplemental notice directory")
    if {p.name for p in directory.iterdir()} != {row[0] for row in RECORDS}:
        raise ValueError("Unexpected supplemental notice inventory")
    return {name: checked_text(directory / name, digest)
            for name, _, _, _, digest in RECORDS}


def append(base, texts):
    if set(texts) != {row[0] for row in RECORDS}:
        raise ValueError("Incomplete supplemental notice set")
    return base + b"".join(
        b"\n\n=== " + name.encode("ascii") + b" ===\n" + texts[name]
        for name, _, _, _, _ in RECORDS
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    collect(args.source, args.destination)
