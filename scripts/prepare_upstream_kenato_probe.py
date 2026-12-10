#!/usr/bin/env python3
"""Bind a disposable #217 compile probe to the exact upstream SDK members."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

MEMBERS = {
    "AndroidManifest.xml": (629, "940cc91a97635746cff2dd05bdeadab7a3f96a1860c5a46bb5c8f4fd37c220a3"),
    "classes.jar": (1288130, "7c8d94eb50015f881fd99126d7c3e6c29486a0c14c4061ee009de372ecbeae52"),
    "jni/arm64-v8a/libjingle_peerconnection_so.so": (13286296, "fb630b08fc2b445ea6cba098040054abc9a6fb851dc0ad2a4557eb591dc809b8"),
    "META-INF/NOTICE": (213413, "e06a0c83c36cb759e9b7fe5c7ed05770d998d540077970ec271ab733306b251e"),
}
ORIGINAL_AAR_SHA = "64745b4a6b98dd0e57bfc3ea56f15f152a4b2328fbfb0309fdff3b4e6db4fbc5"
ORIGINAL_NOTICE_SHA = "5a1e540270fef7b87844cc78d198025f9943f1d46bb5f356cd79cf158a7c0ef1"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_aar(path):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 64 * 1024 * 1024:
        raise ValueError("Invalid probe AAR")
    raw = path.read_bytes()
    with zipfile.ZipFile(path) as archive:
        if archive.namelist() != sorted(MEMBERS):
            raise ValueError("Unexpected canonical AAR members")
        for name, (size, digest) in MEMBERS.items():
            entry = archive.getinfo(name)
            if (entry.file_size != size or entry.compress_type != zipfile.ZIP_STORED
                    or entry.date_time != (1980, 1, 1, 0, 0, 0)
                    or sha(archive.read(entry)) != digest):
                raise ValueError(f"Exact AAR member mismatch: {name}")
    return len(raw), sha(raw)


def patch_gradle(text, size, digest):
    replacements = (
        (ORIGINAL_AAR_SHA, digest),
        ("val m160ExpectedSize = 14972622L", f"val m160ExpectedSize = {size}L"),
        ("entries.single().size == 202764L", "entries.single().size == 213413L"),
        ("it.readNBytes(202765)", "it.readNBytes(213414)"),
        ("check(notice.size == 202764)", "check(notice.size == 213413)"),
        (ORIGINAL_NOTICE_SHA, MEMBERS["META-INF/NOTICE"][1]),
    )
    for old, new in replacements:
        if text.count(old) != 1:
            raise ValueError("Unexpected exact candidate build input")
        text = text.replace(old, new)
    for marker in ('check(!m160Enabled || !hasAnyReleaseSigning)',
                   'applicationIdSuffix = ".m160voice"',
                   'if (m160Enabled) variant.enable = variant.buildType == "m160Voice"'):
        if text.count(marker) != 1:
            raise ValueError("Candidate isolation marker missing")
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aar", type=Path)
    parser.add_argument("gradle", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    size, digest = read_aar(args.aar)
    if args.gradle.is_symlink() or not args.gradle.is_file() or args.gradle.stat().st_size > 65536:
        raise ValueError("Invalid disposable build script")
    original = args.gradle.read_bytes()
    updated = patch_gradle(original.decode("utf-8", "strict"), size, digest).encode()
    args.gradle.write_bytes(updated)
    report = {
        "scope": "DISPOSABLE_COMPILE_ONLY_NOT_ADMISSION",
        "source_commit": "83d5ef5e690dc8eeb7296d1403e4c6cbc371e03e",
        "aar": {"bytes": size, "sha256": digest},
        "gradle_before_sha256": sha(original), "gradle_after_sha256": sha(updated),
        "native_execution": False, "release_approved": False,
    }
    with args.report.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
