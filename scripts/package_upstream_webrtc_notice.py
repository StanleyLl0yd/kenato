#!/usr/bin/env python3
"""Create a local derived AAR with exact generated license bytes; no release approval."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import zipfile

AAR_LIMIT = 64 * 1024 * 1024
NOTICE_LIMIT = 1024 * 1024
NATIVE = "jni/arm64-v8a/libjingle_peerconnection_so.so"
NOTICE = "META-INF/NOTICE"


def bounded(path, limit):
    if not path.is_file() or path.is_symlink() or not 0 < path.stat().st_size <= limit:
        raise ValueError("Invalid local build input")
    data = path.read_bytes()
    if not 0 < len(data) <= limit:
        raise ValueError("Invalid input size")
    return data


def describe(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def inventory(data):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        names = {item.filename for item in entries}
        if len(entries) != len(names) or len(entries) > 32:
            raise ValueError("Duplicate or unexpected AAR inventory")
        if sum(item.file_size for item in entries) > 128 * 1024 * 1024:
            raise ValueError("Oversized expanded AAR")
        for item in entries:
            name = item.filename
            if (not name or name.startswith("/") or "\\" in name or
                    ".." in PurePosixPath(name).parts or item.flag_bits & 1):
                raise ValueError("Unsafe AAR entry")
            upper = name.upper()
            if upper.startswith("META-INF/") and (
                    upper.endswith((".SF", ".RSA", ".DSA", ".EC")) or upper.startswith("META-INF/SIG-")):
                raise ValueError("Refuse to modify a signed archive")
        if {name for name in names if name.endswith(".so")} != {NATIVE} or not {
                "classes.jar", "AndroidManifest.xml"}.issubset(names):
            raise ValueError("Unexpected Android SDK package")
        return {item.filename: describe(archive.read(item)) for item in entries}


def package(aar, notice, output):
    source = bounded(aar, AAR_LIMIT)
    license_bytes = bounded(notice, NOTICE_LIMIT)
    if not license_bytes.decode("utf-8", "strict").strip() or b"\x00" in license_bytes:
        raise ValueError("Invalid generated license text")
    original = inventory(source)
    if NOTICE in original:
        raise ValueError("Refuse to replace an existing NOTICE")
    buffer = io.BytesIO(source)
    with zipfile.ZipFile(buffer, "a") as archive:
        info = zipfile.ZipInfo(NOTICE, date_time=(1980, 1, 1, 0, 0, 0))
        info.create_system = 3
        info.external_attr = 0o100644 << 16
        archive.writestr(info, license_bytes, compress_type=zipfile.ZIP_STORED)
    derived = buffer.getvalue()
    if len(derived) > AAR_LIMIT or inventory(derived) != {**original, NOTICE: describe(license_bytes)}:
        raise ValueError("Derived archive changed original members")
    with output.open("xb") as stream:
        stream.write(derived)
    return {
        "scope": "LOCAL_DERIVED_AAR_NOT_APPROVED",
        "original_aar": describe(source), "derived_aar": describe(derived),
        "generated_notice": describe(license_bytes), "original_members": original,
        "native_and_java_members_unchanged": True,
        "license_approved": False, "cve_disposition_complete": False,
        "release_approved": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("aar", "notice", "output", "report"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    result = package(args.aar, args.notice, args.output)
    with args.report.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
