#!/usr/bin/env python3
"""Create a local derived AAR with exact generated license bytes; no release approval."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import zipfile

import upstream_webrtc_supplemental_notices as supplements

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


def canonical_zip(members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", allowZip64=False) as archive:
        for name in sorted(members):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, members[name], compress_type=zipfile.ZIP_STORED)
    return buffer.getvalue()


def package(aar, notice, output, patents, patch_notice, patch_license, supplemental_texts):
    source = bounded(aar, AAR_LIMIT)
    texts = {
        "generated_notice": bounded(notice, NOTICE_LIMIT),
        "upstream_patents": bounded(patents, NOTICE_LIMIT),
        "packaging_patch_notice": bounded(patch_notice, NOTICE_LIMIT),
        "packaging_patch_license": bounded(patch_license, NOTICE_LIMIT),
    }
    for data in texts.values():
        if not data.decode("utf-8", "strict").strip() or b"\x00" in data:
            raise ValueError("Invalid license text")
    combined = texts["generated_notice"]
    for key in ("upstream_patents", "packaging_patch_notice", "packaging_patch_license"):
        combined += b"\n\n=== " + key.encode("ascii") + b" ===\n" + texts[key]
    combined = supplements.append(combined, supplemental_texts)
    if len(combined) > NOTICE_LIMIT:
        raise ValueError("Oversized combined NOTICE")
    original = inventory(source)
    # Exact member set observed in the admitted static-build scope. Do not
    # silently discard or normalize unknown archive entries.
    if set(original) != {"AndroidManifest.xml", "classes.jar", NATIVE}:
        raise ValueError("Unexpected original AAR member set")
    with zipfile.ZipFile(io.BytesIO(source)) as archive:
        members = {name: archive.read(name) for name in original}
    members[NOTICE] = combined
    # Store fixed, sorted member bytes without platform-dependent compression
    # or inherited timestamps/extra fields. Inner JAR and ELF are unchanged.
    derived = canonical_zip(members)
    if len(derived) > AAR_LIMIT or inventory(derived) != {**original, NOTICE: describe(combined)}:
        raise ValueError("Derived archive changed original members")
    with output.open("xb") as stream:
        stream.write(derived)
    return {
        "scope": "LOCAL_DERIVED_AAR_NOT_APPROVED",
        "original_aar": describe(source), "derived_aar": describe(derived),
        **{key: describe(data) for key, data in texts.items()},
        "supplemental_notices": {key: describe(data) for key, data in supplemental_texts.items()},
        "combined_notice": describe(combined), "original_members": original,
        "packaging_format": "SORTED_STORED_FIXED_METADATA_V1",
        "native_and_java_members_unchanged": True,
        "license_approved": False, "cve_disposition_complete": False,
        "release_approved": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("aar", "notice", "output", "report", "patents", "patch_notice", "patch_license"):
        parser.add_argument(name, type=Path)
    parser.add_argument("supplemental_directory", type=Path)
    args = parser.parse_args()
    result = package(args.aar, args.notice, args.output, args.patents,
                     args.patch_notice, args.patch_license,
                     supplements.load(args.supplemental_directory))
    with args.report.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
