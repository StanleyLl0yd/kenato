#!/usr/bin/env python3
"""Bind a disposable #217 compile probe to the exact upstream SDK members."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

import upstream_webrtc_supplemental_notices as supplements
import finalize_upstream_webrtc_ndk as ndk

MEMBERS = {
    "AndroidManifest.xml": (629, "940cc91a97635746cff2dd05bdeadab7a3f96a1860c5a46bb5c8f4fd37c220a3"),
    "classes.jar": (1288130, "7c8d94eb50015f881fd99126d7c3e6c29486a0c14c4061ee009de372ecbeae52"),
    "jni/arm64-v8a/libjingle_peerconnection_so.so": (13286296, "fb630b08fc2b445ea6cba098040054abc9a6fb851dc0ad2a4557eb591dc809b8"),
}
ORIGINAL_AAR_SHA = "64745b4a6b98dd0e57bfc3ea56f15f152a4b2328fbfb0309fdff3b4e6db4fbc5"
ORIGINAL_NOTICE_SHA = "5a1e540270fef7b87844cc78d198025f9943f1d46bb5f356cd79cf158a7c0ef1"


def sha(data):
    return hashlib.sha256(data).hexdigest()


EXPECTED_AAR = (14811746, "364d52f9f90035bd208734d15b23831a8cb9edb2b9447e5dd47fefe5ea41d1e5")
EXPECTED_NOTICE = (236187, "f97df70c4740062c1d53f3b3b944fe0e6aabf79fc7e2fb66df54be0a2799a658")
BASE_NOTICE_SIZE = 213413
BASE_NOTICE_SHA = "e06a0c83c36cb759e9b7fe5c7ed05770d998d540077970ec271ab733306b251e"


def read_aar(path, supplemental_texts):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 64 * 1024 * 1024:
        raise ValueError("Invalid probe AAR")
    raw = path.read_bytes()
    if (len(raw), sha(raw)) != EXPECTED_AAR:
        raise ValueError("Exact canonical AAR mismatch")
    with zipfile.ZipFile(path) as archive:
        if archive.namelist() != sorted([*MEMBERS, "META-INF/NOTICE"]):
            raise ValueError("Unexpected canonical AAR members")
        for name, (size, digest) in MEMBERS.items():
            entry = archive.getinfo(name)
            if (entry.file_size != size or entry.compress_type != zipfile.ZIP_STORED
                    or entry.date_time != (1980, 1, 1, 0, 0, 0)
                    or sha(archive.read(entry)) != digest):
                raise ValueError(f"Exact AAR member mismatch: {name}")
        entry = archive.getinfo("META-INF/NOTICE")
        if (not BASE_NOTICE_SIZE < entry.file_size <= 1024 * 1024
                or entry.compress_type != zipfile.ZIP_STORED
                or entry.date_time != (1980, 1, 1, 0, 0, 0)):
            raise ValueError("Unexpected combined NOTICE metadata")
        notice = archive.read(entry)
        base = notice[:BASE_NOTICE_SIZE]
        if ((len(notice), sha(notice)) != EXPECTED_NOTICE
                or sha(base) != BASE_NOTICE_SHA or notice != supplements.append(base, supplemental_texts)):
            raise ValueError("Exact combined NOTICE mismatch")
    return len(raw), sha(raw), len(notice), sha(notice)


def patch_gradle(text, size, digest, notice_size, notice_sha):
    replacements = (
        (ORIGINAL_AAR_SHA, digest),
        ("val m160ExpectedSize = 14972622L", f"val m160ExpectedSize = {size}L"),
        ("entries.single().size == 202764L", f"entries.single().size == {notice_size}L"),
        ("it.readNBytes(202765)", f"it.readNBytes({notice_size + 1})"),
        ("check(notice.size == 202764)", f"check(notice.size == {notice_size})"),
        (ORIGINAL_NOTICE_SHA, notice_sha),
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
    parser.add_argument("supplemental_directory", type=Path)
    parser.add_argument("ndk_directory", type=Path)
    parser.add_argument("crt_evidence", type=Path)
    parser.add_argument("final_aar", type=Path)
    args = parser.parse_args()
    base_size, base_digest, base_notice_size, base_notice_sha = read_aar(
        args.aar, supplements.load(args.supplemental_directory))
    size, digest, notice_size, notice_sha = ndk.finalize(
        args.aar, args.final_aar, args.ndk_directory, args.crt_evidence)
    if args.gradle.is_symlink() or not args.gradle.is_file() or args.gradle.stat().st_size > 65536:
        raise ValueError("Invalid disposable build script")
    original = args.gradle.read_bytes()
    updated = patch_gradle(original.decode("utf-8", "strict"), size, digest,
                           notice_size, notice_sha).encode()
    args.gradle.write_bytes(updated)
    report = {
        "scope": "DISPOSABLE_COMPILE_ONLY_NOT_ADMISSION",
        "source_commit": "2b236149318e877a72283660b40e1d1f13431f0f",
        "baseline_aar": {"bytes": base_size, "sha256": base_digest},
        "baseline_notice": {"bytes": base_notice_size, "sha256": base_notice_sha},
        "aar": {"bytes": size, "sha256": digest},
        "notice": {"bytes": notice_size, "sha256": notice_sha},
        "gradle_before_sha256": sha(original), "gradle_after_sha256": sha(updated),
        "native_execution": False, "release_approved": False,
    }
    with args.report.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
