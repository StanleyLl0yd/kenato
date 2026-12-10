#!/usr/bin/env python3
"""Append verified runtime/toolchain notices without changing native or Java members."""
import hashlib
from pathlib import Path
import zipfile

from package_upstream_webrtc_notice import bounded, canonical_zip, inventory, NOTICE

NDK_NOTICES = (
    ("Android NDK r30 runtime NOTICE", "NOTICE", 493924,
     "a3c12eee897f63991da71464b690433a15d0d74a508ce0e275436279bdcaff58"),
    ("Android NDK r30 LLVM prebuilt NOTICE", "prebuilt-NOTICE", 130424,
     "f96f763beb66a7ba7a667647fc64c0226ace875e590c831fdd9579ec1c1d91e1"),
)
CRT_HASHES = (
    "30e30317d994ba92e2efc8ac878b88d36babdb87dcf981b5bdc478fde451a92b  crtbegin_so.o\n"
    "bd8ca7451afaaffa734ffc1dfca13c88cf9630d862d8051187c1343d28592d4e  crtend_so.o\n"
)
FINAL_NOTICE = (860623, "1d9be1e72776588ffbb5d78521f04a45c043a36c39083acf1e561450cc3e0c40")
FINAL_AAR_SIZE = 15436182


def identity(data):
    return len(data), hashlib.sha256(data).hexdigest()


def append_ndk(base, directory):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Invalid official NDK evidence directory")
    result = base
    for label, name, size, digest in NDK_NOTICES:
        data = bounded(directory / name, size)
        if identity(data) != (size, digest):
            raise ValueError(f"Exact NDK notice mismatch: {name}")
        if not data.decode("utf-8", "strict").strip() or b"\0" in data:
            raise ValueError("Invalid NDK notice text")
        result += b"\n\n=== " + label.encode("ascii") + b" ===\n" + data
    if identity(result) != FINAL_NOTICE:
        raise ValueError("Exact final NOTICE mismatch")
    return result


def finalize(aar, output, directory, crt_evidence):
    # The caller has already checked the complete baseline AAR hash and members.
    if bounded(crt_evidence, 1024) != CRT_HASHES.encode("ascii"):
        raise ValueError("Actual linked NDK CRT hashes changed")
    raw = bounded(aar, 64 * 1024 * 1024)
    original = inventory(raw)
    with zipfile.ZipFile(aar) as archive:
        members = {name: archive.read(name) for name in original}
    members[NOTICE] = append_ndk(members[NOTICE], directory)
    derived = canonical_zip(members)
    expected = {**original, NOTICE: {"bytes": FINAL_NOTICE[0], "sha256": FINAL_NOTICE[1]}}
    if len(derived) != FINAL_AAR_SIZE or inventory(derived) != expected:
        raise ValueError("Final AAR inventory or size changed")
    with output.open("xb") as stream:
        stream.write(derived)
    return (*identity(derived), *FINAL_NOTICE)
