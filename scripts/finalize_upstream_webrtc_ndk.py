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
NDK_FINAL_NOTICE = (860623, "1d9be1e72776588ffbb5d78521f04a45c043a36c39083acf1e561450cc3e0c40")
RUST_NOTICE_DIR = Path(__file__).resolve().parents[1] / "docs/development/research"
RUST_NOTICES = (
    ("rustc-demangle 0.1.28 (MIT OR Apache-2.0) LICENSE-MIT",
     "rustc-demangle-0.1.28.LICENSE-MIT", 1057,
     "378f5840b258e2779c39418f3f2d7b2ba96f1c7917dd6be0713f88305dbda397"),
    ("rustc-demangle 0.1.28 (MIT OR Apache-2.0) LICENSE-APACHE",
     "rustc-demangle-0.1.28.LICENSE-APACHE", 10847,
     "a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2"),
    ("Rust standard library 27724023 LICENSE-MIT",
     "rust-27724023.LICENSE-MIT", 1068,
     "b71bd43a069ca0641a9ecfe585ca7b3c53b5cc1608f8b68321168698e28b5ea1"),
    ("Rust standard library 27724023 LICENSE-APACHE",
     "rust-27724023.LICENSE-APACHE", 9723,
     "62c7a1e35f56406896d7aa7ca52d0cc0d272ac022b5d2796e7d6905db8a3636a"),
    ("Rust standard library 27724023 COPYRIGHT",
     "rust-27724023.COPYRIGHT", 1571,
     "172020dbfd5b53a226dfde77616190a48dcff519b0bc0e6deb91a8450782c4af"),
    ("Rust standard library 27724023 Unicode-3.0",
     "rust-27724023.Unicode-3.0.txt", 1995,
     "f5062c9a188d81dfe66b56db4182dcf9e4b17c0d9b0d311a8e20b3a1b075c443"),
    ("Rust standard library 27724023 additional attribution",
     "rust-27724023.LIBRARY-ATTRIBUTION", 620,
     "419d6a80f6aa696d9f7aa03c0f085e31789f83a2ff3dac2f0d38614bc7773515"),
)
FINAL_NOTICE = (887912, "dc2be4d1c5a6c2051cd0857fc8f01cd7cc261b011132e8802fe48950c349e8e1")
FINAL_AAR_SIZE = 15463471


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
    if identity(result) != NDK_FINAL_NOTICE:
        raise ValueError("Exact NDK NOTICE mismatch")
    return result


def append_rust(base):
    result = base
    for label, name, size, digest in RUST_NOTICES:
        data = bounded(RUST_NOTICE_DIR / name, size)
        if identity(data) != (size, digest):
            raise ValueError(f"Exact Rust notice mismatch: {name}")
        if not data.decode("utf-8", "strict").strip() or b"\0" in data:
            raise ValueError("Invalid Rust notice text")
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
    members[NOTICE] = append_rust(append_ndk(members[NOTICE], directory))
    derived = canonical_zip(members)
    expected = {**original, NOTICE: {"bytes": FINAL_NOTICE[0], "sha256": FINAL_NOTICE[1]}}
    if len(derived) != FINAL_AAR_SIZE or inventory(derived) != expected:
        raise ValueError("Final AAR inventory or size changed")
    with output.open("xb") as stream:
        stream.write(derived)
    return (*identity(derived), *FINAL_NOTICE)
