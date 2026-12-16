#!/usr/bin/env python3
"""Verify the exact controlled SDK and isolated compile-only APK, not native admission."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import zipfile

AAR = (15463471, "f0d73775635533d55644e2ff9d5d21162f2d61f18717756a6ab5436339c0235e")
MEMBERS = {
    "AndroidManifest.xml": (629, "940cc91a97635746cff2dd05bdeadab7a3f96a1860c5a46bb5c8f4fd37c220a3"),
    "classes.jar": (1288130, "7c8d94eb50015f881fd99126d7c3e6c29486a0c14c4061ee009de372ecbeae52"),
    "jni/arm64-v8a/libjingle_peerconnection_so.so": (13286296, "fb630b08fc2b445ea6cba098040054abc9a6fb851dc0ad2a4557eb591dc809b8"),
    "META-INF/NOTICE": (887912, "dc2be4d1c5a6c2051cd0857fc8f01cd7cc261b011132e8802fe48950c349e8e1"),
}
PACKAGE = "com.sl.kenato.m160voice"
BASE_PACKAGE = "com.sl.kenato"
COMMON = {"lib/arm64-v8a/libkenato_session_jni.so", "lib/arm64-v8a/libandroidx.graphics.path.so"}
NATIVE = "lib/arm64-v8a/libjingle_peerconnection_so.so"
NOTICE = "assets/kenato/licenses/m160/NOTICE.txt"
ACKNOWLEDGMENTS = "assets/kenato/licenses/m160/ACKNOWLEDGMENTS.txt"
ACK_TEXT = b"This software is based in part on the work of the Independent JPEG Group.\n"
MAX_APK = 128 * 1024 * 1024
MAX_ENTRY = 64 * 1024 * 1024


def identity(stream, limit):
    total, digest = 0, hashlib.sha256()
    while chunk := stream.read(65536):
        total += len(chunk)
        if total > limit:
            raise ValueError("Artifact exceeds reviewed size limit")
        digest.update(chunk)
    return total, digest.hexdigest()


def file_identity(path, limit):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= limit:
        raise ValueError("Missing, linked or oversized artifact")
    with path.open("rb") as stream:
        return identity(stream, limit)


def checked_names(archive):
    names = archive.namelist()
    if len(names) != len(set(names)):
        raise ValueError("Duplicate package entry")
    for name in names:
        if "\\" in name or any(part in {"", ".", ".."} for part in name.rstrip("/").split("/")):
            raise ValueError("Noncanonical package entry")
    return set(names)


def entry_identity(archive, name, limit=MAX_ENTRY):
    entry = archive.getinfo(name)
    if not 0 < entry.file_size <= limit:
        raise ValueError(f"Invalid artifact entry size: {name}")
    with archive.open(entry) as stream:
        result = identity(stream, limit)
    if result[0] != entry.file_size:
        raise ValueError(f"Artifact entry size mismatch: {name}")
    return result


def verify_aar(path):
    if file_identity(path, AAR[0]) != AAR:
        raise ValueError("Controlled AAR digest or size mismatch")
    with zipfile.ZipFile(path) as archive:
        if checked_names(archive) != set(MEMBERS):
            raise ValueError("Unexpected controlled AAR members")
        for name, expected in MEMBERS.items():
            if entry_identity(archive, name, expected[0]) != expected:
                raise ValueError(f"Controlled AAR member mismatch: {name}")
    return AAR


def verify_permissions(text, package, voice):
    lines = text.splitlines()
    if not lines or lines[0] != f"package: {package}":
        raise ValueError("Unexpected application ID")
    own = package + ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
    expected = {"android.permission.INTERNET", own}
    if voice:
        expected |= {"android.permission.RECORD_AUDIO", "android.permission.MODIFY_AUDIO_SETTINGS"}
    actual, definitions = [], []
    for line in lines[1:]:
        if match := re.fullmatch(r"uses-permission: name='([^']+)'", line):
            actual.append(match[1])
        elif match := re.fullmatch(r"permission: (\S+)", line):
            definitions.append(match[1])
        else:
            raise ValueError("Unexpected merged permission record")
    if len(actual) != len(expected) or set(actual) != expected or definitions != [own]:
        raise ValueError("Unexpected, duplicate or missing merged permission")


def verify_apks(aar, candidate, baseline, candidate_permissions, baseline_permissions):
    verify_aar(aar)
    verify_permissions(candidate_permissions, PACKAGE, True)
    verify_permissions(baseline_permissions, BASE_PACKAGE, False)
    file_identity(candidate, MAX_APK)
    file_identity(baseline, MAX_APK)
    with zipfile.ZipFile(candidate) as voice, zipfile.ZipFile(baseline) as text:
        voice_names = checked_names(voice)
        text_names = checked_names(text)
        if {n for n in voice_names if n.startswith("lib/") and n.endswith(".so")} != COMMON | {NATIVE}:
            raise ValueError("Unexpected candidate native library set")
        if any(n.endswith("/libjingle_peerconnection_so.so") or n.startswith("assets/kenato/licenses/m160/") for n in text_names):
            raise ValueError("M160 artifacts present in text-only package")
        for name in COMMON:
            if entry_identity(voice, name) != entry_identity(text, name):
                raise ValueError(f"Shared native library changed: {name}")
        if entry_identity(voice, NATIVE) != MEMBERS["jni/arm64-v8a/libjingle_peerconnection_so.so"]:
            raise ValueError("Packaged controlled ELF mismatch")
        if entry_identity(voice, NOTICE) != MEMBERS["META-INF/NOTICE"]:
            raise ValueError("Packaged controlled NOTICE mismatch")
        if entry_identity(voice, ACKNOWLEDGMENTS, len(ACK_TEXT)) != (len(ACK_TEXT), hashlib.sha256(ACK_TEXT).hexdigest()):
            raise ValueError("Product acknowledgment mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aar", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--aapt2", type=Path)
    args = parser.parse_args()
    package_inputs = (args.candidate, args.baseline, args.aapt2)
    if any(package_inputs) and not all(package_inputs):
        parser.error("--candidate, --baseline and --aapt2 must be supplied together")
    if all(package_inputs):
        permissions = [subprocess.run([str(args.aapt2), "dump", "permissions", str(path)],
                                     check=True, capture_output=True, text=True, timeout=30).stdout
                       for path in (args.candidate, args.baseline)]
        verify_apks(args.aar, args.candidate, args.baseline, *permissions)
        print("Exact controlled AAR and isolated APK payload/permission checks PASS; not admission.")
    else:
        verify_aar(args.aar)
        print("Exact controlled AAR input verified; not admission.")


if __name__ == "__main__":
    main()
