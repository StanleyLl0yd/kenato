#!/usr/bin/env python3
"""Check exact AAR members against the local upstream build. Never load JNI."""
import hashlib
import io
import json
from pathlib import Path
import sys
import zipfile

MEMBER = "jni/arm64-v8a/libjingle_peerconnection_so.so"
LIMIT = 64 * 1024 * 1024
REQUIRED_CLASSES = {
    "org/webrtc/PeerConnectionFactory.class",
    "org/webrtc/PeerConnection.class",
    "org/webrtc/AudioTrack.class",
    "org/webrtc/audio/JavaAudioDeviceModule.class",
    "org/webrtc/VideoTrack.class",
    "org/webrtc/VideoEncoderFactory.class",
    "org/webrtc/VideoDecoderFactory.class",
}

def bounded(path):
    if not path.is_file() or path.is_symlink() or path.stat().st_size > LIMIT:
        raise ValueError("Invalid local build output")
    data = path.read_bytes()
    if not data or len(data) > LIMIT:
        raise ValueError("Invalid local build output size")
    return data

def entry(archive, name):
    matches = [item for item in archive.infolist() if item.filename == name]
    if len(matches) != 1 or not 0 < matches[0].file_size <= LIMIT:
        raise ValueError("Invalid AAR member: " + name)
    data = archive.read(matches[0])
    if len(data) != matches[0].file_size:
        raise ValueError("Member size mismatch")
    return data

def describe(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

def inspect(aar, out):
    payload = bounded(aar)
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or len(names) > 32:
            raise ValueError("Duplicate or unexpected AAR inventory")
        if {n for n in names if n.endswith(".so")} != {MEMBER}:
            raise ValueError("Unexpected native ABI inventory")
        elf = entry(archive, MEMBER)
        jar = entry(archive, "classes.jar")
        manifest = entry(archive, "AndroidManifest.xml")
    if len(elf) < 64 or elf[:7] != b"\x7fELF\x02\x01\x01" or elf[16:20] != b"\x03\x00\xb7\x00":
        raise ValueError("Expected AArch64 ET_DYN ELF")
    if elf != bounded(out / "libjingle_peerconnection_so.so"):
        raise ValueError("AAR native bytes differ from build output")
    if jar != bounded(out / "lib.java/sdk/android/libwebrtc.jar"):
        raise ValueError("AAR Java bytes differ from build output")
    with zipfile.ZipFile(io.BytesIO(jar)) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or len(names) > 20000 or not REQUIRED_CLASSES.issubset(names):
            raise ValueError("Missing or duplicate required Java APIs")
    return {
        "aar": describe(payload), "elf": describe(elf), "jar": describe(jar),
        "manifest": describe(manifest), "required_api_classes": sorted(REQUIRED_CLASSES),
        "g722_byte_markers_NOT_removal_proof": {s: elf.count(s.encode()) for s in ("G722", "g722")},
        "native_execution": False, "license_approved": False,
        "cve_disposition_complete": False, "release_approved": False,
    }

if __name__ == "__main__":
    report = inspect(Path(sys.argv[1]), Path(sys.argv[2]))
    Path(sys.argv[3]).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
