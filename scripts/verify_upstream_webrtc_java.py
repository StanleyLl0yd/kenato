#!/usr/bin/env python3
"""Static check for missing Java/JNI helper classes in an Android WebRTC AAR."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

LIMIT = 64 * 1024 * 1024
MISSING = re.compile(r"^\s+(\S+)\s+->\s+(\S+)\s+not found\s*$", re.M)
INTERNAL = ("org.webrtc.", "org.jni_zero.", "J.")


def inspect_jar(jar):
    with zipfile.ZipFile(jar) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or len(names) > 20000:
            raise ValueError("Invalid Java archive inventory")
        if sum(item.file_size for item in archive.infolist()) > 128 * 1024 * 1024:
            raise ValueError("Oversized expanded Java archive")
    # jdeps excludes same-package references by default; -filter:none is essential.
    result = subprocess.run(
        ["jdeps", "--multi-release", "base", "--missing-deps", "-filter:none", str(jar)],
        capture_output=True, text=True, timeout=120, check=True,
    )
    if len(result.stdout) > 4 * 1024 * 1024 or result.stderr.strip():
        raise ValueError("Unexpected jdeps output")
    missing = sorted(set(MISSING.findall(result.stdout)))
    for line in result.stdout.splitlines():
        if line.strip() and not (MISSING.fullmatch(line) or line == f"{jar.name} -> not found"):
            raise ValueError("Unrecognized jdeps output")
    return {
        "missing_internal": [list(pair) for pair in missing if pair[1].startswith(INTERNAL)],
        "missing_external": [list(pair) for pair in missing if not pair[1].startswith(INTERNAL)],
        "scope": "STATIC_CLASS_REFERENCES_ONLY_NOT_JNI_REGISTRATION_OR_RUNTIME_PROOF",
    }


def inspect_aar(path):
    if not path.is_file() or path.is_symlink() or not 0 < path.stat().st_size <= LIMIT:
        raise ValueError("Invalid AAR size or path")
    with tempfile.TemporaryDirectory(prefix="kenato-upstream-java-") as temp:
        jar = Path(temp) / "classes.jar"
        with zipfile.ZipFile(path) as archive:
            members = [item for item in archive.infolist() if item.filename == "classes.jar"]
            if len(members) != 1 or not 0 < members[0].file_size <= LIMIT:
                raise ValueError("Missing, duplicate or oversized classes.jar")
            data = archive.read(members[0])
            if len(data) != members[0].file_size:
                raise ValueError("Incorrect classes.jar size")
            jar.write_bytes(data)
        return inspect_jar(jar)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aar", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report = inspect_aar(args.aar)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if report["missing_internal"]:
        print("Missing WebRTC/JNI helper classes; AAR cannot be admitted.")
        return 1
    print("Static internal Java references resolved; JNI registration remains unverified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
