#!/usr/bin/env python3
"""Compare the official r30 archive with both exact linked upstream CRT inputs."""
import hashlib
import json
import stat
import sys
import zipfile
from pathlib import Path

SIZE = 738633529
ARCHIVE_SHA256 = "753611f410d002cfcd3f3dc2ef49aad532089d3180b436c060a90bf0fcb64df2"
ROOT = "android-ndk-r30/"
CRT = ROOT + "toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/aarch64-linux-android/23/"
PINS = {
    "crtbegin_so.o": "30e30317d994ba92e2efc8ac878b88d36babdb87dcf981b5bdc478fde451a92b",
    "crtend_so.o": "bd8ca7451afaaffa734ffc1dfca13c88cf9630d862d8051187c1343d28592d4e",
}
NOTICE_NAMES = ("NOTICE", "NOTICE.toolchain")
LIMIT = 4 * 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_member(archive, name):
    matches = [item for item in archive.infolist() if item.filename == name]
    if len(matches) != 1:
        raise ValueError(f"Missing or duplicate member: {name}")
    item = matches[0]
    mode = stat.S_IFMT(item.external_attr >> 16)
    if mode not in (0, stat.S_IFREG) or item.is_dir() or not 0 < item.file_size <= LIMIT:
        raise ValueError(f"Invalid member: {name}")
    data = archive.read(item)
    if len(data) != item.file_size:
        raise ValueError("Unexpected member length")
    return data


def inspect(path, output):
    if path.stat().st_size != SIZE:
        raise ValueError("Unexpected official archive size")
    with path.open("rb") as stream:
        archive_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    if archive_sha != ARCHIVE_SHA256:
        raise ValueError("Exact official archive SHA256 mismatch")
    report = {"scope": "CRT_SOURCE_NOTICE_MATCH_ONLY_NOT_ADMISSION",
              "archive_sha256": archive_sha, "archive_bytes": SIZE,
              "crt": {}, "notices": {}, "license_approved": False}
    with zipfile.ZipFile(path) as archive:
        for name, expected in PINS.items():
            data = read_member(archive, CRT + name)
            actual = digest(data)
            if actual != expected:
                raise ValueError(f"Linked CRT identity mismatch: {name}")
            report["crt"][name] = {"bytes": len(data), "sha256": actual}
        props = read_member(archive, ROOT + "source.properties")
        lines = [line.partition("=")[2].strip() for line in props.decode("utf-8").splitlines()
                 if line.partition("=")[0].strip() == "Pkg.Revision"]
        if lines != ["30.0.16248370"]:
            raise ValueError("Unexpected NDK revision")
        texts = {"source.properties": props}
        for name in NOTICE_NAMES:
            candidates = [ROOT + name,
                          ROOT + "toolchains/llvm/prebuilt/linux-x86_64/" + name]
            present = [candidate for candidate in candidates if candidate in archive.namelist()]
            if not present:
                raise ValueError(f"Missing official NDK notice: {name}")
            for candidate in present:
                key = name if candidate == ROOT + name else "prebuilt-" + name
                data = read_member(archive, candidate)
                if not data.decode("utf-8", "strict").strip() or b"\0" in data:
                    raise ValueError("Invalid notice text")
                texts[key] = data
                report["notices"][key] = {"member": candidate, "bytes": len(data),
                                           "sha256": digest(data)}
        for name, data in texts.items():
            with (output / name).open("xb") as stream:
                stream.write(data)
    (output / "ndk-crt-match.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    inspect(Path(sys.argv[1]), Path(sys.argv[2]))
