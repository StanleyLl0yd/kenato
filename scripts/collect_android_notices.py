"""Collect embedded license texts from selected Android runtime archives."""
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import sys
import zipfile

from collect_native_notices import MAX_BUNDLE

MAX_ARCHIVE = 128 * 1024 * 1024
MAX_NESTED = 64 * 1024 * 1024
MAX_TEXT = 1024 * 1024
MAX_ENTRIES = 100000
SOURCE_NOTICE_ROOT = Path(__file__).resolve().with_name("third_party_notices")
SOURCE_NOTICES = {
    "com.google.zxing:core:3.5.4": (
        "71de5d89341b5fcf5dd89da7f44e84d825d0e084cdf3ec77c9abe26b0f0ceb13",
        "https://github.com/zxing/zxing/tree/f651b0a0375676e47144f73397dddff8868b0e4c",
        ("zxing-3.5.4/LICENSE", "zxing-3.5.4/NOTICE"),
    ),
    "com.google.guava:listenablefuture:1.0": (
        "e4ad7607e5c0477c6f890ef26a49cb8d1bb4dffb650bab4502afee64644e3069",
        "https://github.com/google/guava/tree/a35bfd9ea855539354b783ee74839e384f7af98a/futures/listenablefuture1",
        ("listenablefuture-1.0/COPYING", "listenablefuture-1.0/COPYRIGHT"),
    ),
}


def safe_label(value):
    if not value or len(value) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Invalid archive or notice label")
    return value


def license_name(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        return False
    if len(path.parts) > 1 and path.parts[0].lower() != "meta-inf":
        return False
    leaf = path.name.lower()
    if path.suffix.lower() not in ("", ".txt", ".md", ".html", ".htm", ".license", ".rst"):
        return False
    return leaf.startswith(("license", "licence", "notice", "copying", "copyright", "unlicense",
                            "third-party", "third_party", "thirdparty")) or (
        len(path.parts) > 2 and path.parts[1].lower() in ("licenses", "notices")
    )


def bounded_read(archive, item, limit):
    if not 0 < item.file_size <= limit:
        raise ValueError("Empty or oversized archive entry")
    with archive.open(item) as source:
        data = source.read(limit + 1)
    if len(data) != item.file_size:
        raise ValueError("Archive entry length mismatch")
    return data


def embedded(archive, aar=False):
    entries = archive.infolist()
    if len(entries) > MAX_ENTRIES or len({e.filename for e in entries}) != len(entries):
        raise ValueError("Oversized or ambiguous archive directory")
    for item in sorted(entries, key=lambda e: e.filename):
        name = item.filename
        if item.is_dir():
            continue
        if license_name(name):
            data = bounded_read(archive, item, MAX_TEXT)
            data.decode("utf-8")
            yield safe_label(name), data
        elif aar and (name == "classes.jar" or
                      (name.startswith("libs/") and name.endswith(".jar") and name.count("/") == 1)):
            data = bounded_read(archive, item, MAX_NESTED)
            with zipfile.ZipFile(io.BytesIO(data)) as nested:
                for inner, text in embedded(nested):
                    yield safe_label(name + "!" + inner), text


def archive_digest(path):
    if not path.is_file() or not 0 < path.stat().st_size <= MAX_ARCHIVE:
        raise ValueError("Missing or oversized runtime artifact")
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def source_notices(label, digest):
    record = SOURCE_NOTICES.get(label)
    if record is None:
        return
    expected, source, paths = record
    if digest != expected:
        raise ValueError(f"Source notice artifact digest mismatch: {label}")
    for relative in paths:
        path = (SOURCE_NOTICE_ROOT / relative).resolve()
        if not path.is_relative_to(SOURCE_NOTICE_ROOT.resolve()) or not path.is_file():
            raise ValueError("Missing or unsafe source notice")
        if not 0 < path.stat().st_size <= MAX_TEXT:
            raise ValueError("Empty or oversized source notice")
        data = path.read_bytes()
        data.decode("utf-8")
        yield safe_label(relative), source, data


def collect(artifacts, report=None):
    output = bytearray(b"Kenato Android runtime artifact notices\n"
                       b"Embedded text from selected AAR/JAR inputs before shrinking and packaging.\n"
                       b"Missing embedded text does not establish missing or satisfied legal obligations.\n"
                       b"Review POM declarations, upstream licenses, nested/native obligations separately.\n")
    seen = {}
    for label, path in sorted(artifacts, key=lambda pair: (pair[0], pair[1].name)):
        label, name = safe_label(label), safe_label(path.name)
        key = (label, name)
        if path.suffix.lower() not in (".jar", ".aar"):
            raise ValueError(f"Unexpected runtime artifact type: {label} | {name}")
        digest = archive_digest(path)
        if key in seen:
            if seen[key] != digest:
                raise ValueError(f"Conflicting runtime artifact bytes: {label} | {name}")
            continue
        seen[key] = digest
        output.extend(f"\n=== {label} | {name} | SHA256 {digest} ===\n".encode())
        count = 0
        with zipfile.ZipFile(path) as archive:
            for entry, data in embedded(archive, aar=path.suffix.lower() == ".aar"):
                count += 1
                output.extend(f"\n--- {entry} SHA256 {hashlib.sha256(data).hexdigest()} ---\n".encode())
                output.extend(data)
                output.extend(b"\n")
                if len(output) > MAX_BUNDLE:
                    raise ValueError("Android notice bundle exceeds limit")
        supplemental = 0
        for relative, source, data in source_notices(label, digest):
            supplemental += 1
            output.extend(f"\n--- Upstream {relative} | {source} | SHA256 {hashlib.sha256(data).hexdigest()} ---\n".encode())
            output.extend(data)
            output.extend(b"\n")
            if len(output) > MAX_BUNDLE:
                raise ValueError("Android notice bundle exceeds limit")
        if report is not None:
            report.append({"artifact": label, "filename": name, "sha256": digest,
                           "embedded": count, "supplemental": supplemental})
        if not count and not supplemental:
            output.extend(b"OPEN: no embedded license text detected\n")
        elif not count:
            output.extend(b"No embedded license text detected; upstream notices supplied.\n")
        if len(output) > MAX_BUNDLE:
            raise ValueError("Android notice bundle exceeds limit")
    if not seen:
        raise ValueError("Missing Android runtime artifacts")
    return bytes(output)


def main():
    destination, *pairs = sys.argv[1:]
    if len(pairs) % 2:
        raise ValueError("Expected artifact label/path pairs")
    report = []
    data = collect([(pairs[i], Path(pairs[i + 1])) for i in range(0, len(pairs), 2)], report)
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    print(f"Android runtime artifacts: {len(report)}; without detected embedded texts: "
          f"{sum(record['embedded'] == 0 for record in report)}; "
          f"identical repeated inputs: {len(pairs) // 2 - len(report)}")
    for record in report:
        print(json.dumps(record, sort_keys=True))
    print(f"Android notices: {len(data)} bytes; SHA256 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
