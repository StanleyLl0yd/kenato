"""One-time, data-only evidence for the remaining exact AndroidX source archives."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys
import zipfile

MAX_ARCHIVE = 8 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_ENTRY = 1024 * 1024
MAX_ENTRIES = 10000


def inspect(path):
    if not 0 < path.stat().st_size <= MAX_ARCHIVE:
        raise ValueError("source archive size")
    with path.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    copyrights, license_entries = set(), []
    sources = apache = total = 0
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ENTRIES or len({e.filename for e in entries}) != len(entries):
            raise ValueError("ambiguous or oversized source directory")
        for entry in entries:
            if entry.is_dir():
                continue
            name = PurePosixPath(entry.filename)
            if name.is_absolute() or ".." in name.parts:
                raise ValueError("unsafe source path")
            source = name.suffix.lower() in (".java", ".kt", ".kts", ".cpp", ".c", ".h", ".hpp", ".xml", ".aidl")
            notice = name.name.lower().startswith(("license", "licence", "notice", "copyright", "copying"))
            if not (source or notice):
                continue
            if entry.file_size > MAX_ENTRY or total + entry.file_size > MAX_TOTAL:
                raise ValueError("source entry or aggregate size")
            with archive.open(entry) as stream:
                data = stream.read(MAX_ENTRY + 1)
            if len(data) != entry.file_size:
                raise ValueError("source entry length")
            total += len(data)
            if notice:
                license_entries.append({"path": entry.filename, "sha256": hashlib.sha256(data).hexdigest(),
                                        "bytes": len(data)})
            if source:
                sources += 1
                header = data[:8192].decode("utf-8", errors="replace")
                apache += "Apache License" in header and (
                    "Version 2.0" in header or "apache.org/licenses/LICENSE-2.0" in header)
                for line in header.splitlines():
                    if "copyright" in line.lower() and "copyright owner" not in line.lower():
                        clean = line.strip().strip("/*#<!>- ").strip()
                        if clean:
                            if len(clean) > 256:
                                raise ValueError("copyright line exceeds evidence bound")
                            copyrights.add(clean)
            if len(copyrights) > 100 or len(license_entries) > 100:
                raise ValueError("notice evidence exceeds bound")
    return {"sha256": digest, "bytes": path.stat().st_size, "source_files": sources,
            "apache_header_files": apache, "copyright_lines": sorted(copyrights),
            "notice_entries": sorted(license_entries, key=lambda x: x["path"])}


if __name__ == "__main__":
    label, path = sys.argv[1:]
    try:
        result = inspect(Path(path))
        print(json.dumps({"artifact": label, **result}, ensure_ascii=True, sort_keys=True))
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as error:
        print(json.dumps({"artifact": label, "status": "OPEN: source inspection failed",
                          "error": type(error).__name__}))
