"""Report tracked-file extraction evidence from existing CodeQL diagnostic results.

This is observation only. A successful security analysis does not prove complete
extraction, and missing evidence is never treated as successful extraction.
"""

import csv
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
from urllib.parse import unquote, urlsplit


DIAGNOSTICS = {
    "actions": "actions-queries/Diagnostics/SuccessfullyExtractedFiles.bqrs",
    "go": "go-queries/Diagnostics/SuccessfullyExtractedFiles.bqrs",
    "java-kotlin": "java-queries/Diagnostics/SuccessfullyExtractedFiles.bqrs",
    "rust": "rust-queries/queries/diagnostics/ExtractedFiles.bqrs",
}


def expected_paths(language, tracked):
    suffixes = {"go": {".go"}, "java-kotlin": {".java", ".kt"}, "rust": {".rs"}}
    if language == "actions":
        return {
            p for p in tracked
            if (p.startswith(".github/workflows/") and PurePosixPath(p).suffix in {".yml", ".yaml"})
            or PurePosixPath(p).name in {"action.yml", "action.yaml"}
        }
    return {p for p in tracked if PurePosixPath(p).suffix in suffixes[language]}


def extracted_paths(csv_text, root, expected):
    """Accept only diagnostic entity location URLs that resolve to tracked paths."""
    found = set()
    root = PurePosixPath(root)
    for row in csv.reader(io.StringIO(csv_text), strict=True):
        if not row:
            continue
        # All four upstream diagnostic queries select a file entity first.
        try:
            url = urlsplit(row[0])
            if url.scheme != "file" or url.netloc not in {"", "localhost"} or url.query:
                continue
            path = unquote(url.path, errors="strict")
            # CodeQL may append the four location coordinates to a file URL.
            candidates = (path, re.sub(r":\d+:\d+:\d+:\d+$", "", path))
            for candidate in candidates:
                relative = PurePosixPath(candidate).relative_to(root).as_posix()
                if relative in expected:
                    found.add(relative)
                    break
        except (ValueError, UnicodeError):
            continue
    return found


def main():
    language = os.environ["CODEQL_MATRIX_LANGUAGE"]
    root = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode("utf-8").split("\0")
    expected = expected_paths(language, tracked)
    try:
        databases = json.loads(os.environ["CODEQL_DATABASES"])
        if not isinstance(databases, dict) or len(databases) != 1:
            raise ValueError("Expected one CodeQL database")
        database = Path(next(iter(databases.values())))
        if not database.is_absolute():
            raise ValueError("Expected absolute CodeQL database path")
        bqrs = database / "results" / "codeql" / DIAGNOSTICS[language]
        if not bqrs.is_file():
            raise ValueError("Extraction diagnostic result unavailable")
        cli = os.environ["CODEQL_CLI"]
        if not Path(cli).is_absolute():
            raise ValueError("Expected absolute CodeQL executable path")
        output = subprocess.check_output(
            [cli, "bqrs", "decode", "--format=csv", "--no-titles", "--entities=url",
             "--result-set=#select", "--", str(bqrs)],
            timeout=60, text=True, encoding="utf-8", stderr=subprocess.DEVNULL,
        )
        found = extracted_paths(output, root, expected)
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError, csv.Error):
        print(f"CodeQL extraction evidence OPEN ({language}): diagnostic could not be decoded")
        return
    print(f"CodeQL extraction evidence ({language}): {len(found)}/{len(expected)} tracked files")
    for path in sorted(expected):
        print(f"{'EXTRACTED' if path in found else 'NOT CONFIRMED'} {json.dumps(path)}")
    print("CodeQL extraction evidence " + ("COMPLETE" if expected and found == expected else "OPEN"))


if __name__ == "__main__":
    main()
