"""Package available license texts from the locked JNI dependency inventory."""
import hashlib
import json
from pathlib import Path
import sys

from report_dependency_licenses import license_files

MAX_BUNDLE = 4 * 1024 * 1024


def collect(metadata, lock):
    output = bytearray(b"Kenato native Rust third-party notices\n"
                       b"Conservative locked dependency inventory, including build-only and other-target packages.\n"
                       b"Missing texts, nested obligations, Rust standard library, NDK and other Android "
                       b"dependencies require separate review.\n")
    output.extend(f"Cargo.lock SHA256 {hashlib.sha256(lock).hexdigest()}\n".encode())
    seen = set()
    for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        source = package.get("source")
        if source is None:
            continue
        if not source.startswith("registry+"):
            raise ValueError("Unexpected non-registry dependency")
        name = f'{package["name"]}@{package["version"]}'
        if name in seen:
            raise ValueError("Duplicate dependency identity")
        seen.add(name)
        root = Path(package["manifest_path"]).resolve().parent
        if not root.is_dir():
            raise ValueError("Missing dependency directory")
        declared = package.get("license_file")
        if declared:
            path = (root / declared).resolve()
            if not path.is_relative_to(root) or not path.is_file():
                raise ValueError("Invalid declared license file")
        files = license_files(root, declared)
        output.extend(f'\n=== {name} | {package.get("license") or "OPEN: no declaration"} ===\n'.encode())
        if not files:
            output.extend(b"OPEN: no license text found in package root\n")
        for item in files:
            path = root / item["file"]
            if "sha256" not in item or not path.resolve().is_relative_to(root):
                raise ValueError("Unsafe or oversized license file")
            data = path.read_bytes()
            if not data or hashlib.sha256(data).hexdigest() != item["sha256"]:
                raise ValueError("Missing or changed license text")
            data.decode("utf-8")
            output.extend(f'\n--- {item["file"]} SHA256 {item["sha256"]} ---\n'.encode())
            output.extend(data)
            output.extend(b"\n")
            if len(output) > MAX_BUNDLE:
                raise ValueError("Native notice bundle exceeds limit")
    if not seen or len(output) > MAX_BUNDLE:
        raise ValueError("Missing or oversized native dependency inventory")
    return bytes(output)


def main():
    lock, destination = map(Path, sys.argv[1:])
    data = collect(json.load(sys.stdin), lock.read_bytes())
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    print(f"Native Rust notices: {len(data)} bytes; SHA256 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
