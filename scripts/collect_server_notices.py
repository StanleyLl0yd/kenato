"""Collect license texts for the actual Go server binary dependency closure."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

from report_dependency_licenses import json_stream, license_files


def go(*args):
    return subprocess.check_output(["go", *args], text=True, encoding="utf-8")


def binary_modules(info):
    modules = set()
    for line in info.splitlines():
        fields = line.strip().split("\t")
        if fields[0] == "=>":
            raise ValueError("Replaced modules are not supported")
        if fields[0] == "dep":
            if len(fields) != 4 or not fields[3].startswith("h1:"):
                raise ValueError("Invalid binary module record")
            key = (fields[1], fields[2])
            if key in modules:
                raise ValueError("Duplicate binary module record")
            modules.add(key)
    if not modules:
        raise ValueError("Missing binary module records")
    return modules


def collect(packages, goroot, expected):
    goroot = goroot.resolve()
    roots = {"Go standard library": goroot}
    directories = {"Go standard library": {goroot}}
    modules = set()
    for package in packages:
        module = package.get("Module")
        if module and module.get("Main"):
            continue
        if module:
            if module.get("Replace"):
                raise ValueError("Replaced modules are not supported")
            key = (module["Path"], module["Version"])
            modules.add(key)
            name = "@".join(key)
            root = Path(module["Dir"]).resolve()
        else:
            name, root = "Go standard library", goroot
        if name in roots and roots[name] != root:
            raise ValueError("Inconsistent module root")
        roots[name] = root
        directory = Path(package["Dir"]).resolve()
        if not directory.is_relative_to(root):
            raise ValueError("Package outside its module root")
        directories.setdefault(name, {root}).update(
            p for p in (directory, *directory.parents) if p.is_relative_to(root)
        )
    if modules != expected:
        raise ValueError("Package closure differs from binary module metadata")
    output = bytearray(b"Kenato server third-party license texts\n"
                       b"Collected from the exact selected Go package closure.\n"
                       b"Separate review of nested and referenced obligations remains required.\n")
    for name in sorted(roots):
        root = roots[name]
        if not license_files(root):
            raise ValueError(f"No root license files: {name}")
        for directory in sorted(directories[name]):
            files = license_files(directory)
            patents = directory / "PATENTS"
            if patents.is_file() and patents.resolve().is_relative_to(root):
                files.append({"file": "PATENTS"})
            for item in sorted(files, key=lambda x: x["file"]):
                path = directory / item["file"]
                if not path.resolve().is_relative_to(root) or path.stat().st_size > 1024 * 1024:
                    raise ValueError("Unsafe or oversized license file")
                data = path.read_bytes()
                if not data:
                    raise ValueError("Empty license file")
                digest = hashlib.sha256(data).hexdigest()
                output.extend(f"\n--- {name}/{path.relative_to(root)} SHA256 {digest} ---\n".encode())
                output.extend(data)
                output.extend(b"\n")
                if len(output) > 16 * 1024 * 1024:
                    raise ValueError("License bundle exceeds limit")
    return bytes(output)


def main():
    binary, destination = map(Path, sys.argv[1:])
    info = go("version", "-m", str(binary))
    for key in ("GOOS", "GOARCH", "CGO_ENABLED"):
        value = os.environ[key]
        if f"\tbuild\t{key}={value}" not in info.splitlines():
            raise ValueError(f"Binary build setting mismatch: {key}")
    packages = json_stream(go("list", "-deps", "-json", "./cmd/kenato-server"))
    data = collect(packages, Path(go("env", "GOROOT").strip()), binary_modules(info))
    destination.write_bytes(data)
    print(f"Server license bundle: {len(data)} bytes; SHA256 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
