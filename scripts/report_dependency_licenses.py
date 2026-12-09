"""Report actual dependency metadata; never infer legal clearance from declarations."""
import hashlib
import json
from pathlib import Path
import sys


def json_stream(text):
    decoder = json.JSONDecoder()
    pos = 0
    while (rest := text[pos:].lstrip()):
        pos = len(text) - len(rest)
        value, end = decoder.raw_decode(text, pos)
        yield value
        pos = end


def license_files(root, declared=None):
    if not root.is_dir():
        return []
    root = root.resolve()
    names = ("license", "licence", "copying", "notice", "copyright", "unlicense")
    files = {p for p in root.iterdir() if p.is_file() and p.name.lower().startswith(names)}
    if declared:
        path = (root / declared).resolve()
        if path.is_relative_to(root) and path.is_file():
            files.add(path)
    result = []
    for path in sorted(files):
        if not path.resolve().is_relative_to(root):
            continue
        if path.stat().st_size > 1024 * 1024:
            result.append({"file": str(path.relative_to(root)), "status": "OPEN: oversized"})
            continue
        data = path.read_bytes()
        header = [line.strip()[:160] for line in data.decode("utf-8", errors="replace").splitlines()
                  if line.strip()][:8]
        result.append({"file": str(path.relative_to(root)), "sha256": hashlib.sha256(data).hexdigest(),
                       "header": header})
    return result


def rust_records(metadata):
    for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        if package.get("source") is None:
            continue
        root = Path(package["manifest_path"]).parent
        yield {"name": package["name"], "version": package["version"],
               "source": package["source"], "declared": package.get("license"),
               "files": license_files(root, package.get("license_file"))}


def go_records(modules):
    for module in sorted(modules, key=lambda p: (p["Path"], p["Version"])):
        root = Path(module["Dir"]) if module.get("Dir") else None
        yield {"name": module["Path"], "version": module["Version"],
               "sum": module.get("Sum"), "error": module.get("Error"),
               "files": license_files(root) if root is not None else []}


def main():
    mode, = sys.argv[1:]
    if mode == "rust":
        records = list(rust_records(json.load(sys.stdin)))
    elif mode == "go":
        records = list(go_records(json_stream(sys.stdin.read())))
    else:
        raise ValueError("Unknown metadata mode")
    print(f"Dependency license inventory ({mode}): {len(records)} records")
    for record in records:
        print(json.dumps(record, sort_keys=True))
    print("License obligations, runtime membership, and redistribution acceptance remain OPEN")


if __name__ == "__main__":
    main()
