"""Package available license texts from the locked JNI dependency inventory."""
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import sys
import tomllib

from report_dependency_licenses import license_files

MAX_BUNDLE = 4 * 1024 * 1024
SOURCE_NOTICE_ROOT = Path(__file__).resolve().with_name("third_party_notices")
SOURCE_NOTICES = {
    "matrix-pickle@0.2.3": (
        "b3d65d46b7379dd0afa4a42f9b2269821d31afdee0111b5e0d74e3bee03553a0",
        "https://github.com/matrix-org/matrix-pickle/tree/3eb007eae1ca87e3a3683c99a58fd19289abae52",
        "3eb007eae1ca87e3a3683c99a58fd19289abae52", "crates/matrix-pickle",
        ("matrix-pickle-0.2.3/LICENSE", "matrix-pickle-0.2.3/COPYRIGHT"),
    ),
    "matrix-pickle-derive@0.2.3": (
        "414b5e4c34009f2bc3fe35dd018f25755ca38858096574841c7332f99e2c7e77",
        "https://github.com/matrix-org/matrix-pickle/tree/3eb007eae1ca87e3a3683c99a58fd19289abae52",
        "3eb007eae1ca87e3a3683c99a58fd19289abae52", "crates/matrix-pickle-derive",
        ("matrix-pickle-0.2.3/LICENSE", "matrix-pickle-0.2.3/COPYRIGHT"),
    ),
    "jni-sys-macros@0.4.1": (
        "38c0b942f458fe50cdac086d2f946512305e5631e720728f2a61aabcd47a6264",
        "https://github.com/jni-rs/jni-sys/tree/64d77b7a5f119d7b55b4e2c169a4668067ff59e6",
        "64d77b7a5f119d7b55b4e2c169a4668067ff59e6", "jni-sys-macros",
        ("jni-sys-macros-0.4.1/LICENSE-APACHE", "jni-sys-macros-0.4.1/LICENSE-MIT"),
    ),
}


RUST_STD_REVISION = "ac68faa20c58cbccd01ee7208bf3b6e93a7d7f96"
RUST_LICENSE_BLOBS = {
    "Apache-2.0.txt": "137069b823873b8bcf42979bcf8e9371052d26a2",
    "BSD-2-Clause.txt": "5f662b354cd40cd5339d5aa05d74b15405138230",
    "CC-BY-SA-4.0.txt": "7d4f96c54aa155a17387e64501c50b6a0469932c",
    "GCC-exception-3.1.txt": "eecede4d0707e2b8ff69c24c5c0160f00ada80e9",
    "GPL-2.0-only.txt": "492485e09b411a53771ce08b50cfc4cb1bf4edde",
    "GPL-3.0-or-later.txt": "37b6b8e91b85e34ac07f77bb6d5d9f90626f8d60",
    "ISC.txt": "6f41c8c63b96e0460597a8dc1255d9c7a65482fa",
    "LLVM-exception.txt": "fa4b725a0ee50ef723ce5292865e54de7b0bfca4",
    "MIT.txt": "2071b23b0e08594ea6bc99ac71129ef992abf498",
    "NCSA.txt": "bb193323bf615d67c591d677636dfdcfba6ec7ff",
    "OFL-1.1.txt": "6fe84ee21ebe5d2b54dc63b53b4d5c404c083409",
    "Unicode-3.0.txt": "ee8e69b233293872fcb4d6d4930ec196b63626e7",
}


class NoticeText(HTMLParser):
    BLOCKS = {"title", "h1", "h2", "h3", "p", "li", "div", "pre", "summary", "br", "hr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in self.BLOCKS:
            self.parts.append("\n")
        if tag == "a":
            href = dict(attrs).get("href")
            if href and not href.startswith("#"):
                self.parts.append(f"[{href}] ")

    def handle_endtag(self, tag):
        if tag in self.BLOCKS:
            self.parts.append("\n")

    def handle_data(self, data):
        self.parts.append(data)


def read_rust_doc(root, relative, limit):
    path = (root / relative).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError(f"Missing or unsafe Rust distribution notice: {relative}")
    if not 0 < path.stat().st_size <= limit:
        raise ValueError(f"Empty or oversized Rust distribution notice: {relative}")
    data = path.read_bytes()
    if not 0 < len(data) <= limit:
        raise ValueError(f"Empty or oversized Rust distribution notice: {relative}")
    data.decode("utf-8")
    return data


def collect_rust_std_notices(root):
    root = root.resolve()
    html = read_rust_doc(root, "COPYRIGHT-library.html", MAX_BUNDLE)
    parser = NoticeText()
    parser.feed(html.decode("utf-8"))
    parser.close()
    plain = "".join(parser.parts)
    if not all(marker in plain for marker in (
        "Copyright notices for The Rust Standard Library",
        "In-tree files",
        "Out-of-tree dependencies",
    )):
        raise ValueError("Unexpected Rust standard library copyright document")
    output = bytearray(
        f"\n=== Rust 1.96.0 standard library | {RUST_STD_REVISION} ===\n"
        "Copyright (c) The Rust Project Contributors\n"
        "Official installed distribution copyright document, rendered as plain text.\n"
        "The distribution license directory is included conservatively; "
        "this does not establish linked Android target membership or legal clearance.\n"
        f"--- COPYRIGHT-library.html (source SHA256 {hashlib.sha256(html).hexdigest()}) ---\n"
        .encode()
    )
    output.extend(plain.encode("utf-8"))
    license_root = (root / "licenses").resolve()
    if not license_root.is_relative_to(root) or not license_root.is_dir():
        raise ValueError("Missing or unsafe Rust distribution license directory")
    if {path.name for path in license_root.iterdir()} != set(RUST_LICENSE_BLOBS):
        raise ValueError("Unexpected Rust distribution license inventory")
    for name, blob in sorted(RUST_LICENSE_BLOBS.items()):
        data = read_rust_doc(root, f"licenses/{name}", 1024 * 1024)
        git_blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()
        if git_blob != blob:
            raise ValueError(f"Rust distribution license differs from pinned source: {name}")
        output.extend(f"\n--- licenses/{name} SHA256 {hashlib.sha256(data).hexdigest()} ---\n".encode())
        output.extend(data)
        output.extend(b"\n")
        if len(output) > MAX_BUNDLE:
            raise ValueError("Rust standard library notices exceed limit")
    return bytes(output)


def source_notices(package, root, lock):
    name = f'{package["name"]}@{package["version"]}'
    record = SOURCE_NOTICES.get(name)
    if record is None:
        return
    checksum, source, revision, vcs_path, paths = record
    matches = [
        item for item in tomllib.loads(lock.decode("utf-8"))["package"]
        if item["name"] == package["name"] and item["version"] == package["version"]
        and item.get("source") == package["source"]
    ]
    if len(matches) != 1 or matches[0].get("checksum") != checksum:
        raise ValueError(f"Source notice crate checksum mismatch: {name}")
    vcs = root / ".cargo_vcs_info.json"
    if not vcs.is_file() or not 0 < vcs.stat().st_size <= 4096:
        raise ValueError(f"Missing crate source revision: {name}")
    info = json.loads(vcs.read_bytes())
    if (info["git"]["sha1"] != revision or info["git"].get("dirty", False)
            or info.get("path_in_vcs") != vcs_path):
        raise ValueError(f"Source notice crate revision mismatch: {name}")
    for relative in paths:
        path = (SOURCE_NOTICE_ROOT / relative).resolve()
        if not path.is_relative_to(SOURCE_NOTICE_ROOT.resolve()) or not path.is_file():
            raise ValueError("Missing or unsafe source notice")
        if not 0 < path.stat().st_size <= 1024 * 1024:
            raise ValueError("Empty or oversized source notice")
        data = path.read_bytes()
        data.decode("utf-8")
        yield relative, source, data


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
        supplemental = 0
        for relative, upstream, data in source_notices(package, root, lock):
            supplemental += 1
            output.extend(f"\n--- Upstream {relative} | {upstream} | SHA256 {hashlib.sha256(data).hexdigest()} ---\n".encode())
            output.extend(data)
            output.extend(b"\n")
            if len(output) > MAX_BUNDLE:
                raise ValueError("Native notice bundle exceeds limit")
        if not files and not supplemental:
            output.extend(b"OPEN: no license text found in package root\n")
        elif not files:
            output.extend(b"No root license text found; upstream notices supplied.\n")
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
    lock, destination, rust_doc = map(Path, sys.argv[1:])
    data = collect(json.load(sys.stdin), lock.read_bytes()) + collect_rust_std_notices(rust_doc)
    if len(data) > MAX_BUNDLE:
        raise ValueError("Combined native notice bundle exceeds limit")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    print(f"Native Rust notices: {len(data)} bytes; SHA256 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
