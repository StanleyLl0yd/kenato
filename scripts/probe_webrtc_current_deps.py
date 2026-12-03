#!/usr/bin/env python3
"""Read pinned dependency declarations and licenses; never execute DEPS."""
import argparse
import ast
import base64
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

import probe_webrtc_current_postimages as prior

SHA = re.compile(r"[0-9a-f]{40}\Z")
LIMIT = 5 * 1024 * 1024
WEBRTC = "https://webrtc.googlesource.com/src"
LIBYUV = "https://chromium.googlesource.com/libyuv/libyuv"
YUV_FILES = ("include/libyuv/version.h", "LICENSE", "PATENTS", "source/convert.cc")
UNCLASSIFIED = ("fft", "fiat", "ooura")
# These are source declaration names, not an asserted native linkage inventory.
INTEREST = ("abseil", "boringssl", "dav1d", "libaom", "libjpeg",
            "libsrtp", "libvpx", "libyuv", "opus", "perfetto", "protobuf",
            "rnnoise", "pffft", "cpu_features", "jni_zero", "zlib",
            "rust", "libc++", "compiler-rt", "libunwind", "llvm")


def fetch(root, revision, path):
    if not SHA.fullmatch(revision):
        raise ValueError("Unpinned revision")
    if root == WEBRTC:
        if revision not in prior.CANDIDATES.values() or path != "DEPS":
            raise ValueError("Unreviewed WebRTC request")
    elif root != LIBYUV or path not in YUV_FILES:
        raise ValueError("Unreviewed dependency request")
    url = f"{root}/+/{revision}/{path}?format=TEXT"
    result = subprocess.run(
        ["curl", "--silent", "--show-error", "--fail", "--proto", "=https",
         "--connect-timeout", "10", "--max-time", "25", "--retry", "2",
         "--retry-max-time", "45", "--max-filesize", str(LIMIT), "--url", url],
        capture_output=True, check=True, timeout=75,
    )
    if not result.stdout or len(result.stdout) > LIMIT:
        raise ValueError("Invalid response size")
    value = base64.b64decode(b"".join(result.stdout.split()), validate=True)
    if not value or len(value) > LIMIT:
        raise ValueError("Invalid decoded size")
    return value


def sha(value):
    return hashlib.sha256(value).hexdigest()


def assignments(text):
    tree = ast.parse(text, mode="exec")
    if len(list(ast.walk(tree))) > 100000:
        raise ValueError("DEPS exceeds AST node limit")
    found = {}
    for statement in tree.body:
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
            target = statement.targets[0]
            if isinstance(target, ast.Name) and target.id in ("vars", "deps"):
                if target.id in found or not isinstance(statement.value, ast.Dict):
                    raise ValueError("Ambiguous dependency declaration")
                found[target.id] = statement.value
    if set(found) != {"vars", "deps"}:
        raise ValueError("Missing dependency declarations")
    return found


def dict_entries(node):
    if not isinstance(node, ast.Dict):
        return {}
    result = {}
    for key, value in zip(node.keys, node.values):
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            if key.value in result:
                raise ValueError("Duplicate dependency key")
            result[key.value] = value
    return result


def resolve_string(node, variables, seen=()):
    if len(seen) > 16:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value if len(node.value) <= 4096 else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = resolve_string(node.left, variables, seen)
        right = resolve_string(node.right, variables, seen)
        return left + right if left is not None and right is not None and len(left + right) <= 4096 else None
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "Var" and len(node.args) == 1 and not node.keywords
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)):
        key = node.args[0].value
        if key in seen or key not in variables:
            return None
        return resolve_string(variables[key], variables, (*seen, key))
    return None


def inspect_deps(data):
    parsed = assignments(data.decode("utf-8", "strict"))
    variables = dict_entries(parsed["vars"])
    deps = dict_entries(parsed["deps"])
    pins = {}
    for key, node in deps.items():
        if not any(term in key.lower() for term in INTEREST):
            continue
        url_node = dict_entries(node).get("url", node)
        url = resolve_string(url_node, variables)
        match = re.fullmatch(r"(https://[^@\s]+)@([0-9a-f]{40})", url or "")
        pins[key] = {"url": match.group(1) if match else None,
                     "commit": match.group(2) if match else None,
                     "status": "EXACT_DECLARED_PIN" if match else "UNRESOLVED"}
    candidates = [(path, value) for path, value in pins.items()
                  if path.rstrip("/").endswith("/third_party/libyuv")]
    if len(candidates) != 1:
        raise ValueError("Ambiguous libyuv DEPS entry")
    _, yuv = candidates[0]
    if not yuv["commit"] or yuv["url"].removesuffix(".git") != LIBYUV:
        raise ValueError("Unresolved or unexpected libyuv origin")
    return {"deps_sha256": sha(data), "selected_declarations": pins,
            "libyuv_commit": yuv["commit"],
            "compiled_link_closure_verified": False}


def inspect_yuv(files):
    version = files["include/libyuv/version.h"].decode("utf-8", "strict")
    matches = re.findall(r"(?m)^\s*#define\s+LIBYUV_VERSION\s+(\d+)\b", version)
    if len(matches) != 1:
        raise ValueError("Ambiguous libyuv version")
    source = files["source/convert.cc"].decode("utf-8", "strict")
    # Positive markers alone do not prove complete function behavior.
    match = re.search(r"\bint\s+I422ToI420\s*\([^{};]*\)\s*\{", source)
    if not match:
        raise ValueError("I422ToI420 function missing")
    body = source[match.end():]
    depth = 1
    end = 0
    for end, char in enumerate(body):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                break
    if depth or end > 16000:
        raise ValueError("I422ToI420 function boundary unresolved")
    body = body[:end]
    return {"libyuv_version": int(matches[0]),
            "I422ToI420_copyplane_marker": "CopyPlane(" in body,
            "I422ToI420_halfplane_marker": "HalfPlane(" in body,
            "I422ToI420_scaleplane_marker": "ScalePlane(" in body,
            "source_file_sha256": {name: sha(data) for name, data in files.items()},
            "license_and_patents_retrieved": True,
            "source_license_concluded_spdx": "NOASSERTION",
            "actual_binary_behavior_verified": False}


def collect_deps(fetcher=fetch):
    rows, errors, cache = {}, {}, {}
    for label, revision in prior.CANDIDATES.items():
        try:
            row = inspect_deps(fetcher(WEBRTC, revision, "DEPS"))
            commit = row["libyuv_commit"]
            if commit not in cache:
                cache[commit] = inspect_yuv({name: fetcher(LIBYUV, commit, name)
                                             for name in YUV_FILES})
            rows[label] = {"webrtc_commit": revision, **row, **cache[commit]}
        except (ValueError, SyntaxError, OSError, subprocess.SubprocessError) as error:
            errors[label] = {"type": type(error).__name__, "detail": str(error)[:160]}
    return {"candidates": rows, "retrieval_errors": errors, "vendor_approved": False}


def manual_notice():
    label = prior.NOTICE_VENDORS[0]
    with tempfile.TemporaryDirectory(prefix="kenato-license-manual-") as root:
        path = Path(root) / "m160.aar"
        url, _, _ = prior.CURRENT_VENDORS[label]
        digest, size = prior.download_snapshot(url, path, max_bytes=prior.MAX_AAR_BYTES)
        prior.verify_pinned(label, digest, size)
        prior.verify_pinned(label, sha(path.read_bytes()), path.stat().st_size)
        with zipfile.ZipFile(path) as archive:
            if archive.namelist().count("META-INF/NOTICE") != 1:
                raise ValueError("Missing or duplicate NOTICE")
            entry = archive.getinfo("META-INF/NOTICE")
            if entry.file_size != 202764:
                raise ValueError("Unexpected NOTICE size")
            with archive.open(entry) as stream:
                data = stream.read(202765)
            jar_info = archive.getinfo("classes.jar")
            if not 1 <= jar_info.file_size <= 16 * 1024 * 1024:
                raise ValueError("Unexpected classes.jar size")
            with zipfile.ZipFile(io.BytesIO(archive.read(jar_info))) as jar:
                names = jar.namelist()
                if len(names) > 20000 or len(names) != len(set(names)):
                    raise ValueError("Invalid class inventory")
                kotlin_classes = sum(name.startswith("kotlin/") and name.endswith(".class")
                                     for name in names)
                kotlin_modules = sum(name.endswith(".kotlin_module") for name in names)
        inventory = prior.notice_inventory(data)
        if inventory["notice_sha256"] != prior.M160_NOTICE or len(inventory["sections"]) != 33:
            raise ValueError("NOTICE identity changed")
        text = data.decode("utf-8", "strict")
        headers = list(re.finditer(r"^# ([^\r\n]+)\r?$", text, re.M))
        terms = {}
        for index, match in enumerate(headers):
            if match.group(1) in UNCLASSIFIED:
                body = text[match.end():headers[index + 1].start() if index + 1 < len(headers)
                            else len(text)]
                if len(body) > 4096:
                    raise ValueError("Unclassified section exceeds review bound")
                terms[match.group(1)] = {"section_sha256": sha(body.encode("utf-8")),
                                         "license_text_for_review": body,
                                         "license_concluded_spdx": "NOASSERTION"}
        if set(terms) != set(UNCLASSIFIED):
            raise ValueError("Missing unclassified NOTICE section")
        return {"aar_sha256": digest, "notice_sha256": inventory["notice_sha256"],
                "sections": terms, "kotlin_class_entries": kotlin_classes,
                "kotlin_module_entries": kotlin_modules,
                "external_kotlin_dependency_absence_proven": False,
                "license_clearance": False, "vendor_approved": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=("deps", "manual-notice"), required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = collect_deps() if args.scope == "deps" else manual_notice()
    except (ValueError, OSError, RuntimeError, zipfile.BadZipFile) as error:
        report = {"retrieval_errors": {args.scope: str(error)[:160]}, "vendor_approved": False}
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True))
    return int(bool(report.get("retrieval_errors")))


if __name__ == "__main__":
    raise SystemExit(main())
