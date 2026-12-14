#!/usr/bin/env python3
"""Read pinned dependency declarations and licenses; never execute DEPS."""
import argparse
import ast
import base64
import hashlib
import html
import concurrent.futures
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import zipfile

import probe_webrtc_current_postimages as prior

SHA = re.compile(r"[0-9a-f]{40}\Z")
LIMIT = 5 * 1024 * 1024
WEBRTC = "https://webrtc.googlesource.com/src"
LIBYUV = "https://chromium.googlesource.com/libyuv/libyuv"
CHROMIUM_THIRD_PARTY = "https://chromium.googlesource.com/chromium/src/third_party"
SFRAME = "https://chromium.googlesource.com/external/github.com/cisco/sframe"
GENERATOR = "tools_webrtc/libs/generate_licenses.py"
TOOLCHAIN_MOUNTS = ("src/third_party/rust-toolchain", "src/third_party/llvm-build/Release+Asserts")
RUST_ARCHIVES = {
    "M159": ("Linux_x64/rust-toolchain-96a18bf5ffa2b24f9cf3d1c731a9eb121c1acad9-4-llvmorg-24-init-17044-gc3223914.tar.xz",
             "93a64626620085b45dd8da96dea87cd8699ac78188bd2968eb0164a917d86820",
             287943124, 1793896093728872),
    "M160": ("Linux_x64/rust-toolchain-277240238554297f93fa9ee3c7643dfa03ccbbb4-3-llvmorg-24-init-22088-g7ba4f04e.tar.xz",
             "a1fa36f9dbdb2bf3256ee6a65cfd24af53e875cf09025fa24f7cf4ffa853eeec",
             285369572, 1795782200318165),
}
RUST_LICENSE_PATHS = (
    "share/doc/rustc/licenses/Apache-2.0.txt",
    "share/doc/rustc/licenses/MIT.txt",
)
EXTRA_GENERATOR_PATHS = {
    "abseil-cpp": "third_party/abseil-cpp/LICENSE",
    "android_sdk": "third_party/android_sdk/LICENSE",
    "dav1d": "third_party/dav1d/LICENSE",
    "fiat": "third_party/boringssl/src/third_party/fiat/LICENSE",
    "jni_zero": "third_party/jni_zero/LICENSE",
    "opus": "third_party/opus/src/COPYING",
    "pffft": "third_party/pffft/LICENSE",
    "protobuf": "third_party/protobuf/LICENSE",
    "rnnoise": "third_party/rnnoise/COPYING",
    "rust/cxx/v1": "third_party/rust/chromium_crates_io/vendor/cxx-v1/LICENSE-APACHE",
    "rust/foldhash/v0_2": "third_party/rust/chromium_crates_io/vendor/foldhash-v0_2/LICENSE",
    "sframe": "third_party/sframe/src/LICENSE",
    "zlib": "third_party/zlib/LICENSE",
}
LOCAL_GENERATOR_PATHS = {
    "fft": ("modules/third_party/fft/LICENSE",),
    "g711": ("modules/third_party/g711/LICENSE",),
    "ooura": ("common_audio/third_party/ooura/LICENSE",),
    "spl_sqrt_floor": ("common_audio/third_party/spl_sqrt_floor/LICENSE",),
}
YUV_FILES = ("include/libyuv/version.h", "LICENSE", "PATENTS",
             "source/convert.cc", "source/scale.cc")
# Restrict every external fetch to an explicitly reviewed repository and file.
# These DEPS entries are not proof that the corresponding code is linked.
LICENSE_ROOTS = {
    "boringssl": ("src/third_party/boringssl/src", "https://boringssl.googlesource.com/boringssl", ("LICENSE",)),
    "compiler-rt": ("src/third_party/compiler-rt/src", "https://chromium.googlesource.com/external/github.com/llvm/llvm-project/compiler-rt", ("LICENSE.TXT",)),
    "cpu_features": ("src/third_party/cpu_features/src", "https://chromium.googlesource.com/external/github.com/google/cpu_features", ("LICENSE",)),
    "dav1d": ("src/third_party/dav1d/libdav1d", "https://chromium.googlesource.com/external/github.com/videolan/dav1d", ("COPYING",)),
    "libaom": ("src/third_party/libaom/source/libaom", "https://aomedia.googlesource.com/aom", ("LICENSE", "PATENTS")),
    "libc++": ("src/third_party/libc++/src", "https://chromium.googlesource.com/external/github.com/llvm/llvm-project/libcxx", ("LICENSE.TXT",)),
    "libc++abi": ("src/third_party/libc++abi/src", "https://chromium.googlesource.com/external/github.com/llvm/llvm-project/libcxxabi", ("LICENSE.TXT",)),
    "libjpeg_turbo": ("src/third_party/libjpeg_turbo", "https://chromium.googlesource.com/chromium/deps/libjpeg_turbo", ("LICENSE.md", "README.ijg")),
    "libsrtp": ("src/third_party/libsrtp", "https://chromium.googlesource.com/chromium/deps/libsrtp", ("LICENSE",)),
    "libunwind": ("src/third_party/libunwind/src", "https://chromium.googlesource.com/external/github.com/llvm/llvm-project/libunwind", ("LICENSE.TXT",)),
    "libvpx": ("src/third_party/libvpx/source/libvpx", "https://chromium.googlesource.com/webm/libvpx", ("LICENSE", "PATENTS")),
    "libyuv": ("src/third_party/libyuv", LIBYUV, ("LICENSE", "PATENTS")),
    "llvm-libc": ("src/third_party/llvm-libc/src", "https://chromium.googlesource.com/external/github.com/llvm/llvm-project/libc", ("LICENSE.TXT",)),
    "perfetto": ("src/third_party/perfetto", "https://chromium.googlesource.com/external/github.com/google/perfetto", ("LICENSE",)),
}
WEBRTC_LICENSE_FILES = {
    **LOCAL_GENERATOR_PATHS,
    "webrtc": ("LICENSE", "PATENTS"),
    "g722": ("modules/third_party/g722/LICENSE",
             "modules/third_party/g722/g722_decode.c",
             "modules/third_party/g722/g722_encode.c",
             "modules/third_party/g722/g722_enc_dec.h"),
}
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
        permitted = {"DEPS", GENERATOR, *(p for paths in WEBRTC_LICENSE_FILES.values() for p in paths)}
        if not ((revision in prior.CANDIDATES.values() and path in permitted) or
                (revision == prior.CANDIDATES["M160"] and path in G722_GRAPH_PATHS)):
            raise ValueError("Unreviewed WebRTC request")
    elif not ((root == LIBYUV and path in YUV_FILES) or
              (root == CHROMIUM_THIRD_PARTY and path in {
                  value.removeprefix("third_party/") for value in EXTRA_GENERATOR_PATHS.values()
              }) or
              (root == LICENSE_ROOTS["boringssl"][1] and path == "third_party/fiat/LICENSE") or
              (root == SFRAME and path == "LICENSE") or
              any(root == origin and path in paths
                  for _, origin, paths in LICENSE_ROOTS.values())):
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


def dependency_mount(data, path):
    parsed = assignments(data.decode("utf-8", "strict"))
    variables = dict_entries(parsed["vars"])
    deps = dict_entries(parsed["deps"])
    target = "src/" + path
    matches = [key for key in deps if target.startswith(key.rstrip("/") + "/")]
    if not matches:
        raise ValueError("No declared mount for " + path)
    mount = max(matches, key=len)
    url = resolve_string(dict_entries(deps[mount]).get("url", deps[mount]), variables)
    match = re.fullmatch(r"(https://[^@\s]+)@([0-9a-f]{40})", url or "")
    if not match:
        raise ValueError("Unresolved nested or non-Git mount: " + mount)
    origin, revision = match.group(1).removesuffix(".git"), match.group(2)
    relative = target[len(mount.rstrip("/")) + 1:]
    if not ((mount == "src/third_party" and origin == CHROMIUM_THIRD_PARTY
             and path in EXTRA_GENERATOR_PATHS.values())
            or (mount == LICENSE_ROOTS["boringssl"][0] and origin == LICENSE_ROOTS["boringssl"][1]
                and relative == "third_party/fiat/LICENSE")
            or (mount == "src/third_party/sframe/src" and origin == SFRAME and relative == "LICENSE")):
        raise ValueError("Unreviewed mount: " + mount)
    return origin, revision, relative


def generator_mapping(data):
    tree = ast.parse(data.decode("utf-8", "strict"), mode="exec")
    if len(list(ast.walk(tree))) > 100000:
        raise ValueError("License generator exceeds AST node limit")
    matches = [statement.value for statement in tree.body
               if isinstance(statement, ast.Assign) and len(statement.targets) == 1
               and isinstance(statement.targets[0], ast.Name)
               and statement.targets[0].id == "LIB_TO_LICENSES_DICT"]
    if len(matches) != 1 or not isinstance(matches[0], ast.Dict):
        raise ValueError("Missing or ambiguous generator mapping")
    return dict_entries(matches[0])


def generator_has_path(mapping, component, path):
    value = mapping.get(component)
    return isinstance(value, (ast.List, ast.Tuple)) and any(
        isinstance(node, ast.Constant) and node.value == path for node in value.elts)


def toolchain_declarations(deps, variables):
    report = {}
    for mount in TOOLCHAIN_MOUNTS:
        entry = dict_entries(deps.get(mount))
        kind = resolve_string(entry.get("dep_type"), variables)
        bucket = resolve_string(entry.get("bucket"), variables)
        objects = entry.get("objects")
        if kind != "gcs" or bucket != "chromium-browser-clang" or not isinstance(objects, ast.List):
            report[mount] = {"status": "UNRESOLVED_NON_GIT_DECLARATION", "dep_type": kind}
            continue
        rows = []
        for obj in objects.elts:
            fields = dict_entries(obj)
            name = resolve_string(fields.get("object_name"), variables)
            digest = resolve_string(fields.get("sha256sum"), variables)
            condition = resolve_string(fields.get("condition"), variables)
            size = fields.get("size_bytes")
            generation = fields.get("generation")
            if not (name and re.fullmatch(r"[A-Za-z0-9_+./-]{1,512}", name)
                    and ".." not in name.split("/") and not name.startswith("/")
                    and digest and re.fullmatch(r"[0-9a-f]{64}", digest)
                    and isinstance(size, ast.Constant) and type(size.value) is int
                    and 0 < size.value <= 10 * 1024**3
                    and isinstance(generation, ast.Constant) and type(generation.value) is int
                    and generation.value > 0):
                rows.append({"status": "UNRESOLVED_OBJECT"})
                continue
            rows.append({"object_name": name, "sha256": digest, "size_bytes": size.value,
                         "generation": generation.value, "condition": condition,
                         "status": "EXACT_DECLARED_OBJECT"})
        report[mount] = {"status": "DECLARATION_ONLY", "bucket": bucket,
                         "condition": resolve_string(entry.get("condition"), variables),
                         "objects": rows, "archive_verified": False}
    return report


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
            "toolchain_declarations": toolchain_declarations(deps, variables),
            "compiled_link_closure_verified": False}


def c_function(source, name):
    # This bounded extractor is a textual evidence aid, not a C/C++ parser.
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.S)
    matches = list(re.finditer(r"\bint\s+" + re.escape(name) + r"\s*\([^{};]*\)\s*\{", source))
    if len(matches) != 1:
        raise ValueError("Missing or ambiguous function: " + name)
    body = source[matches[0].end():]
    depth = 1
    for end, char in enumerate(body[:16001]):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return body[:end]
    raise ValueError("Function boundary unresolved: " + name)


def inspect_yuv(files):
    version = files["include/libyuv/version.h"].decode("utf-8", "strict")
    matches = re.findall(r"(?m)^\s*#define\s+LIBYUV_VERSION\s+(\d+)\b", version)
    if len(matches) != 1:
        raise ValueError("Ambiguous libyuv version")
    source = files["source/convert.cc"].decode("utf-8", "strict")
    body = c_function(source, "I422ToI420")
    delegate = bool(re.search(r"\breturn\s+I4xxToI420\s*\(", body))
    helper = c_function(source, "I4xxToI420") if delegate else ""
    normalized = re.sub(r"\s+", "", helper)
    scale = c_function(files["source/scale.cc"].decode("utf-8", "strict"), "ScalePlane")
    scale_guard = re.search(r"if\s*\(([^{}]*)\)\s*\{\s*return\s+-1\s*;\s*\}", scale)
    guard = re.sub(r"\s+", "", scale_guard.group(1)) if scale_guard else ""
    return {"libyuv_version": int(matches[0]),
            "I422ToI420_copyplane_marker": "CopyPlane(" in body,
            "I422ToI420_halfplane_marker": "HalfPlane(" in body,
            "I422ToI420_scaleplane_marker": "ScalePlane(" in body,
            "I422ToI420_delegates_to_I4xxToI420": delegate,
            "helper_scaleplane_calls": len(re.findall(r"\bScalePlane\s*\(", helper)),
            "helper_checks_first_scale_result": "if(r!=0){returnr;}" in normalized,
            "helper_returns_final_scale_result": normalized.endswith("returnr;"),
            "scaleplane_width_and_signed_height_guard": all(x in guard for x in (
                "src_width>32768", "src_height<-32767", "src_height>32767")),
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


def normalized_license(value):
    # Compare complete source text within generated NOTICE, ignoring Markdown
    # fences, HTML escaping and whitespace; this does not establish licensing.
    return " ".join(html.unescape(value).split())


def notice_sections(data):
    inventory = prior.notice_inventory(data)
    if (inventory["notice_sha256"] != prior.M160_NOTICE or
            len(inventory["sections"]) != 33):
        raise ValueError("NOTICE identity changed")
    text = data.decode("utf-8", "strict")
    headers = list(re.finditer(r"^# ([^\r\n]+)\r?$", text, re.M))
    return {match.group(1): text[match.end():headers[i + 1].start()
                                 if i + 1 < len(headers) else len(text)]
            for i, match in enumerate(headers)}


def load_notice_sections():
    # Shared NOTICE identity was established for both pinned AARs.
    label = prior.NOTICE_VENDORS[0]
    with tempfile.TemporaryDirectory(prefix="kenato-license-roots-") as root:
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
                return notice_sections(stream.read(202765))


def collect_license_roots(fetcher=fetch):
    sections = load_notice_sections()
    jobs, errors, rows, unresolved_mounts, generator_hashes = {}, {}, [], {}, {}
    for label, revision in prior.CANDIDATES.items():
        try:
            deps_data = fetcher(WEBRTC, revision, "DEPS")
            pins = inspect_deps(deps_data)["selected_declarations"]
            generator = fetcher(WEBRTC, revision, GENERATOR)
            generator_hashes[label] = sha(generator)
            mapping = generator_mapping(generator)
            for component, path in EXTRA_GENERATOR_PATHS.items():
                key = f"{label}/{component}/{path}"
                if not generator_has_path(mapping, component, path):
                    unresolved_mounts[key] = "Exact generator path not confirmed"
                    continue
                try:
                    origin, commit, file = dependency_mount(deps_data, path)
                    jobs.setdefault((origin, commit, file), []).append((label, component))
                except ValueError as error:
                    unresolved_mounts[key] = str(error)[:160]
            for component, paths in LOCAL_GENERATOR_PATHS.items():
                for path in paths:
                    if not generator_has_path(mapping, component, path):
                        unresolved_mounts[f"{label}/{component}/{path}"] = "Exact generator path not confirmed"
            for component, (key, origin, paths) in LICENSE_ROOTS.items():
                pin = pins.get(key, {})
                if not pin.get("commit") or (pin.get("url") or "").removesuffix(".git") != origin:
                    errors[f"{label}/{component}/pin"] = "Unresolved or unexpected exact origin"
                    continue
                for file in paths:
                    jobs.setdefault((origin, pin["commit"], file), []).append((label, component))
            for component, paths in WEBRTC_LICENSE_FILES.items():
                for file in paths:
                    if component in LOCAL_GENERATOR_PATHS and not generator_has_path(mapping, component, file):
                        continue
                    jobs.setdefault((WEBRTC, revision, file), []).append((label, component))
        except (ValueError, SyntaxError, OSError, subprocess.SubprocessError) as error:
            errors[label] = str(error)[:160]
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(fetcher, *key): key for key in sorted(jobs)}
        for future in concurrent.futures.as_completed(futures):
            origin, revision, file = key = futures[future]
            try:
                data = future.result()
                text = data.decode("utf-8", "strict")
                normalized = normalized_license(text)
                if not normalized:
                    raise ValueError("Empty source text")
                for label, component in jobs[key]:
                    row = {"candidate": label, "component": component,
                           "origin": origin, "revision": revision, "path": file,
                           "source_sha256": sha(data),
                           "complete_normalized_source_text_in_notice": (
                               normalized in normalized_license(sections[component])),
                           "license_concluded_spdx": "NOASSERTION"}
                    if component == "g722":
                        if file.endswith((".c", ".h")):
                            header = re.match(r"\s*/\*.*?\*/", text, re.S)
                            row["leading_source_comment_in_notice"] = bool(
                                header and normalized_license(header.group(0)) in
                                normalized_license(sections[component]))
                            row["evidence_kind"] = "SOURCE_FILE_NOT_LICENSE_TEXT"
                        lower = normalized.lower()
                        row["cmu_attribution_marker"] = "cmu 1993" in lower
                        row["limited_public_domain_marker"] = "my own contributions" in lower
                    rows.append(row)
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                errors[f"{origin}@{revision}/{file}"] = type(error).__name__
    return {"rows": sorted(rows, key=lambda x: (x["candidate"], x["component"], x["path"])),
            "retrieval_errors": errors, "unresolved_mounts": unresolved_mounts,
            "generator_sha256": generator_hashes, "compiled_link_closure_verified": False,
            "license_clearance": False, "vendor_approved": False}


def verify_rust_declaration(label, deps):
    name, digest, size, generation = RUST_ARCHIVES[label]
    entry = deps["toolchain_declarations"][TOOLCHAIN_MOUNTS[0]]
    matching = [row for row in entry.get("objects", [])
                if row.get("object_name") == name]
    if (entry.get("bucket") != "chromium-browser-clang" or len(matching) != 1
            or matching[0].get("status") != "EXACT_DECLARED_OBJECT"
            or (matching[0].get("sha256"), matching[0].get("size_bytes"),
                matching[0].get("generation")) != (digest, size, generation)
            or matching[0].get("condition") != 'host_os == "linux" and non_git_source'):
        raise ValueError("Pinned Linux Rust archive differs from candidate DEPS")
    return name, digest, size, generation


def read_rust_license_archive(path):
    results = {}
    count = total = 0
    with tarfile.open(path, mode="r|xz") as archive:
        for member in archive:
            count += 1
            total += member.size
            if count > 200000 or total > 4 * 1024**3 or member.size > 2 * 1024**3:
                raise ValueError("Rust archive exceeds review bounds")
            name = member.name.removeprefix("./").removeprefix("rust-toolchain/")
            if name not in RUST_LICENSE_PATHS:
                continue
            if name in results or not member.isfile() or not 1 <= member.size <= 1024 * 1024:
                raise ValueError("Missing, duplicate or unsafe Rust license member")
            with archive.extractfile(member) as stream:
                data = stream.read(member.size + 1)
            if len(data) != member.size:
                raise ValueError("Truncated Rust license")
            results[name] = data
    if set(results) != set(RUST_LICENSE_PATHS):
        raise ValueError("Exact Rust license paths missing")
    return results


def collect_rust_licenses(fetcher=fetch):
    sections = load_notice_sections()
    rows, errors = [], {}
    with tempfile.TemporaryDirectory(prefix="kenato-rust-license-") as root:
        for label, revision in prior.CANDIDATES.items():
            try:
                deps = inspect_deps(fetcher(WEBRTC, revision, "DEPS"))
                mapping = generator_mapping(fetcher(WEBRTC, revision, GENERATOR))
                if not all(generator_has_path(mapping, "rust_stdlib",
                           "third_party/rust-toolchain/" + path) for path in RUST_LICENSE_PATHS):
                    raise ValueError("Exact generator Rust license mapping missing")
                name, digest, size, generation = verify_rust_declaration(label, deps)
                path = Path(root) / (label + ".tar.xz")
                try:
                    url = f"https://storage.googleapis.com/chromium-browser-clang/{name}?generation={generation}"
                    subprocess.run(
                        ["curl", "--silent", "--show-error", "--fail", "--proto", "=https",
                         "--connect-timeout", "15", "--max-time", "180", "--max-filesize",
                         str(size), "--output", str(path), "--url", url],
                        check=True, timeout=195,
                    )
                    if path.stat().st_size != size:
                        raise ValueError("Rust archive size mismatch")
                    with path.open("rb") as stream:
                        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                            raise ValueError("Rust archive SHA256 mismatch")
                    for member, data in read_rust_license_archive(path).items():
                        normalized = normalized_license(data.decode("utf-8", "strict"))
                        if not normalized:
                            raise ValueError("Empty Rust license")
                        rows.append({"candidate": label, "archive_sha256": digest,
                                     "archive_generation": generation, "archive_size": size,
                                     "archive_verified": True, "path": member,
                                     "source_sha256": sha(data),
                                     "complete_normalized_source_text_in_notice": (
                                         normalized in normalized_license(sections["rust_stdlib"])),
                                     "license_concluded_spdx": "NOASSERTION"})
                finally:
                    path.unlink(missing_ok=True)
            except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError) as error:
                errors[label] = {"type": type(error).__name__, "detail": str(error)[:160]}
    return {"rows": sorted(rows, key=lambda x: (x["candidate"], x["path"])),
            "retrieval_errors": errors, "compiled_link_closure_verified": False,
            "actual_producer_toolchain_bytes_attested": False,
            "license_clearance": False, "vendor_approved": False}


G722_GRAPH_PATHS = (
    "BUILD.gn", "webrtc.gni", "api/audio_codecs/BUILD.gn",
    "api/audio_codecs/builtin_audio_encoder_factory.cc",
    "api/audio_codecs/builtin_audio_decoder_factory.cc",
    "api/audio_codecs/g722/BUILD.gn", "modules/audio_coding/BUILD.gn",
    "modules/third_party/g722/BUILD.gn", "modules/third_party/g722/README.chromium",
    "sdk/android/BUILD.gn", "media/BUILD.gn", "pc/BUILD.gn",
)


def collect_g722_graph(fetcher=fetch):
    revision = prior.CANDIDATES["M160"]
    sources, errors = {}, {}
    def retrieve(path):
        data = fetcher(WEBRTC, revision, path)
        if not isinstance(data, bytes) or not data or len(data) > LIMIT:
            raise ValueError("Invalid source size or type")
        return {"bytes": len(data), "sha256": sha(data),
                "source": data.decode("utf-8", "strict")}

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        pending = {executor.submit(retrieve, path): path for path in G722_GRAPH_PATHS}
        for future in concurrent.futures.as_completed(pending):
            path = pending[future]
            try:
                sources[path] = future.result()
            except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
                errors[path] = type(error).__name__
    return {"source_revision": revision, "sources": sources,
            "retrieval_errors": errors, "all_requested_sources_retrieved": not errors,
            "gn_graph_evaluated": False, "actual_link_closure_verified": False,
            "g722_removal_verified": False, "license_clearance": False,
            "vendor_approved": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=("deps", "manual-notice", "license-roots", "rust-license", "g722-graph"), required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        collectors = {"deps": collect_deps, "manual-notice": manual_notice,
                      "license-roots": collect_license_roots,
                      "rust-license": collect_rust_licenses, "g722-graph": collect_g722_graph}
        report = collectors[args.scope]()
    except (ValueError, OSError, RuntimeError, zipfile.BadZipFile) as error:
        report = {"retrieval_errors": {args.scope: str(error)[:160]}, "vendor_approved": False}
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.scope == "g722-graph":
        print(json.dumps({key: value for key, value in report.items() if key != "sources"}, sort_keys=True))
    else:
        print(json.dumps(report, sort_keys=True))
    return int(bool(report.get("retrieval_errors")))


if __name__ == "__main__":
    raise SystemExit(main())
