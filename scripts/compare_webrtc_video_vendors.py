#!/usr/bin/env python3
"""SHA-pinned AAR video comparison for Kenato; never executes vendor native code."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path

import collect_webrtc_candidate_evidence as evidence
import probe_shiguredo_m157 as shiguredo
import probe_shiguredo_m157_d8 as d8
import probe_webrtc_native_elf as native

HISTORICAL_VENDORS = {
    "shiguredo_m157_8103_4_0": (
        shiguredo.PATCH_RELEASE_URL,
        shiguredo.PATCH_EXPECTED_SHA256,
        shiguredo.PATCH_EXPECTED_SIZE,
    ),
    "webrtc_sdk_v150_7871_04_full": (
        "https://github.com/webrtc-sdk/android/releases/download/v150.7871.04/libwebrtc.aar",
        "f15e6bf94c1cbb9d6defaa95f04d1ae16b84e897f584032781091022d8366e30",
        49068339,
    ),
}

CURRENT_VENDORS = {
    "shiguredo_m160_8195_0_0": (
        "https://github.com/shiguredo-webrtc-build/webrtc-build/releases/download/m160.8195.0.0/libwebrtc.aar",
        "64745b4a6b98dd0e57bfc3ea56f15f152a4b2328fbfb0309fdff3b4e6db4fbc5",
        14972622,
    ),
    "shiguredo_m159_8154_0_0": (
        "https://github.com/shiguredo-webrtc-build/webrtc-build/releases/download/m159.8154.0.0/libwebrtc.aar",
        "211cb5b3c4f3ee329789e50ac60c222d917119d262608cc774e5639f00f90620",
        14905427,
    ),
    "getstream_m156_0_7_full": (
        "https://github.com/GetStream/webrtc/releases/download/156.0.7/libwebrtc.aar",
        "6d2f5ba4ea7ecbeb9f879068e615ead41bea0e66a52d4306a870d5e989d2cd38",
        53625710,
    ),
    "webrtc_sdk_v150_7871_09_full": (
        "https://github.com/webrtc-sdk/android/releases/download/v150.7871.09/libwebrtc.aar",
        "81dcd38fe9b857e5b27e07419d5e25e9099cd4cf9ee48dd5c3a4ac8b50c30378",
        49182999,
    ),
}
CURRENT_NOTICE_VENDORS = frozenset(("shiguredo_m160_8195_0_0", "shiguredo_m159_8154_0_0"))
CANDIDATE_SETS = {"historical": HISTORICAL_VENDORS, "current": CURRENT_VENDORS}
VENDORS = {**HISTORICAL_VENDORS, **CURRENT_VENDORS}

REQUIRED_VIDEO_API = (
    "Camera2Enumerator", "VideoCapturer", "VideoSource", "VideoTrack",
    "VideoFrame", "VideoSink", "SurfaceViewRenderer",
    "DefaultVideoEncoderFactory", "DefaultVideoDecoderFactory",
    "HardwareVideoEncoderFactory", "HardwareVideoDecoderFactory",
    "VideoEncoderFactory", "VideoDecoderFactory", "VideoCodecInfo",
)
OPTIONAL_VIDEO_API = ("Camera1Enumerator", "SoftwareVideoEncoderFactory",
                      "SoftwareVideoDecoderFactory", "EglBase")
LIB = "jni/arm64-v8a/libjingle_peerconnection_so.so"
VIDEO_CLASSES = "org/webrtc/"
MAX_AAR_BYTES = 64 * 1024 * 1024
PROXY_JAVA_CLASSES = (
    "PeerConnectionDependencies", "PeerConnectionDependencies$Builder",
    "PeerConnectionFactory", "PeerConnectionFactory$Builder",
    "PeerConnectionFactory$Natives", "PeerConnectionFactoryJni",
    "NativeLifecycleLock", "ProxyType",
)
MAX_PROXY_CLASS_BYTES = 512 * 1024
MAX_PROXY_DISASSEMBLY_BYTES = 512 * 1024
MAX_PROXY_REPORT_BYTES = 2 * 1024 * 1024

class CompareError(ValueError):
    pass

def verify_pinned(label: str, digest: str, size: int) -> None:
    if label not in VENDORS:
        raise CompareError("Unreviewed vendor")
    _url, expected, expected_size = VENDORS[label]
    if digest != expected or size != expected_size:
        raise CompareError("AAR digest or byte count differs from pinned publisher release")

def video_class_inventory(api_jar: bytes) -> dict:
    if len(api_jar) > evidence.audit.MAX_JAR_ENTRY_BYTES:
        raise CompareError("Oversized API JAR")
    try:
        with zipfile.ZipFile(io.BytesIO(api_jar)) as jar:
            names = [entry.filename for entry in jar.infolist() if not entry.is_dir()]
            if len(names) > evidence.audit.MAX_JAR_ENTRIES or len(set(names)) != len(names):
                raise CompareError("Invalid or duplicate API entries")
            classes = set(names)
    except (zipfile.BadZipFile, RuntimeError) as error:
        raise CompareError("Corrupt API JAR") from error
    required = {name: VIDEO_CLASSES + name + ".class" in classes
                for name in REQUIRED_VIDEO_API}
    optional = {name: VIDEO_CLASSES + name + ".class" in classes
                for name in OPTIONAL_VIDEO_API}
    return {
        "required_video_class_present": required,
        "required_video_api_all_present": all(required.values()),
        "optional_video_class_present": optional,
        "org_webrtc_class_count": sum(
            item.startswith(VIDEO_CLASSES) and item.endswith(".class") for item in classes
        ),
        "java_api_presence_is_not_video_codec_availability": True,
    }

def inspect_pinned_proxy_java(label: str, aar: Path, *, runner=subprocess.run) -> dict:
    if label not in CURRENT_NOTICE_VENDORS:
        raise CompareError("Unreviewed Java proxy evidence candidate")
    if aar.stat().st_size != VENDORS[label][2]:
        raise CompareError("Unexpected proxy AAR size")
    verify_pinned(label, hashlib.sha256(aar.read_bytes()).hexdigest(), aar.stat().st_size)
    with zipfile.ZipFile(aar) as archive:
        if archive.namelist().count("classes.jar") != 1:
            raise CompareError("Missing or duplicate proxy API JAR")
        entry = archive.getinfo("classes.jar")
        if not 1 <= entry.file_size <= evidence.audit.MAX_JAR_ENTRY_BYTES:
            raise CompareError("Invalid proxy API JAR size")
        api = archive.read(entry)
    classes = {}
    with zipfile.ZipFile(io.BytesIO(api)) as jar:
        names = jar.namelist()
        if len(names) > evidence.audit.MAX_JAR_ENTRIES or len(names) != len(set(names)):
            raise CompareError("Invalid or duplicate proxy API entries")
        for name in PROXY_JAVA_CLASSES:
            member = VIDEO_CLASSES + name + ".class"
            if member not in names:
                raise CompareError("Missing expected proxy Java class: " + name)
            entry = jar.getinfo(member)
            if not 8 <= entry.file_size <= MAX_PROXY_CLASS_BYTES:
                raise CompareError("Invalid proxy class size")
            data = jar.read(entry)
            if data[:4] != bytes.fromhex("cafebabe") or not 45 <= struct.unpack_from(">H", data, 6)[0] <= 69:
                raise CompareError("Invalid proxy class header")
            classes[name] = data
    version = runner(["javap", "-version"], check=False, capture_output=True, timeout=15)
    if version.returncode or not isinstance(version.stdout, bytes) or len(version.stdout) > 128:
        raise CompareError("Cannot identify javap version")
    tool_version = version.stdout.decode("utf-8", "strict").strip()
    if not re.fullmatch(r"25(?:[.+-][0-9A-Za-z.+-]+)?", tool_version):
        raise CompareError("Proxy Java evidence requires JDK25")
    rows = {}
    total = 0
    with tempfile.TemporaryDirectory(prefix="kenato-proxy-javap-") as directory:
        root = Path(directory)
        for name, data in classes.items():
            path = root / (name + ".class")
            path.write_bytes(data)
            result = runner(["javap", "-J-Xmx128m", "-p", "-c", "-s", str(path)],
                            cwd=root, check=False, capture_output=True, timeout=30)
            output = result.stdout
            if (result.returncode or not isinstance(output, bytes)
                    or not 1 <= len(output) <= MAX_PROXY_DISASSEMBLY_BYTES):
                raise CompareError("Proxy Java disassembly failed: " + name)
            total += len(output)
            if total > MAX_PROXY_REPORT_BYTES:
                raise CompareError("Proxy Java disassembly total exceeds bound")
            rows[name] = {
                "entry": VIDEO_CLASSES + name + ".class",
                "classfile_bytes": len(data),
                "classfile_sha256": hashlib.sha256(data).hexdigest(),
                "classfile_major": struct.unpack_from(">H", data, 6)[0],
                "disassembly_bytes": len(output),
                "disassembly_sha256": hashlib.sha256(output).hexdigest(),
                "disassembly": output.decode("utf-8", "strict"),
            }
    return {
        "status": "PINNED_JAVA_DISASSEMBLY_COLLECTED_REVIEW_REQUIRED",
        "candidate": label, "aar_sha256": VENDORS[label][1],
        "classes_jar_sha256": hashlib.sha256(api).hexdigest(),
        "javap_version": tool_version, "rows": rows,
        "java_code_executed": False, "native_code_executed": False,
        "source_to_binary_equivalence_proven": False,
        "native_cve_approved": False, "vendor_approved": False,
    }


def native_pt_load_alignment(data: bytes) -> list[int]:
    native.elf_header(data, "arm64-v8a")
    if len(data) < 64:
        raise CompareError("Truncated ELF")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    entsize = struct.unpack_from("<H", data, 54)[0]
    count = struct.unpack_from("<H", data, 56)[0]
    if phoff < 64 or entsize != 56 or not 1 <= count <= 64 or phoff + count * entsize > len(data):
        raise CompareError("Bad native PT_LOAD table")
    aligned = []
    for index in range(count):
        p = phoff + index * entsize
        if struct.unpack_from("<I", data, p)[0] == 1:
            offset = struct.unpack_from("<Q", data, p + 8)[0]
            vaddr = struct.unpack_from("<Q", data, p + 16)[0]
            alignment = struct.unpack_from("<Q", data, p + 48)[0]
            if not alignment or alignment & (alignment - 1) or offset % alignment != vaddr % alignment:
                raise CompareError("Invalid native PT_LOAD alignment")
            aligned.append(alignment)
    if not aligned:
        raise CompareError("Missing PT_LOAD segments")
    return aligned

def analyze(label: str, aar: Path, *, scanner=native.scan_elf) -> dict:
    verify_pinned(label, hashlib.sha256(aar.read_bytes()).hexdigest(), aar.stat().st_size)
    structure = evidence.audit.audit_aar(
        aar, expected_sha256=VENDORS[label][1],
        required_abis=frozenset(("arm64-v8a",)), max_classfile_major=69,
    )
    with zipfile.ZipFile(aar) as archive:
        api_info = archive.getinfo("classes.jar")
        so_info = archive.getinfo(LIB)
        if api_info.file_size > evidence.audit.MAX_JAR_ENTRY_BYTES or (
            not 1 <= so_info.file_size <= native.LIMIT
        ):
            raise CompareError("Oversized or empty ARM64 payload")
        api = archive.read(api_info)
        so = archive.read(so_info)
        abi_sizes = {
            entry.filename.split("/")[1]: entry.file_size
            for entry in archive.infolist()
            if entry.filename.startswith("jni/") and
               entry.filename.endswith("/libjingle_peerconnection_so.so")
        }
    java = video_class_inventory(api)
    native_info = scanner(so, "arm64-v8a")
    loads = native_pt_load_alignment(so)
    return {
        "label": label, "aar_sha256": structure["sha256"],
        "aar_download_bytes_all_ABIs": structure["file_bytes"],
        "other_packaged_abis": structure["optional_abis_present"],
        "native_library_bytes_by_abi": abi_sizes,
        "arm64_native_sha256": native_info["sha256"],
        "arm64_pt_load_alignment_bytes": loads,
        "arm64_pt_load_all_16k": all(x >= 16384 for x in loads),
        "arm64_jni_onload_exported": native_info["jni_onload_exported"],
        "arm64_gnu_relro": native_info["gnu_relro"],
        "arm64_bind_now": native_info["bind_now"],
        "arm64_gnu_stack_executable": native_info["gnu_stack_executable"],
        "arm64_diagnostic_video_symbol_markers_NOT_codec_support":
            native_info["binary_marker_counts_NOT_reachability"],
        "jar_classfile_major_counts": structure["java_classfile_major_counts"],
        "aar_notice_filenames": structure["embedded_license_or_notice_paths"],
        **java,
        "actual_video_encoder_decoder_tested": False,
        "camera_capture_executed": False,
        "native_library_executed": False,
        "native_cve_approved": False,
        "license_clearance": False,
        "vendor_approved": False,
    }

def bounded_gradle_diagnostic(output: str | None) -> str:
    lines = (output or "").splitlines()
    markers = ("what went wrong", "could not", "failed", "error", "exception",
               "status code", "too many requests")
    selected = set(range(max(0, len(lines) - 25), len(lines)))
    for index, line in enumerate(lines):
        if any(marker in line.lower() for marker in markers):
            selected.update(range(max(0, index - 1), min(len(lines), index + 2)))
    # Disposable Gradle builds have no credentials, but avoid echoing URLs
    # with embedded credentials or query values into public CI logs.
    diagnostic = "\n".join(lines[i][:500] for i in sorted(selected))
    diagnostic = re.sub(r"(https?://)[^/\s@]+@", r"\1[redacted]@", diagnostic)
    diagnostic = re.sub(r"(https?://[^\s?]+)\?[^\s]+", r"\1?[redacted]", diagnostic)
    return diagnostic[:8000]


def build_disposable_video_api(wrapper: Path, aar: Path, root: Path,
                               *, runner=subprocess.run) -> dict:
    d8.write_arm64_probe(root, aar)
    java = root / "app/src/main/java/org/kenato/research/Probe.java"
    java.write_text(
        "package org.kenato.research;\n"
        "public final class Probe {\n"
        "  public Class<?>[] videoApi() { return new Class<?>[]{\n"
        "    org.webrtc.PeerConnection.class, org.webrtc.Camera2Enumerator.class,\n"
        "    org.webrtc.DefaultVideoEncoderFactory.class,\n"
        "    org.webrtc.DefaultVideoDecoderFactory.class,\n"
        "    org.webrtc.VideoTrack.class, org.webrtc.SurfaceViewRenderer.class\n"
        "  }; }\n"
        "  public org.webrtc.VideoEncoderFactory encoder(org.webrtc.EglBase.Context egl) {\n"
        "    return new org.webrtc.DefaultVideoEncoderFactory(egl, true, true);\n"
        "  }\n"
        "  public org.webrtc.VideoDecoderFactory decoder(org.webrtc.EglBase.Context egl) {\n"
        "    return new org.webrtc.DefaultVideoDecoderFactory(egl);\n"
        "  }\n"
        "  public org.webrtc.CameraVideoCapturer capturer(android.content.Context context, String name) {\n"
        "    return new org.webrtc.Camera2Enumerator(context).createCapturer(name, null);\n"
        "  }\n"
        "  public org.webrtc.PeerConnectionFactory.Builder videoFactory(org.webrtc.EglBase.Context egl) {\n"
        "    return org.webrtc.PeerConnectionFactory.builder()\n"
        "      .setVideoEncoderFactory(encoder(egl)).setVideoDecoderFactory(decoder(egl));\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    try:
        result = runner(
            [str(wrapper.resolve()), "--no-daemon", ":app:assembleDebug"],
            cwd=root, check=False, timeout=540, capture_output=True, text=True,
        )
    except subprocess.TimeoutExpired as error:
        raise CompareError("Disposable Android video API compilation timed out") from error
    if result.returncode:
        print("Disposable Android video API build exit:", result.returncode)
        for stream, output in (("stdout", result.stdout), ("stderr", result.stderr)):
            print("Gradle " + stream + " (bounded diagnostic):")
            print(bounded_gradle_diagnostic(output))
        raise CompareError("Disposable Android video API compilation failed")
    apk = root / "app/build/outputs/apk/debug/app-debug.apk"
    record = d8.inspect_arm64_apk(apk)
    record["compiled_video_api_references"] = True
    record["video_factory_camera_and_peer_connection_methods_compiled"] = True
    record["camera_opened"] = False
    record["codec_executed"] = False
    return record

def require_current_notice_apk(record: dict, baseline: dict, native_sha: str) -> None:
    size, digest = d8.notice_identity("m159-m160")
    if record["notice_files_in_disposable_apk"] != [
        {"path": "assets/legal/NOTICE", "bytes": size, "sha256": digest}
    ]:
        raise CompareError("Exact current publisher NOTICE not delivered in APK")
    if (record["native_jni_sha256"] != native_sha
            or baseline["native_jni_sha256"] != native_sha
            or record["native_apk_paths"] != baseline["native_apk_paths"]
            or record["dex_count"] != baseline["dex_count"]):
        raise CompareError("Current NOTICE packaging changed native or DEX inventory")


def verify_current_notice_delivery(label: str, wrapper: Path, aar: Path, root: Path,
                                   baseline: dict, native_sha: str, bundletool: Path,
                                   *, runner=subprocess.run) -> dict:
    if label not in CURRENT_NOTICE_VENDORS:
        raise CompareError("Unreviewed current NOTICE candidate")
    verify_pinned(label, hashlib.sha256(aar.read_bytes()).hexdigest(), aar.stat().st_size)
    d8.verify_pinned_bundletool(bundletool)
    if baseline["native_jni_sha256"] != native_sha:
        raise CompareError("Baseline APK JNI does not match pinned AAR")
    d8.include_reviewed_notice_asset(root, aar, notice_profile="m159-m160")
    try:
        result = runner(
            [str(wrapper.resolve()), "--no-daemon", ":app:assembleDebug", ":app:bundleDebug"],
            cwd=root, check=False, timeout=540, capture_output=True, text=True,
        )
    except subprocess.TimeoutExpired as error:
        raise CompareError("Current NOTICE packaging timed out") from error
    if result.returncode:
        for stream, output in (("stdout", result.stdout), ("stderr", result.stderr)):
            print("NOTICE Gradle " + stream + " (bounded diagnostic):")
            print(bounded_gradle_diagnostic(output))
        raise CompareError("Current NOTICE disposable build failed")
    apk = d8.inspect_arm64_apk(root / "app/build/outputs/apk/debug/app-debug.apk",
                              expected_native_sha256=native_sha)
    require_current_notice_apk(apk, baseline, native_sha)
    bundle_path = root / "app/build/outputs/bundle/debug/app-debug.aab"
    bundle = d8.inspect_arm64_bundle(bundle_path, expected_native_sha256=native_sha,
                                     notice_profile="m159-m160")
    if ([name.removeprefix("base/") for name in bundle["native_aab_paths"]]
            != apk["native_apk_paths"] or bundle["dex_count"] != apk["dex_count"]):
        raise CompareError("Current APK and AAB JNI/DEX inventories differ")
    splits = d8.inspect_device_delivery(bundle_path, tool=bundletool, root=root,
                                        expected_native_sha256=native_sha,
                                        notice_profile="m159-m160", runner=runner)
    return {
        "status": "EXACT_NOTICE_AND_ELF_DELIVERY_PASS_NOT_APPROVAL",
        "candidate": label, "aar_sha256": VENDORS[label][1],
        "notice_profile": "m159-m160",
        "baseline_notice_files": baseline["notice_files_in_disposable_apk"],
        "explicit_notice_apk": apk, "explicit_notice_aab": bundle,
        "device_targeted_apk_sets": splits, "license_clearance": False,
        "legal_ui_verified": False, "native_source_attested": False,
        "physical_device_tested": False, "vendor_approved": False,
    }


def collect(gradlew: Path | None, *, candidate_set: str = "historical",
            bundletool: Path | None = None, proxy_java: bool = False,
            downloader=evidence.download_snapshot, scanner=native.scan_elf,
            builder=build_disposable_video_api,
            notice_builder=verify_current_notice_delivery) -> dict:
    if candidate_set not in CANDIDATE_SETS:
        raise CompareError("Unreviewed candidate set")
    if proxy_java and candidate_set != "current":
        raise CompareError("Java proxy evidence requires current candidates")
    if bundletool is not None:
        if candidate_set != "current" or gradlew is None:
            raise CompareError("Current NOTICE delivery requires current candidates and Gradle")
        d8.verify_pinned_bundletool(bundletool)
    report = {
        "status": "STATIC_RESEARCH_ONLY_NOT_VENDOR_APPROVAL",
        "baseline": "ARM64 Android API26+ / host JDK25 / Android AGP9.4 when build enabled",
        "candidate_set": candidate_set,
        "proxy_java_evidence_requested": proxy_java,
        "candidates": {},
        "candidate_failures": {},
        "video_codec_working_on_real_device_verified": False,
        "camera_permission_or_media_runtime_enabled": False,
        "comparative_video_quality_measured": False,
        "vendor_approved": False,
    }
    with tempfile.TemporaryDirectory(prefix="kenato-video-vendor-compare-") as temp:
        for label, (url, _sha, _size) in CANDIDATE_SETS[candidate_set].items():
            path = Path(temp) / (label + ".aar")
            try:
                digest, size = downloader(url, path, max_bytes=MAX_AAR_BYTES)
                verify_pinned(label, digest, size)
                info = analyze(label, path, scanner=scanner)
                report["candidates"][label] = info
                if proxy_java and label in CURRENT_NOTICE_VENDORS:
                    info["proxy_java_evidence"] = inspect_pinned_proxy_java(label, path)
                if gradlew is not None:
                    root = Path(temp) / (label + "-app")
                    baseline = builder(gradlew, path, root)
                    if baseline["native_jni_sha256"] != info["arm64_native_sha256"]:
                        raise CompareError("Disposable APK JNI does not match pinned AAR")
                    info["disposable_arm64_video_api_compile"] = baseline
                    if bundletool is not None and label in CURRENT_NOTICE_VENDORS:
                        info["current_notice_delivery"] = notice_builder(
                            label, gradlew, path, root, baseline,
                            info["arm64_native_sha256"], bundletool
                        )
            except (CompareError, OSError, ValueError, zipfile.BadZipFile,
                    evidence.EvidenceError, evidence.audit.AarAuditError,
                    native.NativeProbeError, subprocess.SubprocessError) as error:
                report["candidate_failures"][label] = {
                    "error_type": type(error).__name__,
                    "error": str(error)[:180],
                }
    if report["candidate_failures"]:
        report["status"] = "PINNED_VIDEO_VENDOR_COMPARISON_FAILED"
    return report

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--gradlew", type=Path)
    parser.add_argument("--bundletool", type=Path)
    parser.add_argument("--proxy-java-evidence", action="store_true")
    parser.add_argument("--candidate-set", choices=tuple(CANDIDATE_SETS),
                        default="historical")
    args = parser.parse_args()
    try:
        report = collect(args.gradlew, candidate_set=args.candidate_set,
                         bundletool=args.bundletool, proxy_java=args.proxy_java_evidence)
        code = int(bool(report["candidate_failures"]))
    except (CompareError, OSError, ValueError, zipfile.BadZipFile,
            evidence.EvidenceError, evidence.audit.AarAuditError,
            native.NativeProbeError, subprocess.SubprocessError) as error:
        report = {
            "status": "PINNED_VIDEO_VENDOR_COMPARISON_FAILED",
            "error_type": type(error).__name__,
            "error": str(error)[:180],
            "vendor_approved": False,
        }
        code = 1
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8")
    print("Pinned ARM64 video research:", report["status"])
    for name, details in report.get("candidates", {}).items():
        print(name, "video API classes", details["required_video_api_all_present"],
              "16KiB ELF", details["arm64_pt_load_all_16k"],
              "ARM64 ELF bytes", details["native_library_bytes_by_abi"].get("arm64-v8a"))
        if "proxy_java_evidence" in details:
            print(name, "proxy Java evidence:", details["proxy_java_evidence"]["status"],
                  "class count", len(details["proxy_java_evidence"]["rows"]))
        if "current_notice_delivery" in details:
            print(name, "NOTICE delivery:", details["current_notice_delivery"]["status"])
    for name, failure in report.get("candidate_failures", {}).items():
        print(name, "probe failure:", failure["error_type"], failure["error"])
    if code and "error_type" in report:
        print("Probe failure:", report["error_type"], report["error"])
    return code

if __name__ == "__main__":
    raise SystemExit(main())
