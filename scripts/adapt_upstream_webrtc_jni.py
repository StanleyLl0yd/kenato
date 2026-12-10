#!/usr/bin/env python3
"""Build-only adaptation of the attributed JNI packaging patch to pristine M160."""
import argparse
import subprocess
from pathlib import Path
import re

SDK_PREIMAGE = "56800e1e0fc44f103a3ec4b4eb8cf65c2ad8a3d8"
JNI_PREIMAGE = "1984ccc22e217b4be421f2495d8078da58a5a5a6"
GENERATED = (
    "audio_device_module_base", "base", "builtin_audio_codecs", "dav1d",
    "environment", "java_audio_device_module_native", "java_audio",
    "libaom_av1_encoder", "libvpx_vp8", "libvpx_vp9", "metrics", "native_api",
    "peerconnection", "rtcerror", "software_video_decoder_factory",
    "software_video_encoder_factory", "video_egl", "video",
)
JAR = re.compile(r'^  dist_jar\("libwebrtc"\) \{\n(?P<body>.*?)^  \}\n', re.M | re.S)
DEPS = re.compile(r'^    deps = \[\n(?P<items>(?:      "[^"\n]+",\n)+)    \]\n', re.M)
GEN = re.compile(r'^generate_jni\("generate_jni"\) \{\n(?P<body>.*?)^\}\n', re.M | re.S)


def git_blob(data):
    # Git object IDs are repository-format identifiers, not Kenato signatures.
    # Delegate their calculation to Git, which also has collision detection.
    result = subprocess.run(
        ["git", "hash-object", "--stdin"], input=data, capture_output=True,
        check=True, timeout=30,
    )
    value = result.stdout.decode("ascii", "strict").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        raise ValueError("Unexpected Git object format")
    return value


def only(pattern, source, label):
    matches = list(pattern.finditer(source))
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one {label}; found {len(matches)}")
    return matches[0]


def adapt_sdk(source):
    if "_libwebrtc_java_deps" in source or "libwebrtc_jni_registration" in source:
        raise ValueError("Already adapted SDK GN file")
    jar = only(JAR, source, "libwebrtc dist_jar")
    body = jar["body"]
    deps = only(DEPS, body, "original literal Java dependency list")
    if len(re.findall(r"(?m)^\s*deps\s*(?:\+?=|-?=)", body)) != 1:
        raise ValueError("Unexpected additional Java dependency mutation")
    labels = re.findall(r'"([^"\n]+)"', deps["items"])
    if len(labels) != len(set(labels)) or not {
        ":peerconnection_java", "../../third_party/jni_zero:jni_zero_java",
    }.issubset(labels):
        raise ValueError("Unexpected upstream Java dependencies")
    # Keep every original dependency, including upstream-only labels.
    # dist_jar uses direct_deps_only=true. swcodecs_java transitively
    # supplies Dav1dDecoder.java, but its class is absent from the AAR.
    # Include the exact upstream target, not a stub or a new native codec.
    dav1d = only(re.compile(r'^  rtc_android_library\("dav1d_java"\) \{\n(?P<body>.*?)^  \}\n', re.M | re.S),
                 source, "dav1d_java target")
    if ('sources = [ "api/org/webrtc/Dav1dDecoder.java" ]' not in dav1d["body"]
            or '":generated_dav1d_jni_java"' not in dav1d["body"]
            or ":dav1d_java" in labels
            or "    direct_deps_only = true" not in body):
        raise ValueError("Unexpected dav1d Java packaging inputs")
    original = "".join(line[2:] for line in deps["items"].splitlines(keepends=True))
    original += '    ":dav1d_java",\n'
    prefix = "  _libwebrtc_java_deps = [\n" + original + "  ]\n\n"
    prefix += "  _libwebrtc_generated_jni_java_deps = [\n"
    prefix += "".join(f'    ":generated_{label}_jni_java",\n' for label in GENERATED)
    prefix += """  ]

  generate_final_jni("libwebrtc_jni_registration") {
    add_stubs_for_missing_jni = true
    java_targets = _libwebrtc_java_deps
    native_deps = [ ":libjingle_peerconnection_so" ]
    remove_uncalled_jni = true
  }

  java_library("libwebrtc_jni_registration_java") {
    srcjar_deps = [ ":libwebrtc_jni_registration" ]
    supports_android = true
  }

"""
    replacement = """    deps = _libwebrtc_java_deps
    deps += _libwebrtc_generated_jni_java_deps
    deps += [
      ":libwebrtc_jni_registration_java",
      "../../rtc_base:base_java_jni_java",
      "../../third_party/jni_zero:generate_jni_java",
    ]
"""
    new_body = body[:deps.start()] + replacement + body[deps.end():]
    new_jar = jar[0][:jar.start("body") - jar.start()] + new_body + "  }\n"
    return source[:jar.start()] + prefix + new_jar + source[jar.end():]


def adapt_jni(source):
    target = only(GEN, source, "generate_jni target")
    old = '  visibility = [\n    ":*",\n    "//components/cronet/android/*",\n  ]'
    new = old.replace("  ]", '    "//sdk/android:*",\n  ]')
    if target["body"].count(old) != 1:
        raise ValueError("Unexpected JNI visibility")
    return source[:target.start("body")] + target["body"].replace(old, new, 1) + source[target.end("body"):]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--jni", type=Path, required=True)
    args = parser.parse_args()
    inputs = []
    for path, digest, adapt in ((args.sdk, SDK_PREIMAGE, adapt_sdk),
                               (args.jni, JNI_PREIMAGE, adapt_jni)):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            raise ValueError("Invalid GN input")
        raw = path.read_bytes()
        if git_blob(raw) != digest:
            raise ValueError(f"Unexpected exact preimage: {path}")
        result = adapt(raw.decode("utf-8", "strict")).encode("utf-8")
        if result == raw:
            raise ValueError("Empty adaptation")
        inputs.append((path, raw, result))
    if not git_blob(inputs[1][2]).startswith("5fd3471977"):
        raise ValueError("JNI visibility postimage differs from attributed patch")
    for path, raw, result in inputs:
        if path.read_bytes() != raw:
            raise ValueError("GN input changed during adaptation")
        path.write_bytes(result)
        print(f"{path}: {git_blob(raw)} -> {git_blob(result)}")


if __name__ == "__main__":
    main()
