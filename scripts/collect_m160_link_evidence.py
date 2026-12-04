#!/usr/bin/env python3
"""Collect linker evidence from a disposable Shiguredo ARM64 rebuild."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import zipfile

LIBRARY = "libjingle_peerconnection_so.so"
LINK_TARGET = f"lib.unstripped/{LIBRARY}"
AAR_MEMBER = f"jni/arm64-v8a/{LIBRARY}"
PUBLISHER_ELF = "c1698ac13b354f401082d1a18bcb550e2a2cd1e28ee344b0dfc064c5ae177d2b"
RECIPE = "0dca54631a8c9f7b213a10e0676b1caa310e2ec5c9f6c66e21f67b7f7b2b2d00"
UPSTREAM = "af168e84bf68c2224eb4646cb142d0552276cf8e"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def retain_response(recipe):
    if sha(recipe) != RECIPE:
        raise ValueError("unexpected producer recipe bytes")
    source = recipe.read_bytes()
    anchor = b'                to_gn_args(gn_args, extra_gn_args),\n            ]\n'
    if source.count(anchor) != 1:
        raise ValueError("producer Ninja options insertion point is ambiguous")
    recipe.write_bytes(source.replace(
        anchor, anchor.splitlines(keepends=True)[0]
        + b'                "--extra-ninja-switches=-dkeeprsp",\n            ]\n',
    ))


def run(directory, *args):
    return subprocess.check_output(args, cwd=directory, text=True, timeout=600)


def copy_record(record, destination, maximum=8 << 20):
    if not record.is_file() or not 0 < record.stat().st_size <= maximum:
        raise ValueError(f"missing or out-of-bounds link record: {record.name}")
    data = record.read_bytes()
    data.decode("utf-8")
    destination.write_bytes(data)


def add_link_diagnostics(build):
    edge = re.compile(rf"(?m)^build {re.escape(LINK_TARGET)}[ :].*\n(?:  .*\n)*")
    matches = []
    for path in build.rglob("libjingle_peerconnection_so.ninja"):
        original = path.read_text(encoding="utf-8")
        matches.extend((path, original, match) for match in edge.finditer(original))
    if len(matches) != 1:
        raise ValueError("expected one generated JNI shared-link edge")
    path, original, match = matches[0]
    flags = " -Wl,-Map=m160-link.map -Wl,--why-extract=m160-archive-extraction.tsv"
    instrumented, count = re.subn(r"(?m)^  ldflags =[^\n]*",
                                  lambda line: line[0] + flags, match[0])
    if count != 1:
        raise ValueError("expected one JNI edge-specific ldflags binding")
    path.write_text(original[:match.start()] + instrumented + original[match.end():],
                    encoding="utf-8")
    return path, original


def collect(source, output):
    source = source.resolve(strict=True)
    output.mkdir(parents=True, exist_ok=False)
    build = source / "out/arm64-v8a"
    ninja = str(source / "third_party/ninja/ninja")
    upstream = run(source, "git", "log", "-n", "30", "--format=%H %s").splitlines()
    base = next((row.split()[0] for row in upstream if "[shiguredo-patch]" not in row), "")
    if base != UPSTREAM:
        raise ValueError("unexpected WebRTC upstream base")

    copy_record(build / "args.gn", output / "args.gn")
    query = run(build, ninja, "-t", "query", LINK_TARGET)
    (output / "ninja-link-query.txt").write_text(query, encoding="utf-8")
    rule = re.search(r"(?m)^  input: (\S+)$", query)
    if rule is None:
        raise ValueError("missing Ninja link rule")
    commands = json.loads(run(build, ninja, "-t", "compdb", rule[1]))
    [command] = [row["command"] for row in commands if row.get("output") == LINK_TARGET]
    (output / "ninja-link-command.txt").write_text(command + "\n", encoding="utf-8")
    [response] = [build / token[1:] for token in shlex.split(command)
                  if token.startswith("@") and (build / token[1:]).is_file()]
    copy_record(response, output / "link.rsp")

    aar = source / "out/libwebrtc.aar"
    before = sha(build / LIBRARY)
    with zipfile.ZipFile(aar) as package, package.open(AAR_MEMBER) as member:
        aar_elf = hashlib.file_digest(member, "sha256").hexdigest()
    if aar_elf != before:
        raise ValueError("rebuilt AAR does not contain the measured stripped ELF")
    report = {
        "producer_reference_elf_sha256": PUBLISHER_ELF,
        "rebuilt_aar_sha256": sha(aar),
        "rebuilt_elf_sha256": before,
        "matches_published_elf": before == PUBLISHER_ELF,
        "upstream": base,
        "patched_commit": run(source, "git", "rev-parse", "HEAD").strip(),
        "ninja_version": run(build, ninja, "--version").strip(),
        "ndk_source_properties": (source / "third_party/android_ndk/source.properties").read_text(),
    }
    report_path = output / "identity.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    path, original = add_link_diagnostics(build)
    try:
        print(run(build, ninja, "-d", "keeprsp", LIBRARY), end="")
    finally:
        path.write_text(original, encoding="utf-8")
    after = sha(build / LIBRARY)
    report.update(diagnostic_elf_sha256=after, diagnostic_elf_matches_rebuild=after == before)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    copy_record(build / "m160-link.map", output / "link.map", maximum=128 << 20)
    copy_record(build / "m160-archive-extraction.tsv", output / "archive-extraction.tsv")
    if after != before:
        raise ValueError("diagnostic relink changed the rebuilt ELF")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--retain-response", type=Path)
    mode.add_argument("--source", type=Path)
    parser.add_argument("--output", type=Path)
    options = parser.parse_args()
    if options.retain_response:
        retain_response(options.retain_response)
    elif options.output:
        collect(options.source, options.output)
    else:
        parser.error("--source requires --output")
