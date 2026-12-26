# M160 isolated research link build — preparation, not vendor approval

**HOLD.** No production dependency, permission, microphone, TURN, OCI, M6, installation, JNI execution or redistribution. This is a local disposable build protocol. It has not yet been executed against WebRTC; the exact published linker inputs/map are still absent.

## Exact reference

- Producer: https://github.com/shiguredo-webrtc-build/webrtc-build/tree/0e4ac19e375bd93004d6ea14daeab3f50afcb04d
- Upstream: af168e84bf68c2224eb4646cb142d0552276cf8e; VERSION blob bde3d529b097e1dc20e2ffc6e41cb281a32783c9.
- Producer run 46812764061, job 143226851071, original Android SDK artifact 15573706499; published AAR SHA256 64745b4a6b98dd0e57bfc3ea56f15f152a4b2328fbfb0309fdff3b4e6db4fbc5; ARM64 ELF 13459488 bytes SHA256 c1698ac13b354f401082d1a18bcb550e2a2cd1e28ee344b0dfc064c5ae177d2b, Build ID 7581e6fe88289b22. AAR ZIP metadata can vary even when members agree.
- Producer .github/workflows/build.yml blob 898eeb3a1af478ce87838229f4f27d5fb61170ff, lines 198–269: Ubuntu 24.04, x86_64 apt setup plus openjdk-11-jdk, run.py build/package android_sdk --no-history (the flag is on build only). run.py blob bd8092b952159a955c59f6279f67fc5c82cd91b9, lines 1603–1614, 1851–1852 and 1924–1988: ARM64-only, release mode, common GN args (rtc_use_h264=false, use_rtti=true, is_component_build=false, tests/examples/tools disabled). SDK output is under upstream src/out, not the generic --build-dir.
- Producer patches/revert_siso.patch blob c9a99a4cbe3dc0924279940f70bcf0025bd4c7aa replaces Siso with third_party/ninja/ninja in tools_webrtc/android/build_aar.py; exact producer log includes patching that file and SOLINK ./libjingle_peerconnection_so.so. run.py lines 629–666 have existing Ninja query helpers for other targets, but they omit order-only dependencies and external runtime inputs; not a complete linker closure.

## Baseline on an isolated Ubuntu 24.04 x86_64 VM

Use a disposable non-production VM with adequate disk/RAM for a Chromium dependency checkout, no Kenato signing keys, credentials, production network, SSH agent, or shared writable caches. Review the pinned producer scripts and dependency-fetch hooks before executing them. Record OS/package/toolchain versions and exact downloads; the historical runner image and mutable package repositories may prevent byte reproducibility. Do not fetch a moving publisher tag instead of the commit. If policy or resources prohibit running producer code, stop and request its existing link evidence.

With a local checkout of this Draft's research scripts available as KENATO (absolute path), start in a fresh directory:

```bash
set -euo pipefail
umask 077
ROOT=$(mktemp -d)
mkdir "$ROOT/evidence"
E="$ROOT/evidence"
PRODUCER=0e4ac19e375bd93004d6ea14daeab3f50afcb04d
UPSTREAM=af168e84bf68c2224eb4646cb142d0552276cf8e
git init "$ROOT/producer"
git -C "$ROOT/producer" remote add origin https://github.com/shiguredo-webrtc-build/webrtc-build.git
git -C "$ROOT/producer" fetch --depth=1 origin "$PRODUCER"
git -C "$ROOT/producer" checkout --detach FETCH_HEAD
test "$(git -C "$ROOT/producer" rev-parse HEAD)" = "$PRODUCER"
git -C "$ROOT/producer" status --porcelain > "$E/producer-status.txt"
test ! -s "$E/producer-status.txt"
cd "$ROOT/producer"
# Review the pinned apt script, hooks and run.py before this setup/build.
sudo scripts/apt_install_x86_64.sh
sudo apt-get install -y openjdk-11-jdk
python3 run.py build android_sdk --no-history --source-dir "$ROOT/source" 2>&1 | tee "$E/build.log"
SRC="$ROOT/source/webrtc/src"
test "$(git -C "$SRC" rev-parse HEAD)" = "$UPSTREAM"
git -C "$SRC" status --porcelain > "$E/upstream-status.txt"
git -C "$SRC" diff --binary > "$E/upstream-postimage.diff"
cp "$SRC/DEPS" "$E/DEPS"
cp "$SRC/out/libwebrtc.aar" "$E/baseline.aar"
sha256sum "$E/baseline.aar" "$E/DEPS" "$E/upstream-postimage.diff" > "$E/baseline.sha256"
find "$SRC/out" -type f \( -name args.gn -o -name libjingle_peerconnection_so.so \) -print
```

Review actual patched files, including untracked generated files and nested dependency revisions/diffs, rather than assuming a clean upstream HEAD proves the patched checkout. Record GN/Ninja/clang/lld/JDK/NDK/Rust executables, hashes, DEPS/CIPD/GCS materialized identities, generated source and package versions. The commands above are preparation, not a fully locked historical VM image or proof that the upstream HEAD/patched tree checks will succeed. Stop on mismatch; never override the checks to obtain a green result. No production artifact upload.

## Local link-edge inventory

Select OUT manually from the actual output listing: the directory with ARM64 Android args.gn and the final packaged JNI library. If the final target is a strip/copy edge, retain it and trace the upstream actual solink edge as separate evidence. Do not guess its location or treat a strip query as link closure. The patched producer uses its bundled Ninja.

```bash
# Set OUT to the reviewed absolute directory under $SRC/out.
: "${OUT:?set reviewed output directory}"
: "${KENATO:?set absolute path to the Draft research checkout}"
NINJA="$SRC/third_party/ninja/ninja"
TARGET=libjingle_peerconnection_so.so
"$NINJA" --version > "$E/ninja-version.txt"
"$NINJA" -C "$OUT" -t query "$TARGET" > "$E/query.txt"
"$NINJA" -C "$OUT" -t commands -s "$TARGET" > "$E/command.txt"
cp "$OUT/args.gn" "$E/args.gn"
python3 "$KENATO/scripts/capture_m5_m160_link_evidence.py" \
  --source-root "$SRC" --build-dir "$OUT" --aar "$E/baseline.aar" \
  --query "$E/query.txt" --command "$E/command.txt" --output "$E/link-edge.json"
```

Freeze the build tree while collecting. The offline collector does not run Ninja, build scripts or JNI, does not extract archives, bounds reads, checks ELF64 LE AArch64 ET_DYN headers and exact build-to-AAR member hashes, separates explicit/implicit/order-only inputs, and refuses to read graph inputs that resolve outside the source root. An unresolved outside-root toolchain or generated input remains OPEN, not an exclusion. It is not a complete ELF parser, full ZIP validator, source attestation, complete build graph parser or a linker command interpreter. It only hashes the supplied query/command/map/rsp evidence; the operator must retain those files and prove that they correspond to the same frozen build. A zero exit means local inventory consistency, not equality with the publisher or VEX.

## Actual linker invocation, response file and map

Before any re-link, retain the original local AAR, final ELF, unstripped ELF if present, query/command, build.ninja and included Ninja files, args.gn, build logs and hashes. Compare local AAR member hashes with the published reference, not just ZIP timestamps. Preserve the baseline separately.

Determine the actual solink edge from its query, not a filename heuristic. In the disposable research workspace, reproduce only that link using the reviewed Ninja invocation with verbose output and -d keeprsp (confirm supported by the bundled Ninja). A deliberate relink may be necessary to obtain the response file; preserve both baseline and relink results, record the exact reason, command, input hashes and outputs. No eval of Ninja output or unreviewed response file. Capture any nested response files, linker scripts, sysroot/runtime libraries, archive/member inventories and actual executed linker arguments. An instrumented map run must be separate: inspect the actual compiler-driver/linker wrapper and add the appropriate map flag for that invocation (for clang driver, -Wl,-Map=<local-file>; for direct lld, -Map=<local-file>). Do not blindly append it to a Ninja or wrapper command. Record the instrumentation diff and compare the resulting stripped ELF against the baseline and published ELF. If bytes differ, the map is only for the instrumented build; never transfer final conclusions to the published ELF without reviewed equivalence evidence. The collector accepts --response and --link-map for local hash inventory, not attestation.

Review map/archive/member selection and LTO/GC behavior against source and actual link artifacts. A GN target, Ninja input path or archive name alone does not establish surviving linked code. Require every runtime and external linker input to be accounted for. If the producer can supply existing exact run 46812764061 linker inputs, rsp files, maps and toolchain/source binding, prefer them over an expensive duplicate build.

## Dispositions

- CVE-2026-121129 (Blink renderer) and CVE-2026-141858 (Chromium services/network): source scope mapped, final published-binary VEX under investigation. Missing DT_NEEDED or compile-log names are insufficient. Compare all relevant exact fix paths with actual link/member closure and review equivalent code before final disposition.
- G722: original CMU/Bellcore grant unresolved. Historical downstream Sippy and PJSIP evidence is corroboration, not an exact-source grant. The 2009 FFmpeg discussion (https://ffmpeg.org/pipermail/ffmpeg-devel/2009-March/073732.html) points to downstream SpanDSP LGPL distribution but does not establish the original grant or WebRTC terms. Keep NOASSERTION. No codec-negotiation workaround as a substitute for removal from distributed ELF. If a separate G722-free experiment is needed, review the exact GN targets, encoder/decoder factories and native/Java references first; prove actual removal with link/member and ELF evidence, re-evaluate codecs and NOTICE. No assumed GN toggle, no production change.
- Vendor-provided historical proxy lifetime correction (issues/closed/0029-bug-fix-android-proxy-context-destruction-order.md blob f4cb33e432eec21ae6cf845eea9c1db0c119e524) reports 104 passing M151-era test executions and a specific destructor-order disassembly; it does not prove M160's NONE allocator/thread/environment path safe.

## Local validation of the collector (2026-12-04)

Six offline unit tests and Python compilation PASS. A real synthetic AArch64 ET_DYN fixture built using local Ninja/Clang/LLD (no WebRTC code) verified exact 2192-byte ELF/AAR-member identity, one hashed object and an 1873-byte map digest; published hashes correctly did not match; all provenance/VEX/vendor flags false. This checks only the collector interface. Full WebRTC build NOT RUN: current local container cannot resolve github.com, has approximately 30 GiB free disk and 5.8 GiB RAM. No production or research vendor binaries have been executed.

Next: obtain original producer link evidence or execute the above baseline in a separately authorized isolated VM; preserve actual response/map provenance and independent review. No automatic CI full native-build job is added.

## Optional factory-only G722 experiment — not removal proof

The exact research proposal is [m160-g722-factory-only.patch](research/m160-g722-factory-only.patch), 2706 bytes, Git blob 0de45aefa425c5492d9503baccdd74a3138e4f24, SHA256 6629b6ba9dbc200fb5f6e81e38d931d106d630402226a4e696b806f11e925110. It is not applied by any workflow. Keep the unmodified baseline and evidence intact; use a separate disposable source/build tree and do not install or distribute the result.

Before applying, confirm exact upstream revision and the producer patch set, and verify these full SHA256 preimages and expected postimages:

| Source path | Preimage | Postimage |
|---|---|---|
| api/audio_codecs/BUILD.gn | b881e4d570c9232edf1d9df4c4b5472ba227f731a3078cb30b4eef899a0681a3 | 32db979c352ca136afe9e6711959c3a64626aea18edfd848101efaa7db5f7f7e |
| api/audio_codecs/builtin_audio_decoder_factory.cc | c2e7e76ed6ec9274d5641a460c7953be91492436c311911043d732c1e9c598ce | 4d24cd0ad9fcb85ae3381aa4ef649c5e21c23cfcc27ed4425f6aa8ad1c26fc9f |
| api/audio_codecs/builtin_audio_encoder_factory.cc | df87c93868441058e701c5862ab41868dee5289897023e85e21ff7fe2505a109 | 1b5330e07141a60ca7d0400b47e760825c022ceed61b0fcc94b803f80eff0066 |

Run git apply --check against the reviewed experiment checkout before applying the exact patch; stop on mismatch, do not use three-way/fuzzy recovery. Record the diff and verify postimage hashes. Exact source-only forward/reverse replay passed on independently recovered snapshots, not a producer-patched checkout.

Use the same pinned GN/toolchain inputs as the baseline, inspect all actual reverse dependencies and generated JNI references, then record evaluated GN graph and actual link response/map, archive/member selection and final ELF. G722 may remain via other paths; symbol absence or negotiation changes are insufficient. Compare remaining codec functionality and regenerated NOTICE; do not remove notices solely because factory entries are gone. Legal clearance of the distributed artifact, both final binary VEX decisions and the independent review remain required. No claim that this patch compiles, excludes all G722 code, fixes proxy lifetime, or clears M160.
