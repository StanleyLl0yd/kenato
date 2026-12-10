#!/usr/bin/env bash
# Disposable upstream build, not a release or native runtime authorization.
set -euo pipefail
umask 077
export DEPOT_TOOLS_UPDATE=0 DEPOT_TOOLS_METRICS=0
export GIT_TERMINAL_PROMPT=0
export LC_ALL=C.UTF-8
readonly UPSTREAM=af168e84bf68c2224eb4646cb142d0552276cf8e
readonly DEPOT=a3d64b95060cc249bf65843c0fc9693a0f267bf5
KENATO="$(cd "$(dirname "$0")/.." && pwd -P)"
: "${RUNNER_TEMP:?Use an isolated disposable build environment}"
test -d "$RUNNER_TEMP"
ROOT="$(mktemp -d "$RUNNER_TEMP/kenato-upstream.XXXXXXXX")"
E="$KENATO/upstream-webrtc-evidence"
mkdir -m 700 "$E"
stage=setup
cleanup() {
  local rc=$?
  trap - EXIT
  printf 'stage=%s\nexit_code=%s\n' "$stage" "$rc" > "$E/exit-status.txt"
  df -h "$ROOT" > "$E/disk-final.txt" || true
  rm -rf -- "$ROOT"
  exit "$rc"
}
trap cleanup EXIT
printf 'kenato_checkout=%s\nupstream=%s\ndepot_tools=%s\nstatus=BUILD_ONLY_NOT_APPROVAL\n' \
  "$(git -C "$KENATO" rev-parse HEAD)" "$UPSTREAM" "$DEPOT" > "$E/source.txt"
df -h "$ROOT" > "$E/disk-initial.txt"
uname -a > "$E/host.txt"
cat /etc/os-release >> "$E/host.txt"
dpkg-query -W > "$E/host-packages.txt"
test "$(df -Pk "$ROOT" | awk 'NR==2 {print $4}')" -ge 31457280

stage=depot_tools

git init -q "$ROOT/depot_tools"
git -C "$ROOT/depot_tools" remote add origin https://chromium.googlesource.com/chromium/tools/depot_tools.git
git -C "$ROOT/depot_tools" fetch --no-tags --depth=1 origin "$DEPOT"
git -C "$ROOT/depot_tools" checkout --detach FETCH_HEAD
test "$(git -C "$ROOT/depot_tools" rev-parse HEAD)" = "$DEPOT"
export PATH="$ROOT/depot_tools:$PATH"
mkdir "$ROOT/checkout"
cd "$ROOT/checkout"
cat > .gclient <<'GCLIENT'
solutions = [{
    "name": "src",
    "url": "https://webrtc.googlesource.com/src.git",
    "managed": False,
    "custom_deps": {},
}]
target_os = ["android"]
GCLIENT
cp .gclient "$E/gclient-config.txt"
stage=dependency_sync
gclient sync --no-history --nohooks --revision "src@$UPSTREAM" --jobs 4 2>&1 | tee "$E/sync.log"
test "$(git -C src rev-parse HEAD)" = "$UPSTREAM"
git -C src diff --exit-code HEAD --
stage=dependency_hooks
gclient runhooks 2>&1 | tee "$E/hooks.log"
test "$(git -C src rev-parse HEAD)" = "$UPSTREAM"
test "$(git -C "$ROOT/depot_tools" rev-parse HEAD)" = "$DEPOT"
git -C src diff --exit-code HEAD --
gclient revinfo -a > "$E/dependency-revisions.txt"
df -h "$ROOT" > "$E/disk-after-sync.txt"
cd src
cp DEPS "$E/upstream-DEPS.txt"
cp LICENSE "$E/upstream-LICENSE.txt"
cp PATENTS "$E/upstream-PATENTS.txt"
stage=local_source_evidence
mkdir "$E/jni-lifetime-source" "$E/ndk-crt-evidence"
for path in \
  sdk/android/api/org/webrtc/DataChannel.java \
  sdk/android/api/org/webrtc/PeerConnection.java \
  sdk/android/src/jni/pc/data_channel.cc \
  sdk/android/src/jni/pc/data_channel.h \
  sdk/android/src/jni/pc/peer_connection.cc \
  sdk/android/src/jni/pc/peer_connection.h; do
  name="$(basename "$path")"
  test -f "$path" && test ! -L "$path"
  test "$(stat -c %s "$path")" -le 1048576
  git show "HEAD:$path" > "$E/jni-lifetime-source/$name"
  cmp "$path" "$E/jni-lifetime-source/$name"
  printf '%s %s\n' "$(git rev-parse "HEAD:$path")" "$path" >> "$E/jni-lifetime-source/git-objects.txt"
done
(
  cd "$E/jni-lifetime-source"
  sha256sum -- *.java *.cc *.h > SHA256SUMS
)
ndk="$PWD/third_party/android_toolchain/ndk"
ndk_pin='src/third_party/android_toolchain/ndk:chromium/third_party/android_toolchain/android_toolchain/${platform}: https://chrome-infra-packages.appspot.com/p/chromium/third_party/android_toolchain/android_toolchain/linux-amd64/+/-33zVUIjuaq6ZsJfN7ldhELUrkVuY1knWj8x7E500i0C'
grep -Fx "$ndk_pin" "$E/dependency-revisions.txt" > "$E/ndk-crt-evidence/package-pin.txt"
for name in source.properties NOTICE NOTICE.toolchain; do
  if test -f "$ndk/$name" && test ! -L "$ndk/$name" &&
    test "$(stat -c %s "$ndk/$name")" -gt 0 &&
    test "$(stat -c %s "$ndk/$name")" -le 4194304; then
    cp "$ndk/$name" "$E/ndk-crt-evidence/$name"
    (cd "$E/ndk-crt-evidence"; sha256sum -- "$name" >> SHA256SUMS)
  else
    printf 'MISSING_OR_INVALID %s\n' "$name" >> "$E/ndk-crt-evidence/missing.txt"
  fi
done
crt_root="$ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/aarch64-linux-android/23"
for name in crtbegin_so.o crtend_so.o; do
  test -f "$crt_root/$name" && test ! -L "$crt_root/$name"
  (cd "$crt_root"; sha256sum -- "$name" >> "$E/ndk-crt-evidence/crt-object-sha256.txt")
done
printf '%s\n' 'SOURCE_AND_TOOLCHAIN_EVIDENCE_ONLY; NDK notice and JNI ownership review pending.' > "$E/ndk-crt-evidence/scope.txt"
stage=source_patch
patch="$KENATO/docs/development/research/m160-g722-factory-only.patch"
echo "6629b6ba9dbc200fb5f6e81e38d931d106d630402226a4e696b806f11e925110  $patch" | sha256sum -c -
sha256sum -c <<'HASHES'
b881e4d570c9232edf1d9df4c4b5472ba227f731a3078cb30b4eef899a0681a3  api/audio_codecs/BUILD.gn
c2e7e76ed6ec9274d5641a460c7953be91492436c311911043d732c1e9c598ce  api/audio_codecs/builtin_audio_decoder_factory.cc
df87c93868441058e701c5862ab41868dee5289897023e85e21ff7fe2505a109  api/audio_codecs/builtin_audio_encoder_factory.cc
HASHES
git apply --check "$patch"
git apply "$patch"
sha256sum -c <<'HASHES'
32db979c352ca136afe9e6711959c3a64626aea18edfd848101efaa7db5f7f7e  api/audio_codecs/BUILD.gn
4d24cd0ad9fcb85ae3381aa4ef649c5e21c23cfcc27ed4425f6aa8ad1c26fc9f  api/audio_codecs/builtin_audio_decoder_factory.cc
1b5330e07141a60ca7d0400b47e760825c022ceed61b0fcc94b803f80eff0066  api/audio_codecs/builtin_audio_encoder_factory.cc
HASHES
# Correct the demonstrated missing JNI Java classes using the exact M160
# build-only fix. Both build files are in different Git repositories.
stage=jni_packaging_patch
jni_patch="$KENATO/docs/development/research/m160-android-jni-packaging.patch"
# The vendor index prefixes describe its patched tree, not necessarily
# pristine upstream. Bind the real preimages to full exact upstream Git blobs.
# Keep diagnostics for every checked identity and strict patch application.
check_eq() {
  local name="$1" actual="$2" expected="$3"
  printf '%s actual=%s expected=%s\n' "$name" "$actual" "$expected" | tee -a "$E/jni-patch-identities.txt"
  test "$actual" = "$expected"
}
check_eq patch "$(git hash-object "$jni_patch")" c91c4e43686ff4038830f42542b8ee0c4feff63c
check_eq third_party_HEAD "$(git -C third_party rev-parse HEAD)" 25b02f67ef06630fe75ed7aac886333f3e48099e
check_eq upstream_sdk_preimage "$(git hash-object sdk/android/BUILD.gn)" "$(git rev-parse HEAD:sdk/android/BUILD.gn)"
check_eq upstream_jni_zero_preimage "$(git hash-object third_party/jni_zero/BUILD.gn)" "$(git -C third_party rev-parse HEAD:jni_zero/BUILD.gn)"
git -C third_party diff --exit-code HEAD --
# The vendor SDK hunk was based on its already patched GN file; it does not
# apply to pristine M160. Adapt only its build logic, keeping upstream deps.
cp sdk/android/BUILD.gn "$E/upstream-sdk-BUILD.gn"
cp third_party/jni_zero/BUILD.gn "$E/upstream-jni-zero-BUILD.gn"
python3 "$KENATO/scripts/adapt_upstream_webrtc_jni.py" \
  --sdk sdk/android/BUILD.gn --jni third_party/jni_zero/BUILD.gn \
  2>&1 | tee "$E/jni-adaptation.txt"
sdk_post="$(git hash-object sdk/android/BUILD.gn)"
jni_post="$(git hash-object third_party/jni_zero/BUILD.gn)"
printf 'sdk_postimage=%s\njni_zero_postimage=%s\n' "$sdk_post" "$jni_post" | tee -a "$E/jni-patch-identities.txt"
# Sixth run established the exact complete Java packaging postimage.
check_eq sdk_complete_postimage "$sdk_post" 2f42c008c4462b902c0c73779646d4496d00f460
check_eq jni_complete_postimage "$jni_post" 5fd3471977816d1a3c4d96cc53af7355168978db
# Ask the actual LLD invocation to emit a section/member map without changing
# runtime code. Restrict the added flag to the exact shared-library target.
stage=link_map_setup
python3 - <<'PY'
from pathlib import Path
p = Path("sdk/android/BUILD.gn")
s = p.read_text(encoding="utf-8")
anchor = '  rtc_shared_library("libjingle_peerconnection_so") {\n'
start = s.index(anchor)
end = s.index("\n  }\n", start)
target = s[start:end]
flag = '      "-Wl,--build-id",\n'
if s.count(anchor) != 1 or target.count(flag) != 1:
    raise ValueError("Unexpected shared-library build target")
p.write_text(s[:start] + target.replace(flag, flag + '      "-Wl,-Map=kenato-libjingle-link.map",\n', 1) + s[end:], encoding="utf-8")
PY
test "$(git -C third_party diff --name-only HEAD --)" = jni_zero/BUILD.gn
git diff --binary HEAD -- > "$E/actual-source.patch"
git -C third_party diff --binary HEAD -- > "$E/actual-third-party.patch"
test "$(git diff --name-only HEAD -- | wc -l)" -eq 4
cp "$KENATO/docs/development/research/m160-android-jni-packaging.LICENSE" "$E/packaging-patch-LICENSE"
cp "$KENATO/docs/development/research/m160-android-jni-packaging.NOTICE" "$E/packaging-patch-NOTICE"
sha256sum tools_webrtc/android/build_aar.py DEPS > "$E/build-inputs.sha256"
python3 tools_webrtc/android/build_aar.py --help > "$E/build-help.txt"

# Only upstream's Android build system, with reviewed build-only JNI correction.
# No publisher proxy/runtime patches, remote build,
# signing, native execution, or application dependency/permission changes.
stage=compile
mkdir "$ROOT/output"
python3 tools_webrtc/android/build_aar.py \
  --build-dir "$PWD/out_kenato" --output "$ROOT/output/libwebrtc.aar" \
  --arch arm64-v8a --extra-gn-args \
  rtc_include_tests=false rtc_build_examples=false rtc_build_tools=false \
  rtc_use_h264=false rtc_use_perfetto=false use_rtti=true is_java_debug=false \
  symbol_level=0 \
  2>&1 | tee "$E/build.log"

OUT="$PWD/out_kenato/arm64-v8a"
stage=artifact_inventory
# Record the AAR identity before any later validation can reject it.
sha256sum "$ROOT/output/libwebrtc.aar" > "$E/output.sha256"
# Retain generated licensing evidence outside the candidate binary.
find "$ROOT/output" -maxdepth 1 -type f -printf '%f\n' | sort > "$E/output-files.txt"
license_count=0
for name in THIRD_PARTY_LICENSES.md LICENSE.md NOTICE; do
  if test -f "$ROOT/output/$name" && test ! -L "$ROOT/output/$name"; then
    cp "$ROOT/output/$name" "$E/generated-$name"
    license_count=$((license_count + 1))
  fi
done
printf "%s\n" "$license_count" > "$E/generated-license-count.txt"
sha256sum "$OUT/libjingle_peerconnection_so.so" >> "$E/output.sha256"
stage=dependency_graph
cp "$OUT/args.gn" "$E/args.gn"
python3 "$ROOT/depot_tools/gn.py" desc "$OUT" //sdk/android:libjingle_peerconnection_so deps --all > "$E/native-gn-deps.txt"
python3 "$ROOT/depot_tools/gn.py" desc "$OUT" //sdk/android:libwebrtc deps --all > "$E/java-gn-deps.txt"
# Run the DEPS-pinned binary directly. The first build's PATH-selected
# depot_tools Ninja wrapper failed bootstrap, although Siso compiled successfully.
capture_link() {
  local ninja="$PWD/third_party/ninja/ninja"
  local target=libjingle_peerconnection_so.so
  local rule
  test -x "$ninja" || return 1
  "$ninja" --version > "$E/ninja-version.txt" || return
  sha256sum "$ninja" > "$E/ninja-binary.sha256" || return
  "$ninja" -C "$OUT" -t query "$target" > "$E/ninja-query.txt" 2> "$E/ninja-query.stderr" || return
  rule="$(sed -n 's/^  input: \([^[:space:]]\+\)$/\1/p' "$E/ninja-query.txt")"
  [[ "$rule" =~ ^[a-zA-Z0-9_.-]+$ && "$rule" != phony ]] || return 1
  "$ninja" -C "$OUT" -t commands -s "$target" > "$E/ninja-command.txt" || return
  "$ninja" -C "$OUT" -t compdb -x "$rule" > "$ROOT/compdb.json" || return
  # compdb -x expands Ninja's generated response-file content. This is
  # graph-derived, not the actual linker rsp or a recorded execution.
  python3 - "$ROOT/compdb.json" "$OUT" "$E/ninja-expanded-command.txt" <<'PY' || return
import json
from pathlib import Path
import sys
source, directory, output = map(Path, sys.argv[1:])
if not 0 < source.stat().st_size <= 32 * 1024 * 1024:
    raise ValueError("Unexpected compilation database size")
target = "libjingle_peerconnection_so.so"
rows = json.loads(source.read_text(encoding="utf-8"))
matches = [row for row in rows
           if Path(row.get("output", "")).as_posix() == target]
if len(matches) != 1 or Path(matches[0]["directory"]).resolve() != directory.resolve():
    raise ValueError("Expected one exact local link edge")
command = matches[0]["command"]
if not isinstance(command, str) or target not in command or not 0 < len(command) <= 8 * 1024 * 1024:
    raise ValueError("Invalid generated link command")
output.write_text(command + "\n", encoding="utf-8")
PY
  python3 "$KENATO/scripts/capture_m5_m160_link_evidence.py" \
    --source-root "$PWD" --build-dir "$OUT" --aar "$ROOT/output/libwebrtc.aar" \
    --query "$E/ninja-query.txt" --command "$E/ninja-expanded-command.txt" \
    --output "$E/link-edge.json" || return
}
stage=link_inventory
link_rc=0
capture_link || link_rc=$?
printf 'exit_code=%s\nscope=GRAPH_DERIVED_LINK_EDGE_NOT_FULL_CLOSURE\n' "$link_rc" > "$E/link-status.txt"
stage=elf_inventory
readelf -W -h -l -d --dyn-syms "$OUT/libjingle_peerconnection_so.so" > "$E/elf-readelf.txt"
python3 "$KENATO/scripts/inspect_upstream_webrtc_aar.py" \
  "$ROOT/output/libwebrtc.aar" "$OUT" "$E/aar-inventory.json"
# Verify internal Java class closure independently from the JNI/ELF inventory.
stage=java_closure
java_rc=0
python3 "$KENATO/scripts/verify_upstream_webrtc_java.py" \
  "$ROOT/output/libwebrtc.aar" "$E/java-class-closure.json" || java_rc=$?
printf '%s\n' "$java_rc" > "$E/java-closure-exit-code.txt"
stage=linked_member_evidence
# Require exact native equivalence to the sixth build, not a new unreviewed ELF.
printf '%s  %s\n' fb630b08fc2b445ea6cba098040054abc9a6fb851dc0ad2a4557eb591dc809b8 "$OUT/libjingle_peerconnection_so.so" | sha256sum -c -
map="$OUT/kenato-libjingle-link.map"
test -f "$map" && test ! -L "$map"
test "$(stat -c %s "$map")" -gt 0 && test "$(stat -c %s "$map")" -le 134217728
cp "$map" "$E/actual-link.map"
nm_tool="$PWD/third_party/llvm-build/Release+Asserts/bin/llvm-nm"
test -x "$nm_tool"
sha256sum "$nm_tool" > "$E/llvm-nm.sha256"
"$nm_tool" --defined-only --demangle "$OUT/lib.unstripped/libjingle_peerconnection_so.so" > "$ROOT/defined-symbols.txt"
test -s "$ROOT/defined-symbols.txt"
sha256sum "$ROOT/defined-symbols.txt" > "$E/defined-symbols.sha256"
wc -l "$ROOT/defined-symbols.txt" > "$E/defined-symbol-count.txt"
# Preserve matching symbols and map lines separately from harmless text labels.
for kind in map symbols; do
  if test "$kind" = map; then input="$map"; else input="$ROOT/defined-symbols.txt"; fi
  rc=0
  grep -iE 'g722' "$input" > "$E/g722-$kind-matches.txt" || rc=$?
  test "$rc" -le 1
done
# Static public Java API inspection for the existing M160VoiceMedia adapter.
# No class loading or native execution, not a replacement for Android compilation.
stage=java_api_inventory
jar="$OUT/lib.java/sdk/android/libwebrtc.jar"
javap -classpath "$jar" -public -s \
  org.webrtc.DataChannel org.webrtc.IceCandidate org.webrtc.Logging \
  org.webrtc.LoggingConfig 'org.webrtc.LoggingConfig$Builder' \
  org.webrtc.MediaConstraints org.webrtc.MediaStreamTrack 'org.webrtc.MediaStreamTrack$MediaType' \
  org.webrtc.PeerConnection 'org.webrtc.PeerConnection$Observer' 'org.webrtc.PeerConnection$RTCConfiguration' \
  'org.webrtc.PeerConnection$SdpSemantics' 'org.webrtc.PeerConnection$BundlePolicy' \
  'org.webrtc.PeerConnection$RtcpMuxPolicy' 'org.webrtc.PeerConnection$ContinualGatheringPolicy' \
  'org.webrtc.PeerConnection$IceGatheringState' 'org.webrtc.PeerConnection$PeerConnectionState' \
  org.webrtc.PeerConnectionFactory 'org.webrtc.PeerConnectionFactory$Builder' \
  'org.webrtc.PeerConnectionFactory$InitializationOptions' 'org.webrtc.PeerConnectionFactory$InitializationOptions$Builder' \
  'org.webrtc.PeerConnectionFactory$Options' org.webrtc.RtpTransceiver \
  'org.webrtc.RtpTransceiver$RtpTransceiverInit' 'org.webrtc.RtpTransceiver$RtpTransceiverDirection' \
  org.webrtc.RtpCapabilities 'org.webrtc.RtpCapabilities$CodecCapability' \
  org.webrtc.SdpObserver org.webrtc.SessionDescription 'org.webrtc.SessionDescription$Type' \
  org.webrtc.AudioSource org.webrtc.AudioTrack org.webrtc.audio.JavaAudioDeviceModule \
  'org.webrtc.audio.JavaAudioDeviceModule$Builder' \
  > "$E/kenato-media-java-api.txt" 2> "$E/kenato-media-java-api.stderr" || true
# Retain a diagnostic inventory even if a vendor-only class is absent.
test -s "$E/kenato-media-java-api.txt"
stage=final_gates
test "$license_count" -gt 0
git diff --binary HEAD -- | cmp - "$E/actual-source.patch"
git -C third_party diff --binary HEAD -- | cmp - "$E/actual-third-party.patch"
test "$(git -C third_party rev-parse HEAD)" = 25b02f67ef06630fe75ed7aac886333f3e48099e
test "$(git rev-parse HEAD)" = "$UPSTREAM"
grep_status=0
grep -iE 'g722' "$E/native-gn-deps.txt" "$E/java-gn-deps.txt" > "$E/g722-graph-matches.txt" || grep_status=$?
case "$grep_status" in
  0) echo "G722 still present in evaluated GN closure; stop." >&2; exit 1 ;;
  1) ;;
  *) echo "G722 graph inspection failed; stop." >&2; exit "$grep_status" ;;
esac
test "$link_rc" -eq 0
test "$java_rc" -eq 0
stage=notice_package
python3 "$KENATO/scripts/upstream_webrtc_supplemental_notices.py" "$PWD" "$E/supplemental-notices"
# Candidate packaging for the existing Kenato notice path only. No redistribution.
python3 "$KENATO/scripts/package_upstream_webrtc_notice.py" \
  "$ROOT/output/libwebrtc.aar" "$ROOT/output/LICENSE.md" \
  "$ROOT/output/kenato-upstream-local.aar" "$E/derived-aar-inventory.json" \
  "$E/upstream-PATENTS.txt" "$E/packaging-patch-NOTICE" "$E/packaging-patch-LICENSE" \
  "$E/supplemental-notices"
# Keep the exact package only on this disposable runner for the following
# compile-only application probe. The public artifact contains evidence only.
stage=local_probe_handoff
mkdir -m 700 "$RUNNER_TEMP/kenato-upstream-local"
cp "$ROOT/output/kenato-upstream-local.aar" "$RUNNER_TEMP/kenato-upstream-local/kenato-upstream-local.aar"
stage=complete
printf '%s\n' 'BUILT_STATIC_CANDIDATE_ONLY; no native, license, CVE or release approval.' > "$E/result.txt"
# The unapproved AAR stays on this ephemeral runner. Only evidence is uploaded.
{platform}: https://chrome-infra-packages.appspot.com/p/chromium/third_party/android_toolchain/android_toolchain/linux-amd64/+/-33zVUIjuaq6ZsJfN7ldhELUrkVuY1knWj8x7E500i0C'
grep -Fx "$ndk_pin" "$E/dependency-revisions.txt" > "$E/ndk-crt-evidence/package-pin.txt"
for name in source.properties NOTICE NOTICE.toolchain; do
  if test -f "$ndk/$name" && test ! -L "$ndk/$name" &&
    test "$(stat -c %s "$ndk/$name")" -gt 0 &&
    test "$(stat -c %s "$ndk/$name")" -le 4194304; then
    cp "$ndk/$name" "$E/ndk-crt-evidence/$name"
    (cd "$E/ndk-crt-evidence"; sha256sum -- "$name" >> SHA256SUMS)
  else
    printf 'MISSING_OR_INVALID %s\n' "$name" >> "$E/ndk-crt-evidence/missing.txt"
  fi
done
crt_root="$ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/aarch64-linux-android/23"
for name in crtbegin_so.o crtend_so.o; do
  test -f "$crt_root/$name" && test ! -L "$crt_root/$name"
  (cd "$crt_root"; sha256sum -- "$name" >> "$E/ndk-crt-evidence/crt-object-sha256.txt")
done
printf '%s\n' 'SOURCE_AND_TOOLCHAIN_EVIDENCE_ONLY; NDK notice and JNI ownership review pending.' > "$E/ndk-crt-evidence/scope.txt"
stage=source_patch
patch="$KENATO/docs/development/research/m160-g722-factory-only.patch"
echo "6629b6ba9dbc200fb5f6e81e38d931d106d630402226a4e696b806f11e925110  $patch" | sha256sum -c -
sha256sum -c <<'HASHES'
b881e4d570c9232edf1d9df4c4b5472ba227f731a3078cb30b4eef899a0681a3  api/audio_codecs/BUILD.gn
c2e7e76ed6ec9274d5641a460c7953be91492436c311911043d732c1e9c598ce  api/audio_codecs/builtin_audio_decoder_factory.cc
df87c93868441058e701c5862ab41868dee5289897023e85e21ff7fe2505a109  api/audio_codecs/builtin_audio_encoder_factory.cc
HASHES
git apply --check "$patch"
git apply "$patch"
sha256sum -c <<'HASHES'
32db979c352ca136afe9e6711959c3a64626aea18edfd848101efaa7db5f7f7e  api/audio_codecs/BUILD.gn
4d24cd0ad9fcb85ae3381aa4ef649c5e21c23cfcc27ed4425f6aa8ad1c26fc9f  api/audio_codecs/builtin_audio_decoder_factory.cc
1b5330e07141a60ca7d0400b47e760825c022ceed61b0fcc94b803f80eff0066  api/audio_codecs/builtin_audio_encoder_factory.cc
HASHES
# Correct the demonstrated missing JNI Java classes using the exact M160
# build-only fix. Both build files are in different Git repositories.
stage=jni_packaging_patch
jni_patch="$KENATO/docs/development/research/m160-android-jni-packaging.patch"
# The vendor index prefixes describe its patched tree, not necessarily
# pristine upstream. Bind the real preimages to full exact upstream Git blobs.
# Keep diagnostics for every checked identity and strict patch application.
check_eq() {
  local name="$1" actual="$2" expected="$3"
  printf '%s actual=%s expected=%s\n' "$name" "$actual" "$expected" | tee -a "$E/jni-patch-identities.txt"
  test "$actual" = "$expected"
}
check_eq patch "$(git hash-object "$jni_patch")" c91c4e43686ff4038830f42542b8ee0c4feff63c
check_eq third_party_HEAD "$(git -C third_party rev-parse HEAD)" 25b02f67ef06630fe75ed7aac886333f3e48099e
check_eq upstream_sdk_preimage "$(git hash-object sdk/android/BUILD.gn)" "$(git rev-parse HEAD:sdk/android/BUILD.gn)"
check_eq upstream_jni_zero_preimage "$(git hash-object third_party/jni_zero/BUILD.gn)" "$(git -C third_party rev-parse HEAD:jni_zero/BUILD.gn)"
git -C third_party diff --exit-code HEAD --
# The vendor SDK hunk was based on its already patched GN file; it does not
# apply to pristine M160. Adapt only its build logic, keeping upstream deps.
cp sdk/android/BUILD.gn "$E/upstream-sdk-BUILD.gn"
cp third_party/jni_zero/BUILD.gn "$E/upstream-jni-zero-BUILD.gn"
python3 "$KENATO/scripts/adapt_upstream_webrtc_jni.py" \
  --sdk sdk/android/BUILD.gn --jni third_party/jni_zero/BUILD.gn \
  2>&1 | tee "$E/jni-adaptation.txt"
sdk_post="$(git hash-object sdk/android/BUILD.gn)"
jni_post="$(git hash-object third_party/jni_zero/BUILD.gn)"
printf 'sdk_postimage=%s\njni_zero_postimage=%s\n' "$sdk_post" "$jni_post" | tee -a "$E/jni-patch-identities.txt"
# Sixth run established the exact complete Java packaging postimage.
check_eq sdk_complete_postimage "$sdk_post" 2f42c008c4462b902c0c73779646d4496d00f460
check_eq jni_complete_postimage "$jni_post" 5fd3471977816d1a3c4d96cc53af7355168978db
# Ask the actual LLD invocation to emit a section/member map without changing
# runtime code. Restrict the added flag to the exact shared-library target.
stage=link_map_setup
python3 - <<'PY'
from pathlib import Path
p = Path("sdk/android/BUILD.gn")
s = p.read_text(encoding="utf-8")
anchor = '  rtc_shared_library("libjingle_peerconnection_so") {\n'
start = s.index(anchor)
end = s.index("\n  }\n", start)
target = s[start:end]
flag = '      "-Wl,--build-id",\n'
if s.count(anchor) != 1 or target.count(flag) != 1:
    raise ValueError("Unexpected shared-library build target")
p.write_text(s[:start] + target.replace(flag, flag + '      "-Wl,-Map=kenato-libjingle-link.map",\n', 1) + s[end:], encoding="utf-8")
PY
test "$(git -C third_party diff --name-only HEAD --)" = jni_zero/BUILD.gn
git diff --binary HEAD -- > "$E/actual-source.patch"
git -C third_party diff --binary HEAD -- > "$E/actual-third-party.patch"
test "$(git diff --name-only HEAD -- | wc -l)" -eq 4
cp "$KENATO/docs/development/research/m160-android-jni-packaging.LICENSE" "$E/packaging-patch-LICENSE"
cp "$KENATO/docs/development/research/m160-android-jni-packaging.NOTICE" "$E/packaging-patch-NOTICE"
sha256sum tools_webrtc/android/build_aar.py DEPS > "$E/build-inputs.sha256"
python3 tools_webrtc/android/build_aar.py --help > "$E/build-help.txt"

# Only upstream's Android build system, with reviewed build-only JNI correction.
# No publisher proxy/runtime patches, remote build,
# signing, native execution, or application dependency/permission changes.
stage=compile
mkdir "$ROOT/output"
python3 tools_webrtc/android/build_aar.py \
  --build-dir "$PWD/out_kenato" --output "$ROOT/output/libwebrtc.aar" \
  --arch arm64-v8a --extra-gn-args \
  rtc_include_tests=false rtc_build_examples=false rtc_build_tools=false \
  rtc_use_h264=false rtc_use_perfetto=false use_rtti=true is_java_debug=false \
  symbol_level=0 \
  2>&1 | tee "$E/build.log"

OUT="$PWD/out_kenato/arm64-v8a"
stage=artifact_inventory
# Record the AAR identity before any later validation can reject it.
sha256sum "$ROOT/output/libwebrtc.aar" > "$E/output.sha256"
# Retain generated licensing evidence outside the candidate binary.
find "$ROOT/output" -maxdepth 1 -type f -printf '%f\n' | sort > "$E/output-files.txt"
license_count=0
for name in THIRD_PARTY_LICENSES.md LICENSE.md NOTICE; do
  if test -f "$ROOT/output/$name" && test ! -L "$ROOT/output/$name"; then
    cp "$ROOT/output/$name" "$E/generated-$name"
    license_count=$((license_count + 1))
  fi
done
printf "%s\n" "$license_count" > "$E/generated-license-count.txt"
sha256sum "$OUT/libjingle_peerconnection_so.so" >> "$E/output.sha256"
stage=dependency_graph
cp "$OUT/args.gn" "$E/args.gn"
python3 "$ROOT/depot_tools/gn.py" desc "$OUT" //sdk/android:libjingle_peerconnection_so deps --all > "$E/native-gn-deps.txt"
python3 "$ROOT/depot_tools/gn.py" desc "$OUT" //sdk/android:libwebrtc deps --all > "$E/java-gn-deps.txt"
# Run the DEPS-pinned binary directly. The first build's PATH-selected
# depot_tools Ninja wrapper failed bootstrap, although Siso compiled successfully.
capture_link() {
  local ninja="$PWD/third_party/ninja/ninja"
  local target=libjingle_peerconnection_so.so
  local rule
  test -x "$ninja" || return 1
  "$ninja" --version > "$E/ninja-version.txt" || return
  sha256sum "$ninja" > "$E/ninja-binary.sha256" || return
  "$ninja" -C "$OUT" -t query "$target" > "$E/ninja-query.txt" 2> "$E/ninja-query.stderr" || return
  rule="$(sed -n 's/^  input: \([^[:space:]]\+\)$/\1/p' "$E/ninja-query.txt")"
  [[ "$rule" =~ ^[a-zA-Z0-9_.-]+$ && "$rule" != phony ]] || return 1
  "$ninja" -C "$OUT" -t commands -s "$target" > "$E/ninja-command.txt" || return
  "$ninja" -C "$OUT" -t compdb -x "$rule" > "$ROOT/compdb.json" || return
  # compdb -x expands Ninja's generated response-file content. This is
  # graph-derived, not the actual linker rsp or a recorded execution.
  python3 - "$ROOT/compdb.json" "$OUT" "$E/ninja-expanded-command.txt" <<'PY' || return
import json
from pathlib import Path
import sys
source, directory, output = map(Path, sys.argv[1:])
if not 0 < source.stat().st_size <= 32 * 1024 * 1024:
    raise ValueError("Unexpected compilation database size")
target = "libjingle_peerconnection_so.so"
rows = json.loads(source.read_text(encoding="utf-8"))
matches = [row for row in rows
           if Path(row.get("output", "")).as_posix() == target]
if len(matches) != 1 or Path(matches[0]["directory"]).resolve() != directory.resolve():
    raise ValueError("Expected one exact local link edge")
command = matches[0]["command"]
if not isinstance(command, str) or target not in command or not 0 < len(command) <= 8 * 1024 * 1024:
    raise ValueError("Invalid generated link command")
output.write_text(command + "\n", encoding="utf-8")
PY
  python3 "$KENATO/scripts/capture_m5_m160_link_evidence.py" \
    --source-root "$PWD" --build-dir "$OUT" --aar "$ROOT/output/libwebrtc.aar" \
    --query "$E/ninja-query.txt" --command "$E/ninja-expanded-command.txt" \
    --output "$E/link-edge.json" || return
}
stage=link_inventory
link_rc=0
capture_link || link_rc=$?
printf 'exit_code=%s\nscope=GRAPH_DERIVED_LINK_EDGE_NOT_FULL_CLOSURE\n' "$link_rc" > "$E/link-status.txt"
stage=elf_inventory
readelf -W -h -l -d --dyn-syms "$OUT/libjingle_peerconnection_so.so" > "$E/elf-readelf.txt"
python3 "$KENATO/scripts/inspect_upstream_webrtc_aar.py" \
  "$ROOT/output/libwebrtc.aar" "$OUT" "$E/aar-inventory.json"
# Verify internal Java class closure independently from the JNI/ELF inventory.
stage=java_closure
java_rc=0
python3 "$KENATO/scripts/verify_upstream_webrtc_java.py" \
  "$ROOT/output/libwebrtc.aar" "$E/java-class-closure.json" || java_rc=$?
printf '%s\n' "$java_rc" > "$E/java-closure-exit-code.txt"
stage=linked_member_evidence
# Require exact native equivalence to the sixth build, not a new unreviewed ELF.
printf '%s  %s\n' fb630b08fc2b445ea6cba098040054abc9a6fb851dc0ad2a4557eb591dc809b8 "$OUT/libjingle_peerconnection_so.so" | sha256sum -c -
map="$OUT/kenato-libjingle-link.map"
test -f "$map" && test ! -L "$map"
test "$(stat -c %s "$map")" -gt 0 && test "$(stat -c %s "$map")" -le 134217728
cp "$map" "$E/actual-link.map"
nm_tool="$PWD/third_party/llvm-build/Release+Asserts/bin/llvm-nm"
test -x "$nm_tool"
sha256sum "$nm_tool" > "$E/llvm-nm.sha256"
"$nm_tool" --defined-only --demangle "$OUT/lib.unstripped/libjingle_peerconnection_so.so" > "$ROOT/defined-symbols.txt"
test -s "$ROOT/defined-symbols.txt"
sha256sum "$ROOT/defined-symbols.txt" > "$E/defined-symbols.sha256"
wc -l "$ROOT/defined-symbols.txt" > "$E/defined-symbol-count.txt"
# Preserve matching symbols and map lines separately from harmless text labels.
for kind in map symbols; do
  if test "$kind" = map; then input="$map"; else input="$ROOT/defined-symbols.txt"; fi
  rc=0
  grep -iE 'g722' "$input" > "$E/g722-$kind-matches.txt" || rc=$?
  test "$rc" -le 1
done
# Static public Java API inspection for the existing M160VoiceMedia adapter.
# No class loading or native execution, not a replacement for Android compilation.
stage=java_api_inventory
jar="$OUT/lib.java/sdk/android/libwebrtc.jar"
javap -classpath "$jar" -public -s \
  org.webrtc.DataChannel org.webrtc.IceCandidate org.webrtc.Logging \
  org.webrtc.LoggingConfig 'org.webrtc.LoggingConfig$Builder' \
  org.webrtc.MediaConstraints org.webrtc.MediaStreamTrack 'org.webrtc.MediaStreamTrack$MediaType' \
  org.webrtc.PeerConnection 'org.webrtc.PeerConnection$Observer' 'org.webrtc.PeerConnection$RTCConfiguration' \
  'org.webrtc.PeerConnection$SdpSemantics' 'org.webrtc.PeerConnection$BundlePolicy' \
  'org.webrtc.PeerConnection$RtcpMuxPolicy' 'org.webrtc.PeerConnection$ContinualGatheringPolicy' \
  'org.webrtc.PeerConnection$IceGatheringState' 'org.webrtc.PeerConnection$PeerConnectionState' \
  org.webrtc.PeerConnectionFactory 'org.webrtc.PeerConnectionFactory$Builder' \
  'org.webrtc.PeerConnectionFactory$InitializationOptions' 'org.webrtc.PeerConnectionFactory$InitializationOptions$Builder' \
  'org.webrtc.PeerConnectionFactory$Options' org.webrtc.RtpTransceiver \
  'org.webrtc.RtpTransceiver$RtpTransceiverInit' 'org.webrtc.RtpTransceiver$RtpTransceiverDirection' \
  org.webrtc.RtpCapabilities 'org.webrtc.RtpCapabilities$CodecCapability' \
  org.webrtc.SdpObserver org.webrtc.SessionDescription 'org.webrtc.SessionDescription$Type' \
  org.webrtc.AudioSource org.webrtc.AudioTrack org.webrtc.audio.JavaAudioDeviceModule \
  'org.webrtc.audio.JavaAudioDeviceModule$Builder' \
  > "$E/kenato-media-java-api.txt" 2> "$E/kenato-media-java-api.stderr" || true
# Retain a diagnostic inventory even if a vendor-only class is absent.
test -s "$E/kenato-media-java-api.txt"
stage=final_gates
test "$license_count" -gt 0
git diff --binary HEAD -- | cmp - "$E/actual-source.patch"
git -C third_party diff --binary HEAD -- | cmp - "$E/actual-third-party.patch"
test "$(git -C third_party rev-parse HEAD)" = 25b02f67ef06630fe75ed7aac886333f3e48099e
test "$(git rev-parse HEAD)" = "$UPSTREAM"
grep_status=0
grep -iE 'g722' "$E/native-gn-deps.txt" "$E/java-gn-deps.txt" > "$E/g722-graph-matches.txt" || grep_status=$?
case "$grep_status" in
  0) echo "G722 still present in evaluated GN closure; stop." >&2; exit 1 ;;
  1) ;;
  *) echo "G722 graph inspection failed; stop." >&2; exit "$grep_status" ;;
esac
test "$link_rc" -eq 0
test "$java_rc" -eq 0
stage=notice_package
python3 "$KENATO/scripts/upstream_webrtc_supplemental_notices.py" "$PWD" "$E/supplemental-notices"
# Candidate packaging for the existing Kenato notice path only. No redistribution.
python3 "$KENATO/scripts/package_upstream_webrtc_notice.py" \
  "$ROOT/output/libwebrtc.aar" "$ROOT/output/LICENSE.md" \
  "$ROOT/output/kenato-upstream-local.aar" "$E/derived-aar-inventory.json" \
  "$E/upstream-PATENTS.txt" "$E/packaging-patch-NOTICE" "$E/packaging-patch-LICENSE" \
  "$E/supplemental-notices"
# Keep the exact package only on this disposable runner for the following
# compile-only application probe. The public artifact contains evidence only.
stage=local_probe_handoff
mkdir -m 700 "$RUNNER_TEMP/kenato-upstream-local"
cp "$ROOT/output/kenato-upstream-local.aar" "$RUNNER_TEMP/kenato-upstream-local/kenato-upstream-local.aar"
stage=complete
printf '%s\n' 'BUILT_STATIC_CANDIDATE_ONLY; no native, license, CVE or release approval.' > "$E/result.txt"
# The unapproved AAR stays on this ephemeral runner. Only evidence is uploaded.
