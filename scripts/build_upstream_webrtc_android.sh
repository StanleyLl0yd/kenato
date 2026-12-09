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
git diff --binary HEAD -- > "$E/actual-source.patch"
test "$(git diff --name-only HEAD -- | wc -l)" -eq 3
sha256sum tools_webrtc/android/build_aar.py DEPS > "$E/build-inputs.sha256"
python3 tools_webrtc/android/build_aar.py --help > "$E/build-help.txt"

# Only upstream's Android build system. No publisher patches, remote build,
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
# Preserve the actual graph/link-edge evidence, not just the list of desired codecs.
if ninja -C "$OUT" -t query libjingle_peerconnection_so.so > "$E/ninja-query.txt" 2>&1 &&
   ninja -C "$OUT" -t commands -s libjingle_peerconnection_so.so > "$E/ninja-command.txt" 2>&1; then
  echo "QUERY_CAPTURED_NOT_LINK_CLOSURE" > "$E/link-status.txt"
else
  echo "LINK_EDGE_UNRESOLVED" > "$E/link-status.txt"
fi
stage=elf_inventory
readelf -W -h -l -d --dyn-syms "$OUT/libjingle_peerconnection_so.so" > "$E/elf-readelf.txt"
python3 "$KENATO/scripts/inspect_upstream_webrtc_aar.py" \
  "$ROOT/output/libwebrtc.aar" "$OUT" "$E/aar-inventory.json"
# Verify internal Java class closure independently from the JNI/ELF inventory.
stage=java_closure
python3 "$KENATO/scripts/verify_upstream_webrtc_java.py" \
  "$ROOT/output/libwebrtc.aar" "$E/java-class-closure.json"
stage=final_gates
test "$license_count" -gt 0
git diff --binary HEAD -- | cmp - "$E/actual-source.patch"
test "$(git rev-parse HEAD)" = "$UPSTREAM"
grep_status=0
grep -iE 'g722' "$E/native-gn-deps.txt" "$E/java-gn-deps.txt" > "$E/g722-graph-matches.txt" || grep_status=$?
case "$grep_status" in
  0) echo "G722 still present in evaluated GN closure; stop." >&2; exit 1 ;;
  1) ;;
  *) echo "G722 graph inspection failed; stop." >&2; exit "$grep_status" ;;
esac
stage=complete
printf '%s\n' 'BUILT_STATIC_CANDIDATE_ONLY; no native, license, CVE or release approval.' > "$E/result.txt"
# The unapproved AAR stays on this ephemeral runner. Only evidence is uploaded.
