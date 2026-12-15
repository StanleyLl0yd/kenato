#!/usr/bin/env bash
set -euo pipefail
umask 077
: "${1:?Expected upstream source root}" "${2:?Expected evidence directory}"
cd "$1"
E="$(cd "$2" && pwd -P)"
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
