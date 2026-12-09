#!/usr/bin/env python3
import unittest
from adapt_upstream_webrtc_jni import adapt_sdk, adapt_jni, git_blob

SDK = '''if (is_android) {
  dist_jar("libwebrtc") {
    output = "original"
    direct_deps_only = true
    requires_android = true

    deps = [
      ":peerconnection_java",
      ":upstream_only_java",
      "../../third_party/jni_zero:jni_zero_java",
    ]
  }

  rtc_android_library("dav1d_java") {
    sources = [ "api/org/webrtc/Dav1dDecoder.java" ]
    deps = [
      ":generated_dav1d_jni_java",
    ]
  }

  java_library("other") {
    deps = [ ":untouched" ]
  }
}
'''
JNI = '''generate_jni("generate_jni") {
  visibility = [
    ":*",
    "//components/cronet/android/*",
  ]
}
'''


class AdaptTests(unittest.TestCase):
    def test_upstream_only_dep_and_other_target_preserved(self):
        result = adapt_sdk(SDK)
        self.assertIn('    ":upstream_only_java",', result)
        self.assertEqual(result.count('    ":dav1d_java",'), 1)
        self.assertIn('    output = "original"', result)
        self.assertIn('  java_library("other") {\n    deps = [ ":untouched" ]\n  }', result)
        self.assertIn('    native_deps = [ ":libjingle_peerconnection_so" ]', result)
        self.assertIn('    deps = _libwebrtc_java_deps', result)
        self.assertIn('":generated_peerconnection_jni_java"', result)
        self.assertEqual(result, adapt_sdk(SDK))

    def test_unexpected_structures_rejected(self):
        for source in (SDK + SDK, SDK.replace("    deps = [", "    deps += [", 1),
                       SDK.replace('    requires_android = true', '    deps += [ ":other" ]'),
                       SDK.replace('      ":peerconnection_java",\n', ''),
                       SDK.replace("direct_deps_only = true", "direct_deps_only = false"),
                       SDK.replace('api/org/webrtc/Dav1dDecoder.java', 'other.java'),
                       adapt_sdk(SDK)):
            with self.subTest(source=source), self.assertRaises(ValueError):
                adapt_sdk(source)

    def test_jni_visibility_only(self):
        self.assertEqual(adapt_jni(JNI), JNI.replace(
            '    "//components/cronet/android/*",\n',
            '    "//components/cronet/android/*",\n    "//sdk/android:*",\n'))
        for source in (JNI + JNI, adapt_jni(JNI), JNI.replace("cronet", "other")):
            with self.assertRaises(ValueError):
                adapt_jni(source)

    def test_git_blob(self):
        self.assertEqual(git_blob(b""), "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")


if __name__ == "__main__":
    unittest.main()
