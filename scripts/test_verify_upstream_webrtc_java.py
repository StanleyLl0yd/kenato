#!/usr/bin/env python3
"""Synthetic classes only: compile and inspect, never load WebRTC."""
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile

import verify_upstream_webrtc_java as verify


class StaticJavaClosureTests(unittest.TestCase):
    def test_missing_same_package_and_generated_classes_are_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                "org/webrtc/PeerConnection.java": (
                    "package org.webrtc; public class PeerConnection { "
                    "public void call() { PeerConnectionJni.run(); J.N.run(); } }"),
                "org/webrtc/PeerConnectionJni.java": (
                    "package org.webrtc; public class PeerConnectionJni { static void run() {} }"),
                "J/N.java": "package J; public class N { public static void run() {} }",
            }
            for name, content in sources.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            classes = root / "out"
            classes.mkdir()
            subprocess.run(["javac", "-d", str(classes), *(str(root / name) for name in sources)],
                           check=True, timeout=30)
            jar = root / "fixture.jar"
            aar = root / "fixture.aar"
            for complete in (False, True):
                with zipfile.ZipFile(jar, "w") as archive:
                    for path in sorted(classes.rglob("*.class")):
                        if complete or path.name == "PeerConnection.class":
                            archive.write(path, path.relative_to(classes).as_posix())
                with zipfile.ZipFile(aar, "w") as archive:
                    archive.write(jar, "classes.jar")
                report = verify.inspect_aar(aar)
                expected = [] if complete else [
                    ["org.webrtc.PeerConnection", "J.N"],
                    ["org.webrtc.PeerConnection", "org.webrtc.PeerConnectionJni"],
                ]
                self.assertEqual(expected, report["missing_internal"])

    def test_missing_jar_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            aar = Path(temp) / "invalid.aar"
            with zipfile.ZipFile(aar, "w") as archive:
                archive.writestr("AndroidManifest.xml", "fixture")
            with self.assertRaises(ValueError):
                verify.inspect_aar(aar)


if __name__ == "__main__":
    unittest.main()
