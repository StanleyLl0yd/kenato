#!/usr/bin/env python3
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

import verify_controlled_m160_candidate as gate


def digest(data):
    return len(data), hashlib.sha256(data).hexdigest()


def archive(path, entries):
    with zipfile.ZipFile(path, "w") as out:
        for name, data in entries:
            out.writestr(name, data)


def permissions(package, voice):
    own = package + ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
    entries = ["android.permission.INTERNET", own]
    if voice:
        entries.extend(["android.permission.RECORD_AUDIO", "android.permission.MODIFY_AUDIO_SETTINGS"])
    return "\n".join([f"package: {package}", f"permission: {own}"] +
                     [f"uses-permission: name='{name}'" for name in entries])


class CandidateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.aar, self.apk, self.base = (root / name for name in ("sdk.aar", "voice.apk", "base.apk"))
        self.members = dict(zip(gate.MEMBERS, (b"manifest", b"java", b"native", b"notice")))
        archive(self.aar, self.members.items())
        self.voice = {**{n: n.encode() for n in gate.COMMON}, gate.NATIVE: b"native",
                      gate.NOTICE: b"notice", gate.ACKNOWLEDGMENTS: gate.ACK_TEXT}
        self.text = {n: n.encode() for n in gate.COMMON}
        archive(self.apk, self.voice.items())
        archive(self.base, self.text.items())
        for name, value in (("AAR", digest(self.aar.read_bytes())),
                            ("MEMBERS", {n: digest(data) for n, data in self.members.items()})):
            mock = patch.object(gate, name, value)
            mock.start()
            self.addCleanup(mock.stop)

    def verify(self, voice=None, baseline=None):
        gate.verify_apks(self.aar, self.apk, self.base, voice or permissions(gate.PACKAGE, True),
                         baseline or permissions(gate.BASE_PACKAGE, False))

    def test_valid(self):
        self.verify()

    def test_wrong_sdk(self):
        self.aar.write_bytes(b"not the pinned SDK")
        with self.assertRaises(ValueError):
            self.verify()

    def test_sdk_member_rechecked(self):
        changed = {**self.members, "classes.jar": b"modified java"}
        archive(self.aar, changed.items())
        with patch.object(gate, "AAR", digest(self.aar.read_bytes())), self.assertRaises(ValueError):
            self.verify()

    def test_changed_payloads(self):
        for name in self.voice:
            with self.subTest(name=name):
                archive(self.apk, {**self.voice, name: b"changed"}.items())
                with self.assertRaises(ValueError):
                    self.verify()

    def test_duplicate_entries(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            archive(self.apk, [*self.voice.items(), (gate.NATIVE, b"native")])
        with self.assertRaises(ValueError):
            self.verify()

    def test_other_abi_or_media_in_baseline(self):
        archive(self.apk, {**self.voice, "lib/x86_64/libjingle_peerconnection_so.so": b"native"}.items())
        with self.assertRaises(ValueError):
            self.verify()
        archive(self.apk, self.voice.items())
        for name in (gate.NATIVE, gate.NOTICE, gate.ACKNOWLEDGMENTS):
            with self.subTest(name=name):
                archive(self.base, {**self.text, name: b"unexpected"}.items())
                with self.assertRaises(ValueError):
                    self.verify()

    def test_permissions(self):
        valid = permissions(gate.PACKAGE, True)
        for altered in (valid + "\nuses-permission: name='android.permission.CAMERA'",
                        valid + "\nuses-permission: name='android.permission.FOREGROUND_SERVICE_MICROPHONE'",
                        valid.replace("android.permission.RECORD_AUDIO", "android.permission.CAMERA"),
                        valid.replace(gate.PACKAGE, gate.BASE_PACKAGE),
                        valid + "\nuses-permission: name='android.permission.INTERNET'"):
            with self.assertRaises(ValueError):
                self.verify(voice=altered)
        with self.assertRaises(ValueError):
            self.verify(baseline=permissions(gate.BASE_PACKAGE, True))

    def test_missing_acknowledgment(self):
        archive(self.apk, ((n, data) for n, data in self.voice.items() if n != gate.ACKNOWLEDGMENTS))
        with self.assertRaises((ValueError, KeyError)):
            self.verify()


if __name__ == "__main__":
    unittest.main()
