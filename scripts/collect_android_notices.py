"""Collect embedded license texts from selected Android runtime archives."""
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import sys
import zipfile

from collect_native_notices import MAX_BUNDLE

MAX_ARCHIVE = 128 * 1024 * 1024
MAX_NESTED = 64 * 1024 * 1024
MAX_TEXT = 1024 * 1024
MAX_ENTRIES = 100000
SOURCE_NOTICE_ROOT = Path(__file__).resolve().with_name("third_party_notices")
SOURCE_NOTICES = {
    "androidx.annotation:annotation-experimental:1.4.1": (
        "6bd4c7c7476f8260cd3bdbb81183583e93fc9f790c27dea7dc314181cbf87aa0",
        "https://dl.google.com/dl/android/maven2/androidx/annotation/annotation-experimental/1.4.1/annotation-experimental-1.4.1-sources.jar",
        ("androidx/LICENSE", "androidx/annotation-experimental-1.4.1-COPYRIGHT"),
    ),
    "androidx.arch.core:core-common:2.2.0": (
        "65308a06b1c00ee186cb9e19321383f043b993813f1522c47f4a3e3303bdba41",
        "https://dl.google.com/dl/android/maven2/androidx/arch/core/core-common/2.2.0/core-common-2.2.0-sources.jar",
        ("androidx/LICENSE", "androidx/core-common-2.2.0-COPYRIGHT"),
    ),
    "androidx.arch.core:core-runtime:2.2.0": (
        "a1be5e0caa2b07623862af6ae21b3ab0718123245184d0e30dea81b53f990a47",
        "https://dl.google.com/dl/android/maven2/androidx/arch/core/core-runtime/2.2.0/core-runtime-2.2.0-sources.jar",
        ("androidx/LICENSE", "androidx/core-runtime-2.2.0-COPYRIGHT"),
    ),
    "androidx.autofill:autofill:1.0.0": (
        "c9468f56e05006ea151a426c54957cd0799b8b83a579d2846dd22061f33e5ecd",
        "https://dl.google.com/dl/android/maven2/androidx/autofill/autofill/1.0.0/autofill-1.0.0-sources.jar",
        ("androidx/LICENSE", "androidx/autofill-1.0.0-COPYRIGHT"),
    ),
    "androidx.concurrent:concurrent-futures:1.1.0": (
        "0ce067c514a0d1049d1bebdf709e344ed3266fe9744275682937cdcb13334e9e",
        "https://dl.google.com/dl/android/maven2/androidx/concurrent/concurrent-futures/1.1.0/concurrent-futures-1.1.0-sources.jar",
        ("androidx/LICENSE", "androidx/concurrent-futures-1.1.0-COPYRIGHT"),
    ),
    "androidx.customview:customview-poolingcontainer:1.0.0": (
        "3584102fc49bf399c56e3b7be4bfe12000c46112320cd8cf85cc0a8f93f3e752",
        "https://dl.google.com/dl/android/maven2/androidx/customview/customview-poolingcontainer/1.0.0/customview-poolingcontainer-1.0.0-sources.jar",
        ("androidx/LICENSE", "androidx/customview-poolingcontainer-1.0.0-COPYRIGHT"),
    ),
    "androidx.emoji2:emoji2:1.4.0": (
        "433febd3434a45667176c76a64f3f205ca6335a6b544c5b5d57f25a38a375242",
        "https://dl.google.com/dl/android/maven2/androidx/emoji2/emoji2/1.4.0/emoji2-1.4.0-sources.jar",
        ("androidx/LICENSE", "androidx/emoji2-1.4.0-COPYRIGHT"),
    ),
    "androidx.graphics:graphics-path:1.0.1": (
        "8ca4032b6d79b351f0b59ad4b580eddbb9423e1652f7c958830687f1eee2ec03",
        "https://dl.google.com/dl/android/maven2/androidx/graphics/graphics-path/1.0.1/graphics-path-1.0.1-sources.jar",
        ("androidx/LICENSE", "androidx/graphics-path-1.0.1-COPYRIGHT"),
    ),
    "androidx.interpolator:interpolator:1.0.0": (
        "33193135a64fe21fa2c35eec6688f1a76e512606c0fc83dc1b689e37add7732a",
        "https://dl.google.com/dl/android/maven2/androidx/interpolator/interpolator/1.0.0/interpolator-1.0.0-sources.jar",
        ("androidx/LICENSE", "androidx/interpolator-1.0.0-COPYRIGHT"),
    ),
    "androidx.tracing:tracing:1.2.0": (
        "6faa90390d1fdbf0adb9a99bf99de67b94c6c6f35aea9510593a9d17973736a2",
        "https://dl.google.com/dl/android/maven2/androidx/tracing/tracing/1.2.0/tracing-1.2.0-sources.jar",
        ("androidx/LICENSE", "androidx/tracing-1.2.0-COPYRIGHT"),
    ),
    "androidx.versionedparcelable:versionedparcelable:1.1.1": (
        "57e8d93260d18d5b9007c9eed3c64ad159de90c8609ebfc74a347cbd514535a4",
        "https://dl.google.com/dl/android/maven2/androidx/versionedparcelable/versionedparcelable/1.1.1/versionedparcelable-1.1.1-sources.jar",
        ("androidx/LICENSE", "androidx/versionedparcelable-1.1.1-COPYRIGHT"),
    ),
    "com.google.zxing:core:3.5.4": (
        "71de5d89341b5fcf5dd89da7f44e84d825d0e084cdf3ec77c9abe26b0f0ceb13",
        "https://github.com/zxing/zxing/tree/f651b0a0375676e47144f73397dddff8868b0e4c",
        ("zxing-3.5.4/LICENSE", "zxing-3.5.4/NOTICE"),
    ),
    "com.google.guava:listenablefuture:1.0": (
        "e4ad7607e5c0477c6f890ef26a49cb8d1bb4dffb650bab4502afee64644e3069",
        "https://github.com/google/guava/tree/a35bfd9ea855539354b783ee74839e384f7af98a/futures/listenablefuture1",
        ("listenablefuture-1.0/COPYING", "listenablefuture-1.0/COPYRIGHT"),
    ),
    "org.jetbrains.kotlin:kotlin-stdlib:2.4.10": (
        "4ec0293bc3751423b203f1d8493251c57c42e73eb6377a6b8560d0974ff0a6df",
        "https://github.com/JetBrains/kotlin/tree/5687445832cd835b4509b9fbc264cdf1a8201093",
        (
            "kotlin-stdlib-2.4.10/LICENSE",
            "kotlin-stdlib-2.4.10/COPYRIGHT",
            "kotlin-stdlib-2.4.10/GWT-LICENSE",
            "kotlin-stdlib-2.4.10/THREETENBP-LICENSE",
            "kotlin-stdlib-2.4.10/GUAVA-LICENSE",
            "kotlin-stdlib-2.4.10/BOOST-LICENSE",
            "kotlin-stdlib-2.4.10/THIRD-PARTY-NOTICE",
        ),
    ),
    "org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0": (
        "bd783acd2f9738845d58380f46f45b5cde95d0cb03027d56725338b26bfc4d72",
        "https://github.com/Kotlin/kotlinx.coroutines/tree/d8d6f8f37978b8e202d93b34f23f101df9c5724d",
        (
            "kotlinx-coroutines-1.9.0/LICENSE",
            "kotlinx-coroutines-1.9.0/NOTICE",
        ),
    ),
    "org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.9.0": (
        "ad89c2892235e670f222d819cb3d81188143cb19a05b59df9889ae4269f5c70a",
        "https://github.com/Kotlin/kotlinx.coroutines/tree/d8d6f8f37978b8e202d93b34f23f101df9c5724d",
        (
            "kotlinx-coroutines-1.9.0/LICENSE",
            "kotlinx-coroutines-1.9.0/NOTICE",
        ),
    ),
    "org.jetbrains.kotlinx:kotlinx-serialization-core-jvm:1.7.3": (
        "f0adde45864144475385cf4aa7e0b7feb27f61fcf9472665ed98cc971b06b1eb",
        "https://github.com/Kotlin/kotlinx.serialization/tree/d4d066d72a9f92f06c640be5a36a22f75d0d7659",
        (
            "kotlinx-serialization-1.7.3/LICENSE",
            "kotlinx-serialization-1.7.3/COPYRIGHT",
            "kotlinx-serialization-1.7.3/NOTICE",
        ),
    ),
    "org.jetbrains:annotations:23.0.0": (
        "7b0f19724082cbfcbc66e5abea2b9bc92cf08a1ea11e191933ed43801eb3cd05",
        "https://github.com/JetBrains/java-annotations/tree/5d06c0c48e0a4fe44b2bc0d5d3e8b113c7a57de2",
        (
            "jetbrains-annotations-23.0.0/LICENSE",
            "jetbrains-annotations-23.0.0/COPYRIGHT",
        ),
    ),
    "org.jspecify:jspecify:1.0.0": (
        "1fad6e6be7557781e4d33729d49ae1cdc8fdda6fe477bb0cc68ce351eafdfbab",
        "https://github.com/jspecify/jspecify/tree/b2a10e14bb81c1b7cb6e488c112fe55cb2218d7d",
        (
            "jspecify-1.0.0/LICENSE",
            "jspecify-1.0.0/COPYRIGHT",
        ),
    ),
    "com.squareup.okhttp3:okhttp-android:5.5.1": (
        "ce00fd7751cf7e4f28ba73a0287b3cc0c62b8b83f038e428592eeef189513ee1",
        "https://github.com/lysine-dev/okhttp/tree/be5151ac3b63d3db405b9dbb62632c36cc6a657e",
        (
            "okhttp-5.5.1/LICENSE",
            "okhttp-5.5.1/PUBLIC-SUFFIX-NOTICE",
            "okhttp-5.5.1/MPL-2.0",
            "okhttp-5.5.1/PUBLIC-SUFFIX-SOURCE",
            "okhttp-5.5.1/COPYRIGHT",
        ),
    ),
    "com.squareup.okio:okio-jvm:3.18.1": (
        "b97b640557a650d15411f2be29aef558c4e422a83653cb18ba494311dbed18be",
        "https://github.com/lysine-dev/okio/tree/9f564fd76310120e35b4ffb94b62d6ab2a26207d",
        (
            "okio-3.18.1/LICENSE",
            "okio-3.18.1/COPYRIGHT",
        ),
    ),
}


def safe_label(value):
    if not value or len(value) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Invalid archive or notice label")
    return value


def license_name(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        return False
    if len(path.parts) > 1 and path.parts[0].lower() != "meta-inf":
        return False
    leaf = path.name.lower()
    if path.suffix.lower() not in ("", ".txt", ".md", ".html", ".htm", ".license", ".rst"):
        return False
    return leaf.startswith(("license", "licence", "notice", "copying", "copyright", "unlicense",
                            "third-party", "third_party", "thirdparty")) or (
        len(path.parts) > 2 and path.parts[1].lower() in ("licenses", "notices")
    )


def bounded_read(archive, item, limit):
    if not 0 < item.file_size <= limit:
        raise ValueError("Empty or oversized archive entry")
    with archive.open(item) as source:
        data = source.read(limit + 1)
    if len(data) != item.file_size:
        raise ValueError("Archive entry length mismatch")
    return data


def embedded(archive, aar=False):
    entries = archive.infolist()
    if len(entries) > MAX_ENTRIES or len({e.filename for e in entries}) != len(entries):
        raise ValueError("Oversized or ambiguous archive directory")
    for item in sorted(entries, key=lambda e: e.filename):
        name = item.filename
        if item.is_dir():
            continue
        if license_name(name):
            data = bounded_read(archive, item, MAX_TEXT)
            data.decode("utf-8")
            yield safe_label(name), data
        elif aar and (name == "classes.jar" or
                      (name.startswith("libs/") and name.endswith(".jar") and name.count("/") == 1)):
            data = bounded_read(archive, item, MAX_NESTED)
            with zipfile.ZipFile(io.BytesIO(data)) as nested:
                for inner, text in embedded(nested):
                    yield safe_label(name + "!" + inner), text


def archive_digest(path):
    if not path.is_file() or not 0 < path.stat().st_size <= MAX_ARCHIVE:
        raise ValueError("Missing or oversized runtime artifact")
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def source_notices(label, digest):
    record = SOURCE_NOTICES.get(label)
    if record is None:
        return
    expected, source, paths = record
    if digest != expected:
        raise ValueError(f"Source notice artifact digest mismatch: {label}")
    for relative in paths:
        path = (SOURCE_NOTICE_ROOT / relative).resolve()
        if not path.is_relative_to(SOURCE_NOTICE_ROOT.resolve()) or not path.is_file():
            raise ValueError("Missing or unsafe source notice")
        if not 0 < path.stat().st_size <= MAX_TEXT:
            raise ValueError("Empty or oversized source notice")
        data = path.read_bytes()
        data.decode("utf-8")
        yield safe_label(relative), source, data


def collect(artifacts, report=None):
    output = bytearray(b"Kenato Android runtime artifact notices\n"
                       b"Embedded text from selected AAR/JAR inputs before shrinking and packaging.\n"
                       b"Missing embedded text does not establish missing or satisfied legal obligations.\n"
                       b"Review POM declarations, upstream licenses, nested/native obligations separately.\n")
    seen = {}
    for label, path in sorted(artifacts, key=lambda pair: (pair[0], pair[1].name)):
        label, name = safe_label(label), safe_label(path.name)
        key = (label, name)
        if path.suffix.lower() not in (".jar", ".aar"):
            raise ValueError(f"Unexpected runtime artifact type: {label} | {name}")
        digest = archive_digest(path)
        if key in seen:
            if seen[key] != digest:
                raise ValueError(f"Conflicting runtime artifact bytes: {label} | {name}")
            continue
        seen[key] = digest
        output.extend(f"\n=== {label} | {name} | SHA256 {digest} ===\n".encode())
        count = 0
        with zipfile.ZipFile(path) as archive:
            for entry, data in embedded(archive, aar=path.suffix.lower() == ".aar"):
                count += 1
                output.extend(f"\n--- {entry} SHA256 {hashlib.sha256(data).hexdigest()} ---\n".encode())
                output.extend(data)
                output.extend(b"\n")
                if len(output) > MAX_BUNDLE:
                    raise ValueError("Android notice bundle exceeds limit")
        supplemental = 0
        for relative, source, data in source_notices(label, digest):
            supplemental += 1
            output.extend(f"\n--- Upstream {relative} | {source} | SHA256 {hashlib.sha256(data).hexdigest()} ---\n".encode())
            output.extend(data)
            output.extend(b"\n")
            if len(output) > MAX_BUNDLE:
                raise ValueError("Android notice bundle exceeds limit")
        if report is not None:
            report.append({"artifact": label, "filename": name, "sha256": digest,
                           "embedded": count, "supplemental": supplemental})
        if not count and not supplemental:
            output.extend(b"OPEN: no embedded license text detected\n")
        elif not count:
            output.extend(b"No embedded license text detected; upstream notices supplied.\n")
        if len(output) > MAX_BUNDLE:
            raise ValueError("Android notice bundle exceeds limit")
    if not seen:
        raise ValueError("Missing Android runtime artifacts")
    return bytes(output)


def main():
    destination, *pairs = sys.argv[1:]
    if len(pairs) % 2:
        raise ValueError("Expected artifact label/path pairs")
    report = []
    data = collect([(pairs[i], Path(pairs[i + 1])) for i in range(0, len(pairs), 2)], report)
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    print(f"Android runtime artifacts: {len(report)}; without detected embedded texts: "
          f"{sum(record['embedded'] == 0 for record in report)}; "
          f"identical repeated inputs: {len(pairs) // 2 - len(report)}")
    for record in report:
        print(json.dumps(record, sort_keys=True))
    print(f"Android notices: {len(data)} bytes; SHA256 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
