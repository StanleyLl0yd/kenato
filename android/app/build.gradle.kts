import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile
import javax.inject.Inject
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

abstract class CollectAndroidNotices : DefaultTask() {
    @get:InputFiles
    abstract val archives: ConfigurableFileCollection

    @get:Input
    abstract val artifactLabels: ListProperty<String>

    @get:InputFile
    abstract val collector: RegularFileProperty

    @get:InputFile
    abstract val sharedLimits: RegularFileProperty

    @get:InputFile
    abstract val sharedLicenseHelper: RegularFileProperty

    @get:InputDirectory
    abstract val sourceNotices: DirectoryProperty

    @get:OutputDirectory
    abstract val outputDirectory: DirectoryProperty

    @get:Inject
    abstract val execOperations: ExecOperations

    @TaskAction
    fun collect() {
        val target = outputDirectory.file("kenato/licenses/android/NOTICE.txt").get().asFile
        execOperations.exec {
            commandLine(listOf("python3", collector.get().asFile.absolutePath, target.absolutePath) +
                artifactLabels.get())
        }
    }
}

val releaseKeystorePath = providers.environmentVariable("KENATO_KEYSTORE_PATH").orNull
val releaseStorePassword = providers.environmentVariable("KENATO_KEYSTORE_PASSWORD").orNull
val releaseKeyAlias = providers.environmentVariable("KENATO_KEY_ALIAS").orNull
val releaseKeyPassword = providers.environmentVariable("KENATO_KEY_PASSWORD").orNull
val m3NativeJniDir = layout.buildDirectory.dir("generated/m3JniLibs")
val m3NativeJniPath = m3NativeJniDir.get().asFile.absolutePath
val m3NativeAssetsPath = layout.buildDirectory.dir("generated/m3NativeAssets").get().asFile.absolutePath

val releaseSigningValues = listOf(
    releaseKeystorePath,
    releaseStorePassword,
    releaseKeyAlias,
    releaseKeyPassword,
)
val hasAnyReleaseSigning = releaseSigningValues.any { !it.isNullOrBlank() }
val hasReleaseSigning = releaseSigningValues.all { !it.isNullOrBlank() }

check(!hasAnyReleaseSigning || hasReleaseSigning) {
    "Release signing configuration is incomplete; set all four Kenato release-signing variables or none"
}

// Exact controlled M160 ARM64 candidate; use only in the isolated compile-only variant.
// Until the runtime and physical gates pass, this is a distinct unsigned-for-release app variant.
val m160Aar = providers.gradleProperty("kenatoM160Aar").orNull?.let { file(it) }
val m160Enabled = m160Aar != null
check(!m160Enabled || !hasAnyReleaseSigning) { "M160 candidate cannot access release signing" }
check(!m160Enabled || providers.gradleProperty("kenatoM5StorageProbe").orNull != "true")
val m160ExpectedSha = "f0d73775635533d55644e2ff9d5d21162f2d61f18717756a6ab5436339c0235e"
val m160ExpectedSize = 15463471L
val m160NoticePath = layout.buildDirectory.dir("generated/m160VoiceAssets").get().asFile.absolutePath

android {
    namespace = "com.sl.kenato"
    compileSdk = 37
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "com.sl.kenato"
        minSdk = 26
        targetSdk = 37
        versionCode = 4
        versionName = "0.0.4"

        ndk {
            abiFilters += setOf("armeabi-v7a", "arm64-v8a", "x86_64")
            if (m160Enabled) {
                abiFilters.clear()
                abiFilters += "arm64-v8a"
            }
        }
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(requireNotNull(releaseKeystorePath))
                storePassword = requireNotNull(releaseStorePassword)
                keyAlias = requireNotNull(releaseKeyAlias)
                keyPassword = requireNotNull(releaseKeyPassword)
            }
        }
    }

    buildTypes {
        if (m160Enabled) {
            create("m160Voice") {
                initWith(getByName("debug"))
                applicationIdSuffix = ".m160voice"
                versionNameSuffix = "-m160voice"
                matchingFallbacks += listOf("debug")
            }
        }
        if (providers.gradleProperty("kenatoM5StorageProbe").orNull == "true") {
            create("m5StorageProbe") {
                initWith(getByName("debug"))
                applicationIdSuffix = ".m5storageprobe"
                versionNameSuffix = "-m5storageprobe"
                matchingFallbacks += listOf("debug")
            }
        }
        release {
            isMinifyEnabled = true
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    buildFeatures {
        compose = true
        buildConfig = false
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = true
    }

    sourceSets {
        if (m160Enabled) getByName("m160Voice").assets.directories.add(m160NoticePath)
        getByName("main") {
            // The native build is an explicit CI/release prerequisite, so this is a static input.
            // Resolve the Provider before passing it to AGP's legacy source-set API: AGP 9 expects
            // a directory path here rather than a Provider or File instance.
            jniLibs.directories.add(m3NativeJniPath)
            assets.directories.add(m3NativeAssetsPath)
        }
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

androidComponents {
    beforeVariants { variant ->
        if (m160Enabled) variant.enable = variant.buildType == "m160Voice"
    }
    onVariants { variant ->
        val artifacts = variant.runtimeConfiguration.incoming.artifacts
        val notices = tasks.register<CollectAndroidNotices>(
            "collect" + variant.name.replaceFirstChar { it.uppercaseChar() } + "RuntimeNotices",
        ) {
            archives.from(artifacts.artifactFiles)
            artifactLabels.set(artifacts.resolvedArtifacts.map { selected ->
                selected.sortedBy { it.id.displayName }.flatMap { artifact ->
                    val id = artifact.id.componentIdentifier
                    val label = if (id is ModuleComponentIdentifier) id.displayName
                        else "local:" + artifact.file.name
                    listOf(label, artifact.file.absolutePath)
                }
            })
            collector.set(rootProject.layout.projectDirectory.file("scripts/collect_android_notices.py"))
            sharedLimits.set(rootProject.layout.projectDirectory.file("scripts/collect_native_notices.py"))
            sharedLicenseHelper.set(rootProject.layout.projectDirectory.file("scripts/report_dependency_licenses.py"))
            sourceNotices.set(rootProject.layout.projectDirectory.dir("scripts/third_party_notices"))
            outputDirectory.set(layout.buildDirectory.dir("generated/runtimeNotices/" + variant.name))
        }
        requireNotNull(variant.sources.assets).addGeneratedSourceDirectory(
            notices, CollectAndroidNotices::outputDirectory,
        )
    }
}

if (m160Aar != null) {
    val verifyM160Artifact = tasks.register("verifyM160Artifact") {
        val artifact = m160Aar.absolutePath
        val expectedSize = m160ExpectedSize
        val expectedSha = m160ExpectedSha
        val noticeRoot = m160NoticePath
        inputs.file(artifact)
        inputs.property("expectedSha", expectedSha)
        inputs.property("expectedSize", expectedSize)
        outputs.dir(noticeRoot)
        doLast {
            val source = File(artifact)
            check(source.isFile && source.length() == expectedSize) { "Invalid M160 artifact length" }
            val digest = MessageDigest.getInstance("SHA-256")
            source.inputStream().use { stream ->
                val buffer = ByteArray(65536)
                while (true) {
                    val count = stream.read(buffer)
                    if (count < 0) break
                    digest.update(buffer, 0, count)
                }
            }
            check(digest.digest().joinToString("") { "%02x".format(it.toInt() and 255) } == expectedSha) {
                "M160 artifact digest mismatch"
            }
            ZipFile(source).use { zip ->
                val entries = zip.entries().asSequence().filter { it.name == "META-INF/NOTICE" }.toList()
                check(entries.size == 1 && entries.single().size == 887912L)
                val notice = zip.getInputStream(entries.single()).use { it.readNBytes(887913) }
                check(notice.size == 887912)
                val noticeSha = MessageDigest.getInstance("SHA-256").digest(notice)
                    .joinToString("") { "%02x".format(it.toInt() and 255) }
                check(noticeSha == "dc2be4d1c5a6c2051cd0857fc8f01cd7cc261b011132e8802fe48950c349e8e1")
                val target = File(noticeRoot, "kenato/licenses/m160/NOTICE.txt")
                check(target.parentFile.isDirectory || target.parentFile.mkdirs())
                target.writeBytes(notice)
            }
        }
    }
    tasks.named("preBuild").configure { dependsOn(verifyM160Artifact) }
}

val verifyM3NativeLibraries = tasks.register("verifyM3NativeLibraries") {
    // Keep the execution-time action configuration-cache-safe: Kotlin DSL task actions cannot
    // capture top-level build-script variables, so snapshot the immutable path in task scope.
    val nativeJniPath = m3NativeJniPath
    val nativeNotice = File(m3NativeAssetsPath, "kenato/licenses/native/NOTICE.txt")
    inputs.dir(nativeJniPath)
    inputs.file(nativeNotice)

    doLast {
        check(nativeNotice.isFile && nativeNotice.length() in 1L..4194304L) {
            "Missing or invalid native license notices. Run scripts/build_android_native.sh first."
        }
        val expected = setOf(
            "armeabi-v7a/libkenato_session_jni.so",
            "arm64-v8a/libkenato_session_jni.so",
            "x86_64/libkenato_session_jni.so",
        )
        val root = File(nativeJniPath)
        val actual = if (root.isDirectory) {
            root.walkTopDown()
                .filter { it.isFile && it.extension == "so" }
                .map { it.relativeTo(root).invariantSeparatorsPath }
                .toSet()
        } else {
            emptySet()
        }

        check(actual == expected) {
            "M3 JNI libraries are missing or unexpected. Run scripts/build_android_native.sh first. Expected=$expected actual=$actual"
        }
        expected.forEach { relative ->
            val library = root.resolve(relative)
            check(library.isFile && library.length() > 0L) {
                "M3 JNI library is missing or empty: $relative"
            }
        }
    }
}

tasks.named("preBuild").configure {
    dependsOn(verifyM3NativeLibraries)
}

dependencies {
    if (m160Aar != null) add("m160VoiceImplementation", files(m160Aar))
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.foundation)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.okhttp)
    implementation(libs.zxing.core)

    debugImplementation(libs.androidx.compose.ui.tooling)
    testImplementation(libs.junit4)
}
