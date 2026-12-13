import java.io.File
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val repoRoot: File = rootProject.projectDir.resolve("../..").canonicalFile
val ndkVersionPin = "27.0.12077973"
val generatedJniDir = layout.buildDirectory.dir("generated/jniLibs")
val signingPropsFile = repoRoot.resolve(".signing/signing.properties")
val signingProps = Properties().apply {
    if (signingPropsFile.isFile) {
        signingPropsFile.inputStream().use(::load)
    }
}
val defaultKeystoreFile = signingProps.getProperty("storeFile")
    ?.takeIf { it.isNotBlank() }
    ?.let(::File)
    ?: repoRoot.resolve(".signing/stronghold-release.jks")
val resolvedKeystorePath = System.getenv("STRONGHOLD_KEYSTORE_PATH")
    ?.takeIf { it.isNotBlank() }
    ?.let(::File)
    ?: defaultKeystoreFile

android {
    namespace = "org.stronghold.vault"
    ndkVersion = ndkVersionPin
    compileSdk = 36

    defaultConfig {
        applicationId = "org.stronghold.vault"
        minSdk = 34
        targetSdk = 36
        versionCode = 7
        versionName = "0.2.5"

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    signingConfigs {
        if (resolvedKeystorePath.isFile) {
            fun requireSigningSecret(envName: String, propName: String): String =
                System.getenv(envName)?.takeIf { it.isNotBlank() }
                    ?: signingProps.getProperty(propName)?.takeIf { it.isNotBlank() }
                    ?: throw GradleException(
                        "Release signing fail-closed: set $envName or .signing/signing.properties:$propName"
                    )

            create("release") {
                storeFile = resolvedKeystorePath
                storePassword = requireSigningSecret("STRONGHOLD_KEYSTORE_PASSWORD", "storePassword")
                keyAlias = requireSigningSecret("STRONGHOLD_KEY_ALIAS", "keyAlias")
                keyPassword = requireSigningSecret("STRONGHOLD_KEY_PASSWORD", "keyPassword")
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            if (resolvedKeystorePath.isFile) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    sourceSets {
        getByName("main") {
            jniLibs.setSrcDirs(listOf(generatedJniDir))
        }
    }

    packaging {
        jniLibs {
            // Keep 16 KiB-aligned native libraries uncompressed & page-aligned inside the APK
            // for Pixel 8/9/10 and GrapheneOS 16 KiB kernel compatibility.
            useLegacyPackaging = false
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

val buildRustFfi by tasks.registering(Exec::class) {
    group = "rust"
    description = "Compiles stronghold-ffi via cargo-ndk (arm64-v8a & x86_64, 16 KiB page-aligned, path-remapped)."
    workingDir = repoRoot

    val outDirFile = generatedJniDir.get().asFile
    val userHome = System.getProperty("user.home") ?: "/root"
    val cargoBinDir = File(userHome, ".cargo/bin")
    val cargoNdkExe = if (File(cargoBinDir, "cargo").isFile) {
        File(cargoBinDir, "cargo").absolutePath
    } else {
        "cargo"
    }

    inputs.dir(repoRoot.resolve("crates"))
    inputs.file(repoRoot.resolve("Cargo.toml"))
    inputs.file(repoRoot.resolve("Cargo.lock"))
    inputs.file(repoRoot.resolve(".cargo/config.toml"))
    inputs.file(repoRoot.resolve("rust-toolchain.toml"))
    outputs.dir(outDirFile)
    // Always invoke Cargo so Rust compiler/env flag changes are tracked accurately.
    outputs.upToDateWhen { false }

    doFirst {
        outDirFile.mkdirs()
        val rawNdk = System.getenv("ANDROID_NDK_HOME")?.takeIf { it.isNotBlank() }
            ?: System.getenv("ANDROID_HOME")?.takeIf { it.isNotBlank() }?.let { "$it/ndk/$ndkVersionPin" }
            ?: throw GradleException("ANDROID_NDK_HOME and ANDROID_HOME are unset; cannot locate NDK $ndkVersionPin")

        val ndkDir = File(rawNdk)
        val sourcePropsFile = File(ndkDir, "source.properties")
        if (!sourcePropsFile.isFile) {
            throw GradleException(
                "NDK at $ndkDir is incomplete (missing source.properties). Install via: sdkmanager --install \"ndk;$ndkVersionPin\""
            )
        }
        val ndkProps = Properties().apply {
            sourcePropsFile.inputStream().use(::load)
        }
        val actualRevision = ndkProps.getProperty("Pkg.Revision")?.trim()
        if (actualRevision != ndkVersionPin) {
            throw GradleException(
                "NDK revision mismatch at $ndkDir: expected $ndkVersionPin, found '$actualRevision'"
            )
        }

        environment("ANDROID_NDK_HOME", ndkDir.absolutePath)
        val sep = "\u001f"
        val encodedFlags = listOf(
            "-Clink-arg=-Wl,-z,max-page-size=16384",
            "--remap-path-prefix=${repoRoot.absolutePath}=/stronghold",
            "--remap-path-prefix=$userHome/.cargo=/cargo",
            "--remap-path-prefix=$userHome/.rustup=/rustup"
        ).joinToString(sep)

        val currentPath = System.getenv("PATH") ?: "/usr/local/bin:/usr/bin:/bin"
        environment("PATH", "${cargoBinDir.absolutePath}:$currentPath")
        environment("CARGO_BUILD_JOBS", System.getenv("CARGO_BUILD_JOBS") ?: "6")
        environment("RUSTC_WRAPPER", "")
        environment("CARGO_ENCODED_RUSTFLAGS", encodedFlags)
    }

    commandLine(
        cargoNdkExe,
        "ndk",
        "-P", "34",
        "-t", "arm64-v8a",
        "-t", "x86_64",
        "-o", outDirFile.absolutePath,
        "build",
        "--release",
        "--locked",
        "-p", "stronghold-ffi"
    )
}

tasks.named("preBuild") {
    dependsOn(buildRustFfi)
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.09.03")
    implementation(composeBom)

    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.fragment:fragment-ktx:1.8.4")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.6")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.6")
    implementation("androidx.biometric:biometric:1.1.0")

    val bundledJunit = gradle.gradleHomeDir?.resolve("lib")?.let { gradleLib ->
        fileTree(gradleLib) {
            include("junit-*.jar", "hamcrest-core-*.jar")
        }
    }
    if (bundledJunit != null && !bundledJunit.isEmpty) {
        testImplementation(bundledJunit)
    } else {
        testImplementation("junit:junit:4.13.2")
    }
}
