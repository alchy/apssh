plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.autumnpartials.apchat"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.autumnpartials.apchat"
        minSdk = 31
        targetSdk = 35
        versionCode = 1
        versionName = "2.0.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            abiFilters += listOf("arm64-v8a")
        }

        externalNativeBuild {
            cmake {
                cppFlags += listOf("-std=c++20", "-fexceptions", "-frtti")
                val sqlite3Dir = System.getenv("APCHAT_SQLITE3_DIR")?.takeIf { it.isNotBlank() }
                val cmakeArgs = mutableListOf(
                    "-DANDROID_STL=c++_shared",
                    "-DAPCHAT_BUILD_TESTS=OFF"
                )
                if (sqlite3Dir != null) {
                    cmakeArgs += "-DAPCHAT_SQLITE3_DIR=$sqlite3Dir"
                }
                arguments += cmakeArgs
            }
        }
    }

    val ksPath = System.getenv("AP_KEYSTORE_PATH")?.takeIf { it.isNotBlank() }
    val ksPass = System.getenv("AP_KEYSTORE_PASS")?.takeIf { it.isNotBlank() }
    val keyAliasEnv = System.getenv("AP_KEY_ALIAS")?.takeIf { it.isNotBlank() }
    val keyPassEnv = System.getenv("AP_KEY_PASS")?.takeIf { it.isNotBlank() }
    val hasReleaseSigning = ksPath != null && ksPass != null && keyAliasEnv != null && keyPassEnv != null && file(ksPath).exists()

    signingConfigs {
        create("release") {
            if (hasReleaseSigning) {
                storeFile = file(ksPath!!)
                storePassword = ksPass
                keyAlias = keyAliasEnv
                keyPassword = keyPassEnv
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
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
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
        aidl = false
        buildConfig = true
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    packaging {
        jniLibs {
            pickFirsts += listOf("**/libc++_shared.so")
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    // :app compiles ONLY against :totp-contract (zero compile-time visibility into :totp-enclave!)
    implementation(project(":totp-contract"))
    runtimeOnly(project(":totp-enclave"))

    val composeBom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(composeBom)
    androidTestImplementation(composeBom)

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.activity:activity-compose:1.9.3")

    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    // Personal QR contact pairing (CameraX + ZXing)
    implementation("com.google.zxing:core:3.5.3")
    val cameraXVersion = "1.4.1"
    implementation("androidx.camera:camera-core:$cameraXVersion")
    implementation("androidx.camera:camera-camera2:$cameraXVersion")
    implementation("androidx.camera:camera-lifecycle:$cameraXVersion")
    implementation("androidx.camera:camera-view:$cameraXVersion")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
    testImplementation("org.json:json:20240303")
    debugImplementation("androidx.compose.ui:ui-tooling")
}
