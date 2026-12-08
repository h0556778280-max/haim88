plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.example.firewall"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.example.firewall"
        minSdk = 29 // getConnectionOwnerUid דורש API 29
        targetSdk = 35
        versionCode = 1
        versionName = "0.1"
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    }

    // חתימת release: מפתח מהסביבה (CI). בלי מפתח, ה-APK יוצא לא חתום.
    val ksPath = System.getenv("KEYSTORE_PATH")
    signingConfigs {
        if (ksPath != null) {
            create("release") {
                storeFile = file(ksPath)
                storePassword = System.getenv("KEYSTORE_PASSWORD")
                keyAlias = System.getenv("KEY_ALIAS")
                keyPassword = System.getenv("KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            // בכוונה בלי R8/minify: הליבה קוראת ל-protect ול-uidOf לפי שם דרך JNI, ושינוי שמות ישבור אותן.
            isMinifyEnabled = false
            if (ksPath != null) signingConfig = signingConfigs.getByName("release")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    // ה-.so נבנה מחוץ ל-Gradle ע"י build-native.sh ונכנס לכאן:
    sourceSets["main"].jniLibs.srcDir("src/main/jniLibs")
}
