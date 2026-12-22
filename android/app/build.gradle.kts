plugins { id("com.android.application") version "9.3.1" }

android {
    namespace = "local.fonelink"
    compileSdk = 37
    defaultConfig {
        applicationId = "local.fonelink"
        minSdk = 29
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
            // Signed with the key Android generated on this PC (~/.android/debug.keystore), so there is no key to
            // manage. It is still a release build: other tools can't attach to it or read its data over USB.
            signingConfig = signingConfigs.getByName("debug")
        }
    }
    dependenciesInfo { includeInApk = false }
}

// No dependencies block on purpose: everything here comes from Android itself.
