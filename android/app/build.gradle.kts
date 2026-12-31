// The app has no Java/Kotlin code: android.app.NativeActivity loads the Rust
// library libyy_network_android.so that android/build.sh (cargo-ndk) puts
// into src/main/jniLibs/<abi>/.
plugins {
    id("com.android.application")
}

android {
    namespace = "io.github.ykwyuta.yynetwork"
    compileSdk = 35

    defaultConfig {
        applicationId = "io.github.ykwyuta.yynetwork"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // signed with the debug key so that the APK can be side-loaded;
            // use your own signing config for store distribution
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}
