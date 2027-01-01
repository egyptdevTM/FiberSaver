import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties()
if (keystorePropsFile.exists()) {
    keystorePropsFile.reader(Charsets.UTF_8).use { keystoreProps.load(it) }
}
val ksStore = keystoreProps.getProperty("storeFile")?.trim().orEmpty()
val ksStorePw = keystoreProps.getProperty("storePassword").orEmpty()
val ksAlias = keystoreProps.getProperty("keyAlias")?.trim().orEmpty()
val ksKeyPw = keystoreProps.getProperty("keyPassword").orEmpty()
val hasPersistentKeystore = ksStore.isNotEmpty() && ksStorePw.isNotEmpty() && ksAlias.isNotEmpty() && ksKeyPw.isNotEmpty()

android {
    namespace = "dev.egyptdev.fibersaver"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.egyptdev.fibersaver"
        minSdk = 26
        targetSdk = 36
        versionCode = 160
        versionName = "0.16.0"
    }

    if (hasPersistentKeystore) {
        signingConfigs {
            create("persistent") {
                storeFile = file(ksStore)
                storePassword = ksStorePw
                keyAlias = ksAlias
                keyPassword = ksKeyPw
            }
        }
    }

    buildTypes {
        debug {
            if (hasPersistentKeystore) {
                signingConfig = signingConfigs.getByName("persistent")
            }
        }
        release {
            if (hasPersistentKeystore) {
                signingConfig = signingConfigs.getByName("persistent")
            }
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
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
        viewBinding = false
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.constraintlayout:constraintlayout:2.2.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    testImplementation("junit:junit:4.13.2")
}
