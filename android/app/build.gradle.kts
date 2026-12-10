plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
    id("app.cash.paparazzi")
}

android {
    namespace = "pl.hubzso.cmdb"
    compileSdk = 35

    defaultConfig {
        applicationId = "pl.hubzso.cmdb"
        minSdk = 26
        targetSdk = 35
        versionCode = 12
        versionName = "0.8.0"
    }

    // Każdy przebieg CI generował własny, losowy klucz debugowy, więc Android
    // odmawiał aktualizacji ("konflikt z istniejącym pakietem") i trzeba było
    // odinstalować aplikacje razem z zapisaną sesją. Klucz w repozytorium
    // sprawia, że kolejne wydania mają ten sam podpis i instalują się na
    // wierzch.
    //
    // To jest klucz DEBUGOWY i celowo nie jest tajny - ma hasło domyślne dla
    // Androida. Nie wolno nim podpisać wydania do sklepu; do tego służy osobny
    // klucz, który nie ma prawa leżeć w repozytorium.
    signingConfigs {
        getByName("debug") {
            storeFile = rootProject.file("keystore/cmdb-debug.keystore")
            storePassword = "android"
            keyAlias = "androiddebugkey"
            keyPassword = "android"
        }
    }

    buildFeatures { compose = true }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2025.03.01")
    implementation(composeBom)
    androidTestImplementation(composeBom)

    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.navigation:navigation-compose:2.8.9")
    implementation("androidx.datastore:datastore-preferences:1.1.4")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    // Logowanie odciskiem palca: systemowe okno biometrii z kluczem w Keystore.
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.fragment:fragment-ktx:1.8.6")
    // Sprawdzanie helpdesku w tle - powiadomienia o nowych zgłoszeniach.
    implementation("androidx.work:work-runtime-ktx:2.10.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.1")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.0")
    implementation("com.squareup.retrofit2:retrofit:2.11.0")
    implementation("com.squareup.okhttp3:logging-interceptor:4.12.0")
    implementation("com.jakewharton.retrofit:retrofit2-kotlinx-serialization-converter:1.0.0")

    debugImplementation("androidx.compose.ui:ui-tooling")
    testImplementation("junit:junit:4.13.2")
}
