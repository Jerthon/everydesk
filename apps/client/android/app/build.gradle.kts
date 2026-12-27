plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

// A parte Kotlin do rustls-platform-verifier (TLS do Control Plane pelo verificador do Android) tem de ter a
// mesma versão do crate rustls-platform-verifier-android que o Cargo.lock fixou.
val rustlsVerifierVersion: String =
    providers
        .fileContents(rootProject.layout.projectDirectory.file("../../../Cargo.lock"))
        .asText
        .map { lock ->
            Regex("name = \"rustls-platform-verifier-android\"\\s*\\nversion = \"([^\"]+)\"")
                .find(lock)
                ?.groupValues
                ?.get(1)
                ?: error("rustls-platform-verifier-android não está no Cargo.lock")
        }.get()

repositories {
    // Só o grupo org.rustls vem deste repositório; o resto continua no Google e no Maven Central.
    exclusiveContent {
        forRepository {
            maven {
                url = uri("https://github.com/rustls/rustls-platform-verifier/raw/maven-archive/android-release-support/maven/")
            }
        }
        filter { includeGroup("org.rustls") }
    }
}

// Chave de assinatura fora do repositório (que vai para o OneDrive): só por variáveis de ambiente.
val releaseKeystore: String? = providers.environmentVariable("EVERYDESK_ANDROID_KEYSTORE").orNull

android {
    namespace = "org.everydesk.client"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "org.everydesk.EveryDesk"
        // O mesmo nível do `cargo ndk --platform` que gera a libeverydesk_ffi.
        minSdk = 29
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    signingConfigs {
        if (releaseKeystore != null) {
            create("release") {
                storeFile = file(releaseKeystore)
                storePassword = providers.environmentVariable("EVERYDESK_ANDROID_KEYSTORE_PASSWORD").get()
                keyAlias = providers.environmentVariable("EVERYDESK_ANDROID_KEY_ALIAS").get()
                keyPassword = providers.environmentVariable("EVERYDESK_ANDROID_KEY_PASSWORD").get()
            }
        }
    }

    buildTypes {
        release {
            // Sem a chave de produção, a de depuração: o APK instala, mas não atualiza um assinado de verdade.
            signingConfig = signingConfigs.getByName(if (releaseKeystore != null) "release" else "debug")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

dependencies {
    implementation("org.rustls:rustls-platform-verifier:$rustlsVerifierVersion")
}

flutter {
    source = "../.."
}
