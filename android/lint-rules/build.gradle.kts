// Власні правила lint застосунку (docs/plan-android-app.md, п. 11): QrierLogging, QrierSaveable,
// QrierSecureDialog, QrierPinString.
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("org.jetbrains.kotlin.jvm")
    id("com.android.lint")
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

dependencies {
    // Версія lint = версія AGP + 23 (9.5.1 → 32.5.1).
    compileOnly("com.android.tools.lint:lint-api:32.5.1")
    compileOnly("com.android.tools.lint:lint-checks:32.5.1")
    testImplementation("com.android.tools.lint:lint-api:32.5.1")
    testImplementation("com.android.tools.lint:lint-checks:32.5.1")
    testImplementation("com.android.tools.lint:lint-tests:32.5.1")
    testImplementation("junit:junit:4.13.2")
}

tasks.jar {
    manifest {
        attributes("Lint-Registry-v2" to "io.github.qrier_dev.qrier.lint.QrierIssueRegistry")
    }
}

dependencyLocking {
    lockAllConfigurations()
}
