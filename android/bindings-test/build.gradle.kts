import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.4.21"
}

// Прив'язки генерує uniffi-bindgen з бібліотеки (рецепт `just ffi-test`); у репозиторій вони не потрапляють.
val generated = layout.buildDirectory.dir("generated/uniffi")
// Каталог libqrier_ffi.so під linux-x86_64 із фічею test-support.
val qrierLib: String = providers.gradleProperty("qrierLib").getOrElse("")

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(false)
    }
    sourceSets["main"].kotlin.srcDir(generated)
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

dependencies {
    implementation("net.java.dev.jna:jna:5.19.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:6.1.3")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:6.1.3")
}

dependencyLocking {
    lockAllConfigurations()
}

tasks.test {
    useJUnitPlatform()
    systemProperty("jna.library.path", qrierLib)
    // JNA не розпаковує власну нативну бібліотеку в /tmp: вона береться з jar у каталог збірки.
    systemProperty("jna.tmpdir", layout.buildDirectory.dir("jna").get().asFile.absolutePath)
    testLogging {
        events("passed", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
