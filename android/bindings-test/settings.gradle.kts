// JVM-тести Kotlin-прив'язок qrier-ffi (docs/plan-ffi.md, п. 7): той самий місток, що в застосунку, без телефона.
// Залежності — лише з Maven Central, з перевіркою сум (gradle/verification-metadata.xml) і блокуванням версій.
pluginManagement {
    repositories {
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositories {
        mavenCentral()
    }
}

rootProject.name = "qrier-bindings-test"
