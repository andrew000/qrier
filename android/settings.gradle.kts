// Android-застосунок Qrier (етап 2, гілка android-app; docs/plan-android-app.md, п. 13).
// Gradle 9.9.1 з образу android, без wrapper. Залежності — лише google() і mavenCentral(), з перевіркою сум
// (gradle/verification-metadata.xml) і блокуванням версій (gradle.lockfile кожного модуля); збірка --offline.
// Оновлення сум і блокувань — лише `just android-deps`.
pluginManagement {
    repositories {
        google()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "qrier-android"
include(":app", ":lint-rules")
