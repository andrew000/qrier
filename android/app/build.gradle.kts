// Застосунок Qrier для Android (docs/plan-android-app.md). Kotlin + Jetpack Compose (Material 3) над містком
// qrier-ffi (UniFFI, ADR-0090). Нативні бібліотеки, Kotlin-прив'язки й перелік ліцензій кладе в каталог збірки
// рецепт `just android-apk` / `just android-check` до запуску Gradle; у репозиторій вони не потрапляють.
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Підготовлене рецептом: build/qrier/<варіант>/{jni,kotlin,assets}.
val qrier = layout.buildDirectory.dir("qrier")
// Сталий debug-ключ — на іменованому томі android-keys, ніколи в репозиторії й не в образі.
val debugKeystore: String? = providers.gradleProperty("qrierDebugKeystore").orNull
// Образ android-all для Robolectric — з тієї самої перевіреної конфігурації Gradle, без завантаження під час тестів.
val robolectricSdk: Configuration = configurations.create("robolectricSdk")

android {
    namespace = "io.github.qrier_dev.qrier"
    compileSdk = 37
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "io.github.qrier_dev.qrier"
        minSdk = 29
        targetSdk = 37
        versionCode = 1
        versionName = "0.2.0"
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    signingConfigs {
        if (debugKeystore != null) {
            getByName("debug") {
                storeFile = file(debugKeystore)
                storePassword = "android"
                keyAlias = "androiddebugkey"
                keyPassword = "android"
            }
        }
    }

    buildTypes {
        getByName("debug") {
            isMinifyEnabled = false
        }
        getByName("release") {
            // Unsigned: лише для порівняння відтворюваності; ключ release — пізніше, у власника.
            signingConfig = null
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    sourceSets {
        for (variant in listOf("debug", "release")) {
            getByName(variant) {
                kotlin.directories.add(qrier.get().dir("$variant/kotlin").asFile.path)
                jniLibs.directories.add(qrier.get().dir("$variant/jni").asFile.path)
                assets.directories.add(qrier.get().dir("assets").asFile.path)
            }
        }
    }

    packaging {
        jniLibs {
            // Нестиснені й вирівняні .so (16 KB): так їх відображає в пам'ять завантажувач Android 15+.
            useLegacyPackaging = false
        }
        resources {
            excludes += listOf("META-INF/*.version", "META-INF/*.kotlin_module", "DebugProbesKt.bin")
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    lint {
        warningsAsErrors = true
        abortOnError = true
        checkDependencies = false
        // Немає мережі — немає перевірки нових версій залежностей.
        disable += listOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion", "OldTargetApi")
    }

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all { test ->
                test.useJUnit()
                test.systemProperty("robolectric.offline", "true")
                test.systemProperty("robolectric.dependency.dir", layout.buildDirectory.dir("robolectric").get().asFile.path)
                test.systemProperty("roborazzi.test.record", providers.gradleProperty("qrierShots").isPresent.toString())
                test.systemProperty("qrier.shots.dir", providers.gradleProperty("qrierShots").getOrElse(""))
                // Бібліотека для JVM (just android-check): тест симетрії моделі над справжнім містком (ADR-0098).
                val qrierLib = providers.gradleProperty("qrierLib").getOrElse("")
                test.systemProperty("qrier.lib", qrierLib)
                test.systemProperty("jna.library.path", qrierLib)
                test.systemProperty("jna.tmpdir", layout.buildDirectory.dir("jna").get().asFile.path)
                test.dependsOn("copyRobolectricSdk")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.09.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.11.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.0")
    implementation("androidx.core:core-ktx:1.19.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    implementation("net.java.dev.jna:jna:5.19.1@aar")

    lintChecks(project(":lint-rules"))

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.18")
    testImplementation(platform("androidx.compose:compose-bom:2026.09.00"))
    testImplementation("androidx.compose.ui:ui-test-junit4")
    testImplementation("androidx.test:core:1.7.0")
    testImplementation("io.github.takahirom.roborazzi:roborazzi:1.79.0")
    testImplementation("io.github.takahirom.roborazzi:roborazzi-compose:1.79.0")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0")
    // На JVM тестів JNA потребує власної нативної бібліотеки з jar, не з aar.
    testImplementation("net.java.dev.jna:jna:5.19.1")
    debugImplementation("androidx.compose.ui:ui-test-manifest")

    robolectricSdk(providers.gradleProperty("qrierRobolectricSdk").getOrElse("org.robolectric:android-all-instrumented:14-robolectric-10818077-i7"))
}

tasks.register<Copy>("copyRobolectricSdk") {
    from(robolectricSdk)
    into(layout.buildDirectory.dir("robolectric"))
}

dependencyLocking {
    lockAllConfigurations()
}

// Перелік бібліотек Java/Kotlin, що потрапляють в APK, з ліцензіями з POM: `<група:назва:версія>\t<ліцензії>`.
// З нього й залежностей Rust tools/android-licenses.py складає екран «Ліцензії» (генерується, не вручну).
tasks.register("qrierJavaDeps") {
    val output = layout.buildDirectory.file("qrier/java-deps.tsv")
    outputs.file(output)
    doLast {
        val ids = configurations.getByName("releaseRuntimeClasspath").incoming.resolutionResult.allComponents
            .mapNotNull { it.id as? org.gradle.api.artifacts.component.ModuleComponentIdentifier }
        val result = dependencies.createArtifactResolutionQuery()
            .forComponents(ids)
            .withArtifacts(org.gradle.maven.MavenModule::class.java, org.gradle.maven.MavenPomArtifact::class.java)
            .execute()
        val license = Regex("""<license>\s*<name>([^<]+)</name>""", RegexOption.MULTILINE)
        val parent = Regex("""<parent>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*<version>([^<]+)</version>""")
        // POM без ліцензії бере її з батьківського POM (наприклад, guava listenablefuture → guava-parent).
        fun pomText(coordinate: String): String {
            val detached = configurations.detachedConfiguration(dependencies.create("$coordinate@pom"))
            return detached.singleFile.readText()
        }
        val lines = result.resolvedComponents.map { component ->
            val id = component.id as org.gradle.api.artifacts.component.ModuleComponentIdentifier
            var pom = component.getArtifacts(org.gradle.maven.MavenPomArtifact::class.java)
                .filterIsInstance<org.gradle.api.artifacts.result.ResolvedArtifactResult>()
                .firstOrNull()?.file?.readText().orEmpty()
            var names = license.findAll(pom).map { it.groupValues[1].trim() }.toList()
            var depth = 0
            while (names.isEmpty() && depth < 4) {
                val up = parent.find(pom) ?: break
                pom = pomText("${up.groupValues[1]}:${up.groupValues[2]}:${up.groupValues[3]}")
                names = license.findAll(pom).map { it.groupValues[1].trim() }.toList()
                depth += 1
            }
            check(names.isNotEmpty()) { "у POM ${id.displayName} і батьківських немає ліцензії" }
            "${id.group}:${id.module}:${id.version}\t${names.joinToString("|")}"
        }.sorted()
        output.get().asFile.apply { parentFile.mkdirs() }.writeText(lines.joinToString("\n") + "\n")
    }
}
