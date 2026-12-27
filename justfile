# Єдина точка входу (AGENTS.md §5). Рецепти виконуються в контейнері:
#   docker compose run --rm dev just check
# Винятки: `ci` — у сервісі `ci`; `build-repro`, `lan-test` і `mutation-clean` — на хості, бо керують Docker.

set shell := ["bash", "-euo", "pipefail", "-c"]
# Windows-хост: кожен рядок — у powershell.exe після tools/windows-shell.ps1, однаково з PowerShell і з Git Bash.
# Скрипт веде `bash` у Git Bash, а не в запускач WSL із PATH, і задає OPENSSL_SRC_PERL — Windows-perl для
# OpenSSL (docs/overview.md, «Рецепти на Windows-хості»). Налаштування just не бачать змінних, тож шукає скрипт.
set windows-shell := ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ". ./tools/windows-shell.ps1;"]
# Локальний .env (QRIER_DISK_PROBE): на хості його бачить tools/disk-guard.sh, у контейнері його вже передає compose.
set dotenv-load

# Копія сталого debug-ключа Android (рішення власника 2026-11-25): каталог із qrier-android-debug.keystore на хості;
# задається в .env. Без неї android-key-check і android-apk відмовляють.
keys_backup := env_var_or_default("QRIER_KEYS_BACKUP", "QRIER_KEYS_BACKUP-не-задано")

default:
    @just --list

# Перевірка форматування
fmt:
    cargo fmt --all -- --check

# Лінтер, попередження є помилками. Два проходи, бо Cargo об'єднує фічі (ADR-0046):
# тести вмикають `test-support` через dev-залежності, а споживач крейта збирає його без них.
clippy:
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy --workspace --locked -- -D warnings
    # Журнал діагностики між запусками й тестовий конструктор qrier-ffi є лише з фічами (ADR-0090).
    cargo clippy --locked -p qrier-ffi --all-targets --features debug-diagnostics,test-support -- -D warnings

# Усі тести workspace
# Пропущені тести (наприклад, fe80 без адрес IPv6 link-local у контейнері) пишуть себе у файл QRIER_SKIP_REPORT,
# і рецепт показує їх у підсумку: мовчазного пропуску не буває.
test:
    #!/usr/bin/env bash
    set -euo pipefail
    export QRIER_SKIP_REPORT="${CARGO_TARGET_DIR:-$PWD/target}/qrier-skipped-tests.txt"
    rm -f "$QRIER_SKIP_REPORT"
    status=0
    cargo test --workspace --locked || status=$?
    # Журнал діагностики між запусками є лише з фічею debug-diagnostics (debug-збірка застосунку).
    if [ "$status" -eq 0 ]; then
        cargo test --locked -p qrier-ffi --features debug-diagnostics --test journal || status=$?
    fi
    if [ -s "$QRIER_SKIP_REPORT" ]; then
        echo "Пропущено тестів: $(wc -l < "$QRIER_SKIP_REPORT")"
        sed 's/^/  ПРОПУЩЕНО /' "$QRIER_SKIP_REPORT"
    else
        echo "Пропущено тестів: 0"
    fi
    exit "$status"

# Ліцензії, вразливості, заборонені крейти, джерела. Виняток advisory без рядка `review-by` або з минулим
# терміном є помилкою (ADR-0066): дата лежить у коментарі deny.toml, а не в пам'яті.
deny:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo deny --locked check
    # Винятки advisories і ліцензій окремих крейтів: кожен — зі строком перегляду.
    ids=$(grep -cE '^\s*\{ (id = "RUSTSEC-|crate = "[^"]+", allow = )' deny.toml || true)
    dates=$(grep -oE '^\s*# review-by: [0-9]{4}-[0-9]{2}-[0-9]{2}$' deny.toml | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' || true)
    if [ "$ids" -ne "$(printf '%s' "$dates" | grep -c . || true)" ]; then
        echo "deny.toml: винятків $ids, а рядків review-by інша кількість (ADR-0066)" >&2
        exit 1
    fi
    today=$(date -u +%F)
    for d in $dates; do
        if [[ "$today" > "$d" ]]; then
            echo "deny.toml: термін перегляду винятку $d минув (ADR-0066, docs/plan-store.md §16)" >&2
            exit 1
        fi
    done

# Знімки екранів десктопа без вікна: програмний рендерер tiny-skia малює кожен екран в обох темах у PNG
# (ADR-0084). Старі знімки видаляються: iced_test пише файл, лише коли його немає.
ui-shots dir="docs/ui":
    rm -f {{ dir }}/*.png
    QRIER_UI_SHOTS="$PWD/{{ dir }}" ICED_TEST_BACKEND=tiny-skia cargo test --locked -p qrier-desktop --test shots
    ls -l {{ dir }}

# Документація, попередження є помилками
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# Межі залежностей AGENTS.md §2: tokio є лише в qrier-cli, ядро чисте
boundaries:
    #!/usr/bin/env bash
    set -euo pipefail
    for crate in qrier-crypto qrier-bundle qrier-store qrier-sync qrier-router; do
        if cargo tree -p "$crate" -e normal --locked --prefix none | grep -E '^tokio( |$)'; then
            echo "$crate тягне tokio" >&2
            exit 1
        fi
    done
    cargo tree -p qrier-cli -e normal --locked --prefix none | grep -qE '^tokio '
    # Десктоп бачить робочий простір лише через qrier-core і LAN-транспорт (відповідь власника 2 до
    # docs/plan-ui.md); ядро й крейти нижче не знають інтерфейсу (ADR-0084).
    direct=$(cargo tree -p qrier-desktop -e normal --locked --depth 1 --prefix none | grep -oE '^qrier-[a-z-]+' | sort -u | xargs)
    if [ "$direct" != "qrier-core qrier-desktop qrier-transport-lan" ]; then
        echo "qrier-desktop залежить від: $direct" >&2
        exit 1
    fi
    for crate in qrier-core qrier-cli qrier-store qrier-sync qrier-crypto qrier-transport-lan; do
        if cargo tree -p "$crate" -e normal --locked --prefix none | grep -E '^(iced|wgpu|winit|rfd)[_ -]'; then
            echo "$crate тягне інтерфейс" >&2
            exit 1
        fi
    done
    # Без WebView і JavaScript (рішення власника 2026-11-11, ADR-0084): ні Tauri, ні GTK, ні WebKit у дереві
    # десктопа під Linux і Windows.
    for target in x86_64-unknown-linux-gnu x86_64-pc-windows-msvc; do
        if cargo tree -p qrier-desktop -e normal --locked --target "$target" --prefix none | grep -iE '^(tauri|wry|webkit|webview2|gtk|gdk|glib|javascriptcore)'; then
            echo "qrier-desktop тягне WebView або GTK під $target" >&2
            exit 1
        fi
    done
    # Місток Android (ADR-0090): ядро, десктоп і CLI не знають UniFFI; у бібліотеці застосунку під Android
    # немає генератора прив'язок (askama, uniffi_bindgen) — він лише в qrier-ffi-bindgen.
    for crate in qrier-core qrier-desktop qrier-cli; do
        if cargo tree -p "$crate" -e normal --locked --prefix none | grep -E '^uniffi'; then
            echo "$crate тягне UniFFI" >&2
            exit 1
        fi
    done
    for target in aarch64-linux-android x86_64-linux-android; do
        if cargo tree -p qrier-ffi -e normal --locked --target "$target" --prefix none | grep -E '^(uniffi_bindgen|askama|basic-toml|clap)( |$)'; then
            echo "qrier-ffi під $target тягне генератор прив'язок" >&2
            exit 1
        fi
    done
    # Транспорт не знає ядра і сховища, а з ними й C-коду SQLCipher (ADR-0069).
    for crate in qrier-transport qrier-transport-lan qrier-keystore; do
        if cargo tree -p "$crate" -e normal --locked --prefix none | grep -E '^(qrier-(sync|store|crypto|bundle|router)|rusqlite|libsqlite3-sys|openssl-sys)( |$)'; then
            echo "$crate тягне ядро або сховище" >&2
            exit 1
        fi
    done

# Реєстр versions.toml збігається з файлами, і в них немає закріпленої версії без запису (ADR-0099).
# Без мережі; на хості й у контейнері однаково (потрібен Python 3.11+).
versions-check:
    python3 tools/versions.py check

# Дати закріплення (з історії git) і публікації закріплених версій у versions.toml (ADR-0092, ревізія
# 2026-11-24). Без мережі — крейти з кешу індексу Cargo (тож у контейнері dev:
# `docker compose run --rm dev just versions-dates`) і nightly; з `--network` — решта з реєстрів.
versions-dates *args:
    python3 tools/versions.py dates {{ args }}

# Прибирає з versions.toml прострочені винятки `young` і дописує їх у таблицю «Історія винятків young» ADR-0092
# (рішення власника 2026-11-25, owner-answers-1126). Без мережі. Прострочений виняток versions-check лише
# попереджає, тож запускати — коли попередження з'явилось.
versions-prune:
    python3 tools/versions.py prune

# Нові версії, дати публікації, охолодження, утримання й чинні попередження (ADR-0099). З мережею;
# пише лише dist/versions-outdated-<дата>.md, у репозиторії нічого не змінює. Адреси — docs/overview.md.
versions-outdated:
    python3 tools/versions.py outdated

# Транспорт перевіряється під Windows без лінкування: target запечено в образ (Dockerfile), MSVC не
# потрібен, бо транспортні крейти не тягнуть C-коду (ADR-0069).
windows:
    cargo check --locked --target x86_64-pc-windows-msvc -p qrier-transport -p qrier-transport-lan -p qrier-keystore
    cargo clippy --locked --target x86_64-pc-windows-msvc -p qrier-transport -p qrier-transport-lan -p qrier-keystore -- -D warnings

# Фаззинг цілі t; типова тривалість — 1 година. Nightly лише тут (ADR-0004)
fuzz t seconds="3600":
    bash tools/disk-guard.sh "fuzz {{ t }}"
    cargo +nightly-2026-11-01 fuzz run {{ t }} -- -max_total_time={{ seconds }}

# Збірка всіх fuzz-цілей: зміна API не повинна ламати їх непомітно
fuzz-build:
    cargo +nightly-2026-11-01 fuzz build

# Мінімізація корпусу цілі t
fuzz-cmin t:
    cargo +nightly-2026-11-01 fuzz cmin {{ t }}

# Покриття за рядками для fuzz-цілей крейта на корпусі з репозиторію
fuzz-coverage crate="crypto":
    bash docs/research/fuzz/coverage.sh {{ crate }}

# Покриття qrier-store власними тестами: fuzz-цілей у крейта немає (docs/research/data/coverage-qrier-store.txt)
store-coverage:
    bash docs/research/crate-coverage.sh store

# Покриття qrier-sync власними тестами; покриття fuzz-цілями дає fuzz-coverage (docs/research/data/coverage-qrier-sync.txt)
sync-coverage:
    bash docs/research/crate-coverage.sh sync

# Покриття qrier-router власними тестами: fuzz-цілей у крейта немає (docs/research/data/coverage-qrier-router.txt)
router-coverage:
    bash docs/research/crate-coverage.sh router

# Покриття qrier-cli власними тестами: fuzz-цілей у крейта немає (docs/research/data/coverage-qrier-cli.txt)
cli-coverage:
    bash docs/research/crate-coverage.sh cli

# Усі виміри: байти на рядок seen і acked за довгого обороту (близько пів години) і бенчмарк звіряння.
# Ці виміри не входять ні до check, ні до mutation.
measure seed="1":
    #!/usr/bin/env bash
    set -euo pipefail
    bash tools/disk-guard.sh "виміри"
    {
        echo "# commit=$(git -c safe.directory=/workspace rev-parse --short HEAD) rustc=$(rustc --version)"
        cargo test -p qrier-store --release --locked --test evict -- --ignored --nocapture --exact row_bytes_under_long_churn | grep -E '^(#|[0-9]+\|)'
    } | tee docs/research/data/store-row-churn.txt
    just bench-store {{ seed }}

# Мутаційна перевірка в окремих каталозі збірки й копії коду (AGENTS.md §8). Каталоги збірки процесів — на tmpfs
# /dev/shm (MUTATION_TARGET=/mutation-target — іменований том) із запобіжником пам'яті MUTATION_MEM_MIN_GIB (8 ГіБ).
# MUTATION_SINCE=<commit> — лише мутації нового й зміненого коду (швидкий рівень). Кожен тест має таймаут:
# MUTATION_TEST_TIMEOUT 120 с, модельні MUTATION_MODEL_TIMEOUT 300 с. Стан: dist/mutation-progress.txt
# Лише цей рецепт вмикає мутаційний режим: файли тестів у /dev/shm (ADR-0035).
mutation *args:
    bash tools/disk-guard.sh "мутації"
    bash docs/research/mutation/run.sh {{ args }}

# Продовжує зупинений чи перерваний прогін (рішення власника 2026-11-26): результати з файлу `from`
# (повного результату або dist/mutation-partial.txt) переносяться, виконуються лише решта. Файл з іншого
# commit — лише з MUTATION_RESUME_COMMIT (docs/research/mutation-testing.md, «Продовження прогону»).
# Запуск: docker compose run --rm -T dev just mutation-resume <from> [результат]
mutation-resume from *args:
    bash tools/disk-guard.sh "продовження мутацій"
    MUTATION_RESUME="{{ from }}" bash docs/research/mutation/run.sh {{ args }}

# Вільне місце на диску даних Docker і скільки займає Docker: віртуальний диск (*.vhdx), образи, томи, кеш
# збірки (tools/disk-report.sh, рішення власника 2026-11-25). Потім запобіжник tools/disk-guard.sh (поріг
# 30 ГіБ): код 1, якщо місця менше. Запуск на хості (з PowerShell чи Git Bash); диск — із QRIER_DISK_PROBE.
disk:
    bash tools/disk-report.sh

# Прибирає лише кеш збірки образів і завислі образи (без тегу). Томи (кеші Cargo й Gradle, мутаційні збірки,
# debug-ключ) не чіпає. Автоматично його не викликає жоден рецепт (рішення власника 2026-11-25). Місце
# повертається всередину віртуального диска Docker, а не на диск хоста (docs/overview.md, «Місце на диску»).
docker-prune:
    docker builder prune --force
    docker image prune --force
    bash tools/disk-report.sh

# Видаляє том мутаційних збірок (запуск на хості)
mutation-clean:
    docker volume rm qrier_mutation-target

# Мутаційна перевірка Kotlin-коду застосунку (docs/research/mutation/run-android.sh; запуск на хості). Спершу
# just android-check: копія бере нативну частину й ліцензії з android/app/build/qrier.
mutation-android *args:
    docker compose run --rm android bash docs/research/mutation/run-android.sh {{ args }}

# --- Android (етап 2, ADR-0087). Окремий образ qrier-android:local; на хост Windows нічого не ставиться.
# Запобіжник місця (30 ГіБ) — на кожному рецепті: перед збіркою образу — у контейнері dev, решта — у своєму.

# Збірка образу android (запуск на хості)
android-image:
    docker compose run --rm --no-deps dev bash tools/disk-guard.sh "образ android"
    docker compose build android

# Нативна збірка під Android, arm64-v8a і x86_64, API 29 (запуск на хості)
android-native:
    docker compose run --rm android just _android-native

# Те, що запускає android-native у контейнері: бібліотеки qrier-core і qrier-store, бінарник qrier-cli і
# приклад сховища, що лінкує SQLCipher і OpenSSL (ADR-0024); далі перевірка вирівнювання 16 KB.
[private]
_android-native:
    #!/usr/bin/env bash
    set -euo pipefail
    bash tools/disk-guard.sh "нативна збірка android"
    json=/tmp/android-artifacts.json
    # `cargo build` у середовищі `cargo ndk-env`: `cargo ndk build` JSON-повідомлень не пропускає (ADR-0091).
    bash tools/android-cargo.sh arm64-v8a x86_64 -- --release --locked -p qrier-core -p qrier-store -p qrier-cli > "$json"
    bash tools/android-cargo.sh arm64-v8a x86_64 -- --release --locked -p qrier-store --example bench_reconcile >> "$json"
    bash tools/android-cargo.sh arm64-v8a x86_64 -- --release --locked -p qrier-ffi --lib >> "$json"
    bash tools/android-check-elf.sh "$json"

# Дві чисті нативні збірки під Android у чистих контейнерах і порівняння sha256 (запуск на хості)
android-repro:
    docker compose run --rm android-repro just _repro-clean
    docker compose run --rm android-repro just _android-repro-once a
    docker compose run --rm android-repro just _android-repro-once b
    docker compose run --rm android-repro just _repro-compare

# Одна нативна збірка під Android у чистому контейнері: залежності лише з vendor, шляхи очищені
[private]
_android-repro-once slot:
    #!/usr/bin/env bash
    set -euo pipefail
    QRIER_DISK_FALLBACK=/out bash tools/disk-guard.sh "відтворювана збірка android {{ slot }}"
    export CARGO_TARGET_DIR=/tmp/repro-target
    export RUSTFLAGS="--remap-path-prefix=/workspace=/qrier --remap-path-prefix=/tmp/vendor=/vendor --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$RUSTUP_HOME=/rustup --remap-path-prefix=$ANDROID_NDK_HOME=/ndk"
    mkdir -p "/out/{{ slot }}"
    cargo vendor --locked --versioned-dirs /tmp/vendor > /tmp/vendor.toml
    json=/tmp/android-repro-artifacts.json
    bash tools/android-cargo.sh arm64-v8a x86_64 -- --release --locked --offline -p qrier-cli --config /tmp/vendor.toml > "$json"
    bash tools/android-cargo.sh arm64-v8a x86_64 -- --release --locked --offline -p qrier-store --example bench_reconcile --config /tmp/vendor.toml >> "$json"
    bash tools/android-cargo.sh arm64-v8a x86_64 -- --release --locked --offline -p qrier-ffi --lib --config /tmp/vendor.toml >> "$json"
    for triple in aarch64-linux-android x86_64-linux-android; do
        mkdir -p "/out/{{ slot }}/$triple"
        for exe in qrier-cli bench_reconcile; do
            cp "$(python3 tools/cargo-artifacts.py "$json" exe "$exe" "/$triple/")" "/out/{{ slot }}/$triple/"
        done
        cp "$(python3 tools/cargo-artifacts.py "$json" cdylib qrier_ffi "/$triple/")" "/out/{{ slot }}/$triple/"
    done
    bash tools/android-check-elf.sh "$json"

# Видаляє томи нативних збірок Android і кешу Gradle (запуск на хості)
android-clean:
    docker volume rm qrier_android-target qrier_android-gradle

# JVM-тести Kotlin-прив'язок qrier-ffi без телефона (docs/plan-ffi.md, п. 7; запуск на хості). Залежності
# Gradle — лише з кешу, перевірені сумами: якщо кеш порожній, спершу `just ffi-deps`.
ffi-test:
    docker compose run --rm android just _ffi-test

# Завантажує залежності Gradle для JVM-тестів прив'язок і перезаписує суми й блокування версій
# (android/bindings-test/gradle/verification-metadata.xml, gradle.lockfile). Лише коли версії змінюються.
ffi-deps:
    docker compose run --rm android just _ffi-deps

# libqrier_ffi.so під linux-x86_64 із фічею test-support і Kotlin-прив'язки з неї (режим бібліотеки UniFFI)
[private]
_ffi-bindings:
    #!/usr/bin/env bash
    set -euo pipefail
    bash tools/disk-guard.sh "прив'язки qrier-ffi"
    # Шлях бібліотеки — з JSON-повідомлень Cargo (ADR-0091); каталог іде в Gradle як qrierLib.
    cargo build --locked -p qrier-ffi --features test-support --message-format=json-render-diagnostics > /tmp/ffi-artifacts.json
    lib="$(python3 tools/cargo-artifacts.py /tmp/ffi-artifacts.json cdylib qrier_ffi)"
    mkdir -p android/bindings-test/build
    dirname "$lib" > android/bindings-test/build/qrier-lib-dir
    out=android/bindings-test/build/generated/uniffi
    rm -rf "$out"
    # Чистильник Android (android_cleaner у uniffi.toml крейта) на JVM не працює: окремий конфіг його вимикає.
    cargo run --locked -q -p qrier-ffi-bindgen --bin uniffi-bindgen -- generate --library "$lib" --config android/bindings-test/uniffi-jvm.toml --language kotlin --out-dir "$out" --no-format

[private]
_ffi-test: _ffi-bindings
    cd android/bindings-test && gradle --offline --console=plain -PqrierLib="$(cat build/qrier-lib-dir)" test --rerun

[private]
_ffi-deps: _ffi-bindings
    cd android/bindings-test && gradle --console=plain --write-verification-metadata sha256 --write-locks -PqrierLib="$(cat build/qrier-lib-dir)" test

# --- Android-застосунок (гілка android-app, docs/plan-android-app.md). Gradle 9.9.1 з образу, --offline. ---

# Нативні бібліотеки й Kotlin-прив'язки для застосунку (у android/app/build/qrier): release — бібліотека без фіч,
# debug — з debug-diagnostics; прив'язки кожного варіанта генеруються з його бібліотеки.
[private]
_android-app-native:
    #!/usr/bin/env bash
    set -euo pipefail
    bash tools/disk-guard.sh "нативна частина застосунку android"
    out=android/app/build/qrier
    rm -rf "$out/release" "$out/debug"
    for variant in release debug; do
        features=()
        [ "$variant" = debug ] && features=(--features debug-diagnostics)
        json="/tmp/android-app-$variant.json"
        bash tools/android-cargo.sh arm64-v8a x86_64 -- --release --locked -p qrier-ffi --lib "${features[@]}" > "$json"
        for pair in arm64-v8a:aarch64-linux-android x86_64:x86_64-linux-android; do
            abi="${pair%%:*}"
            triple="${pair#*:}"
            mkdir -p "$out/$variant/jni/$abi"
            cp "$(python3 tools/cargo-artifacts.py "$json" cdylib qrier_ffi "/$triple/")" "$out/$variant/jni/$abi/"
        done
        # Прив'язки — з нестрипнутої бібліотеки під хост із тими самими фічами: release-.so стрипнуто (strip = true),
        # і метаданих UniFFI в ньому немає; метадані від цілі не залежать.
        host="/tmp/android-app-host-$variant.json"
        cargo build --locked -p qrier-ffi --lib "${features[@]}" --message-format=json-render-diagnostics > "$host"
        cargo run --locked -q -p qrier-ffi-bindgen --bin uniffi-bindgen -- generate --library "$(python3 tools/cargo-artifacts.py "$host" cdylib qrier_ffi)" --language kotlin --out-dir "$out/$variant/kotlin" --no-format
    done

# Перелік ліцензій для екрана «Ліцензії»: залежності Rust бібліотеки й Java/Kotlin APK (генерується, не вручну).
[private]
_android-app-licenses:
    #!/usr/bin/env bash
    set -euo pipefail
    out=android/app/build/qrier
    mkdir -p "$out/assets"
    (cd android && gradle --offline --console=plain -q :app:qrierJavaDeps)
    python3 tools/android-licenses.py "$out/java-deps.tsv" "$out/assets/licenses.txt"

# Перевірки застосунку без телефона: lint (зокрема власні правила), JVM- і Robolectric-тести (запуск на хості)
android-check:
    docker compose run --rm android just _android-check

[private]
_android-check: _android-app-native _android-app-licenses _android-host-lib
    cd android && gradle --offline --console=plain :lint-rules:test :app:lintDebug :app:lintRelease :app:testDebugUnitTest --rerun -PqrierLib="$(cat app/build/qrier/host-lib-dir)"

# libqrier_ffi.so для JVM (linux-x86_64) з тими самими фічами, що й debug-збірка застосунку (debug-diagnostics), щоб
# прив'язки debug-варіанта збігалися з нею: тест симетрії моделі над справжнім містком (ADR-0098, TwinsTest).
[private]
_android-host-lib:
    #!/usr/bin/env bash
    set -euo pipefail
    json=/tmp/android-host-lib.json
    cargo build --release --locked -p qrier-ffi --lib --features debug-diagnostics --message-format=json-render-diagnostics > "$json"
    lib="$(python3 tools/cargo-artifacts.py "$json" cdylib qrier_ffi)"
    mkdir -p android/app/build/qrier
    dirname "$lib" > android/app/build/qrier/host-lib-dir

# Знімки всіх екранів у docs/ui/android/ (Robolectric NATIVE + Roborazzi; docs/plan-android-app.md, п. 12)
android-shots:
    docker compose run --rm android just _android-shots

[private]
_android-shots: _android-app-native _android-app-licenses
    rm -f docs/ui/android/*.png
    mkdir -p docs/ui/android
    dir="$PWD/docs/ui/android" && cd android && gradle --offline --console=plain :app:testDebugUnitTest --tests '*ShotsTest' -PqrierShots="$dir"
    ls docs/ui/android

# Debug-APK, підписаний сталим debug-ключем із тому android-keys, і unsigned release-APK — у dist/android/ із SHA-256.
# Спершу android-key-check: без ключа в томі чи з іншим ключем APK не збирається.
android-apk: android-key-check
    docker compose run --rm android just _android-apk

# Ключ у томі android-keys — той самий, що в копії власника (QRIER_KEYS_BACKUP у .env): відбитки сертифіката
# однакові. Тому чи копії немає, відбитки різні — відмова; новий ключ не створюється ніколи (рішення власника
# 2026-11-25). Друкуються лише відбитки. Запуск на хості; копія монтується лише для читання.
android-key-check:
    docker compose run --rm -v "{{ keys_backup }}:/backup:ro" android bash tools/android-key-check.sh

[private]
_android-apk: _android-app-native _android-app-licenses
    #!/usr/bin/env bash
    set -euo pipefail
    key=/android-keys/debug.keystore
    # Ключ ніколи не створюється сам: новий ключ — новий підпис, APK не встановиться поверх наявного, профіль на
    # телефоні загубиться (рішення власника 2026-11-25). Відновлення — з копії (just android-key-check).
    if [ ! -f "$key" ]; then
        echo "у томі android-keys немає debug-ключа: відновіть його з копії (docs/overview.md, «Debug-ключ Android»)" >&2
        exit 1
    fi
    (cd android && gradle --offline --console=plain :app:assembleDebug :app:assembleRelease -PqrierDebugKeystore="$key")
    commit=$(git -c safe.directory=/workspace rev-parse --short HEAD)
    mkdir -p dist/android
    cp android/app/build/outputs/apk/debug/app-debug.apk "dist/android/qrier-$commit-debug.apk"
    cp android/app/build/outputs/apk/release/app-release-unsigned.apk "dist/android/qrier-$commit-release-unsigned.apk"
    cd dist/android && sha256sum "qrier-$commit-debug.apk" "qrier-$commit-release-unsigned.apk" | tee SHA256SUMS

# Відтворюваність unsigned release-APK (К5): дві збірки з нуля (--rerun-tasks) над тими самими .so і порівняння
# sha256. Самі .so двічі відтворювані окремо (just android-repro).
android-apk-repro:
    bash tools/disk-guard.sh "android-apk-repro"
    docker compose run --rm android just _android-apk-repro

[private]
_android-apk-repro: _android-app-native _android-app-licenses
    #!/usr/bin/env bash
    set -euo pipefail
    cd android
    for slot in a b; do
        gradle --offline --console=plain -q :app:assembleRelease --rerun-tasks
        cp app/build/outputs/apk/release/app-release-unsigned.apk "/tmp/release-$slot.apk"
    done
    sha256sum /tmp/release-a.apk /tmp/release-b.apk
    cmp /tmp/release-a.apk /tmp/release-b.apk
    echo "unsigned release-APK побайтово однаковий"

# Гігієна APK (К5): дозволи, резервне копіювання, одна активність, без gms/firebase/мережевих клієнтів, .so на 16 KB,
# у release немає коду журналу між запусками (запуск на хості; спершу just android-apk)
android-audit:
    docker compose run --rm android bash tools/android-audit.sh

# Завантажує залежності Gradle застосунку й перезаписує суми й блокування (android/gradle/verification-metadata.xml,
# gradle.lockfile модулів). Лише коли версії змінюються; мережа — google() і mavenCentral().
android-deps:
    docker compose run --rm android just _android-deps

[private]
_android-deps: _android-app-native
    cd android && gradle --console=plain --write-verification-metadata sha256 --write-locks :lint-rules:test :app:qrierJavaDeps :app:copyRobolectricSdk :app:assembleDebug :app:assembleRelease :app:lintDebug :app:lintRelease :app:testDebugUnitTest

# Ціна аллокатора містка, що затирає все (ADR-0090): bench_reconcile, створення й відкриття профілю телефона,
# приймання 1000 bundle — у режимах system і zeroizing того самого бінарника (qrier-ffi/examples/alloc_*.rs).
# Режими чергуються раундами, щоб дрейф машини діяв на обидва однаково: bench_reconcile — {{ rounds }} раунди,
# приймання — {{ receive_rounds }}. Запускати без паралельного навантаження. Результат —
# docs/research/data/alloc-cost-<commit>-*.tsv.
ffi-alloc-cost rounds="3" receive_rounds="7":
    #!/usr/bin/env bash
    set -euo pipefail
    bash tools/disk-guard.sh "ціна аллокатора"
    commit=$(git -c safe.directory=/workspace rev-parse --short HEAD)
    tree=clean
    if [ -n "$(git -c safe.directory=/workspace status --porcelain)" ]; then tree=dirty; fi
    json=/tmp/alloc-cost.json
    cargo build --release --locked -p qrier-ffi --example alloc_reconcile --example alloc_profile --message-format=json-render-diagnostics > "$json"
    reconcile="$(python3 tools/cargo-artifacts.py "$json" exe alloc_reconcile)"
    profile="$(python3 tools/cargo-artifacts.py "$json" exe alloc_profile)"
    out="docs/research/data/alloc-cost-$commit"
    header="# rustc=$(rustc --version) cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs) commit=$commit tree=$tree"
    for round in $(seq 1 {{ rounds }}); do
        for mode in system zeroizing; do
            { echo "$header alloc=$mode round=$round"; QRIER_ALLOC=$mode QRIER_COMMIT="$commit" QRIER_TREE="$tree" "$reconcile" 1; } > "$out-reconcile-$mode-r$round.tsv"
            { echo "$header alloc=$mode round=$round"; QRIER_ALLOC=$mode "$profile" 1; } > "$out-profile-$mode-r$round.tsv"
            echo "раунд $round: $mode"
        done
    done
    for round in $(seq 1 {{ receive_rounds }}); do
        for mode in system zeroizing; do
            QRIER_ALLOC=$mode "$profile" 1 2> /dev/null | grep '^receive' | sed "s/^/$mode	$round	/" >> "$out-receive-rounds.tsv"
        done
    done
    ls -l "$out"-*

# Бенчмарк звіряння qrier-store: дані в docs/research/data із комітом і seed (docs/research/store-reconcile.md)
bench-store seed="1":
    #!/usr/bin/env bash
    set -euo pipefail
    commit=$(git -c safe.directory=/workspace rev-parse --short HEAD)
    tree=clean
    if [ -n "$(git -c safe.directory=/workspace status --porcelain)" ]; then tree=dirty; fi
    cargo build --release --locked -p qrier-store --example bench_reconcile
    out="docs/research/data/store-reconcile-$commit-seed{{ seed }}.tsv"
    {
        echo "# rustc=$(rustc --version) cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)"
        QRIER_COMMIT="$commit" QRIER_TREE="$tree" "${CARGO_TARGET_DIR:-target}/release/examples/bench_reconcile" {{ seed }}
    } | tee "$out"

# Бюджет контакту: побайтова таблиця для docs/research/sync-budget.md. Тест звіряє її з даними.
sync-budget:
    #!/usr/bin/env bash
    set -euo pipefail
    {
        echo "# commit=$(git -c safe.directory=/workspace rev-parse --short HEAD) rustc=$(rustc --version)"
        cargo test -p qrier-sync --locked --test budget -- --ignored --nocapture budget_table | grep '|'
    } | tee docs/research/data/sync-budget.txt

# Два профілі, обмін картками, повідомлення, зустріч і вхідні: доставка без радіо за кілька хвилин.
# Файли лишаються в dist/demo; PIN тут сталі, бо це демонстрація, а не профіль для справжнього вжитку.
demo:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --release --locked -p qrier-cli
    cli="${CARGO_TARGET_DIR:-target}/release/qrier-cli"
    demo=dist/demo
    if [ -e "$demo" ]; then echo "$demo уже є: just clean видалить його разом із dist/" >&2; exit 1; fi
    mkdir -p "$demo"
    # У контейнері keystore ОС немає: секрети — у файлі явним прапорцем (ADR-0072).
    f=--insecure-secrets-file
    echo 111111 | "$cli" init "$demo/alice" "$demo/alice.secrets" "$f"
    bob=$(echo 222222 | "$cli" init "$demo/bob" "$demo/bob.secrets" "$f" | sed -n 's/^node_id //p')
    echo 111111 | "$cli" card "$demo/alice" "$demo/alice.secrets" "$demo/alice.qrier-card" "$f"
    echo 222222 | "$cli" card "$demo/bob" "$demo/bob.secrets" "$demo/bob.qrier-card" "$f"
    echo 111111 | "$cli" add-contact "$demo/alice" "$demo/alice.secrets" "$demo/bob.qrier-card" --mutual "$f"
    echo 222222 | "$cli" add-contact "$demo/bob" "$demo/bob.secrets" "$demo/alice.qrier-card" --mutual "$f"
    echo 111111 | "$cli" send "$demo/alice" "$demo/alice.secrets" "$bob" "привіт без радіо" "$f"
    printf '111111\n222222\n' | "$cli" meet "$demo/alice" "$demo/alice.secrets" "$demo/bob" "$demo/bob.secrets" "$f"
    echo 222222 | "$cli" inbox "$demo/bob" "$demo/bob.secrets" "$f"

# Один профільний прогін симулятора під perf (лише сервіс profile: потрібен CAP_SYS_ADMIN). Збірка з кадрами
# стека й номерами рядків іде в окремий target; perf.data лишається в каталозі результатів, а звіт за функціями
# (власний час і разом із викликаними) пишеться поряд текстом.
sim-profile scenario="tests/sim/scenarios/sa-10x7.toml" out="dist/sim-profile":
    #!/usr/bin/env bash
    set -euo pipefail
    bash tools/disk-guard.sh "профіль симулятора {{ scenario }}"
    export CARGO_PROFILE_RELEASE_STRIP=false CARGO_PROFILE_RELEASE_DEBUG=line-tables-only RUSTFLAGS="-Cforce-frame-pointers=yes"
    cargo build --release --locked -p qrier-sim
    commit=$(git -c safe.directory=/workspace rev-parse HEAD)
    if [ -n "$(git -c safe.directory=/workspace status --porcelain --untracked-files=no)" ]; then commit="$commit-dirty"; fi
    mkdir -p {{ out }}
    # perf.data лише в томі target: запис perf на змонтований каталог хоста падає з «Bad address».
    data="${CARGO_TARGET_DIR:-target}/perf.data"
    QRIER_COMMIT="$commit" QRIER_RUSTC="$(rustc --version)" perf record -e cpu-clock -F 199 -g -o "$data" "${CARGO_TARGET_DIR:-target}/release/qrier-sim" {{ scenario }} {{ out }}
    {
        echo "# commit=$commit scenario={{ scenario }} perf record -e cpu-clock -F 199 -g; власний час"
        perf report -i "$data" --no-children --sort sym --stdio --percent-limit 0.3 2>/dev/null
    } > {{ out }}/perf-self.txt
    {
        echo "# commit=$commit scenario={{ scenario }} perf record -e cpu-clock -F 199 -g; разом із викликаними"
        perf report -i "$data" --children --sort sym --stdio --percent-limit 1 -g none 2>/dev/null
    } > {{ out }}/perf-children.txt
    # Ланцюги викликів для функцій, що ростуть зі сховищем: розбір за викликачами.
    {
        echo "# commit=$commit scenario={{ scenario }} perf report --no-children -g graph,0.5,callee, поріг 2 %"
        perf report -i "$data" --no-children --sort sym --stdio --percent-limit 2 -g graph,0.5,callee,function,percent 2>/dev/null
    } > {{ out }}/perf-callers.txt

# Графік вартості зустрічі від часу прогону й розміру сховищ із timing-<зерно>.csv (на хості: сервіс plots,
# РС7); png — необов'язковий шлях копії для перегляду
sim-plots timing png="":
    docker compose run --rm plots python3 -I docs/research/plots/meeting_cost.py {{ timing }} {{ png }}

# Запуск на хості (tools/clean.sh); `just clean dry` — лише показати. Лишаються архіви dist/sim-raw*, журнали dist/diag-*,
# .env і незакомічене; томів Docker не чіпає.
# Прибирає збірки, журнали й результати прогонів (target, dist, android, spikes), щоб теку можна було архівувати
clean mode="":
    bash tools/clean.sh {{ mode }}

# Симулятор: сценарій TOML (усі параметри там) і каталог результатів; --trace-only будує лише слід.
# Commit і rustc ідуть у заголовок кожного файла результату; зміни відстежуваних файлів позначаються -dirty.
sim scenario="tests/sim/scenarios/sa-10x1.toml" out="dist/sim" *flags="":
    #!/usr/bin/env bash
    set -euo pipefail
    bash tools/disk-guard.sh "симулятор {{ scenario }}"
    cargo build --release --locked -p qrier-sim
    commit=$(git -c safe.directory=/workspace rev-parse HEAD)
    # Невідстежувані файли не рахуються: результати попереднього прогону лягають у робоче дерево, а текст
    # сценарію й так копіюється в результати разом із його хешем (тегований SHA-256).
    if [ -n "$(git -c safe.directory=/workspace status --porcelain --untracked-files=no)" ]; then commit="$commit-dirty"; fi
    QRIER_COMMIT="$commit" QRIER_RUSTC="$(rustc --version)" "${CARGO_TARGET_DIR:-target}/release/qrier-sim" {{ scenario }} {{ out }} {{ flags }}

# Регресія S1: прогін має бути побайтово як базова таблиця (з 2026-11-25 — після заміни криптографії; рішення власника 2026-11-10,
# docs/research/data/sim/s1-100x7/README.md).
s1-check run:
    bash tests/sim/baseline.sh check {{ run }} docs/research/data/sim/s1-100x7/run-557497f-20261125T182725Z/data.sha256

# Повна перевірка перед злиттям
check: versions-check fmt clippy boundaries windows test deny doc fuzz-build

# Рівні перевірок (рішення власника 2026-11-27, AGENTS.md §8, «Рівні перевірок»). Запуск на хості: tools/tier.sh
# сам іде в контейнери й на Windows-хост, друкує час кожного кроку й пише підсумок у dist/tier/.
# Швидкий рівень — кожна гілка: check, мутації нового коду, test-windows / ffi-test / android-check за зміненим
tier-fast:
    bash tools/tier.sh fast

# Мета — до 90 хв; S1 іде у фоні, мутації — нового коду від останнього злиття, фаззинг — цілей змінених крейтів по 10 хв.
# Повний рівень — перед злиттям у master: ci, платформи, S1, мутації нового коду, фаззинг змінених крейтів
tier-full:
    bash tools/tier.sh full

# Перед випуском 0.x, лише на слово власника «проганяй довге»: повний, але з повними мутаціями й фаззингом усіх цілей по
# 1 год, build-repro, android-apk-repro.
# Випускний — повні мутації, годинний фаззинг, відтворюваність; лише з TIER_LONG=1
tier-release:
    bash tools/tier.sh release

# Фаззинг цілей по `seconds`, `jobs` одночасно (у контейнері dev; tools/fuzz-all.sh); `targets` — через пробіл, порожньо —
# усі. Падіння — помилка.
fuzz-all seconds="600" jobs="6" targets="":
    bash tools/fuzz-all.sh {{ seconds }} {{ jobs }} "{{ targets }}"

# Запуск на Windows-хості: debug-APK і unsigned release-APK у dist/android/, release qrier-desktop і qrier-cli для
# Windows у dist/windows-<commit>/ — усе із SHA-256.
# Збірки для власника одразу після зеленого швидкого рівня
[windows]
owner-builds:
    just android-apk
    just build-windows
    bash tools/owner-windows-dist.sh

# Локальний прогін GitHub Actions у тому самому образі: docker compose run --rm ci just ci
ci:
    bash tools/disk-guard.sh "ci"
    act workflow_dispatch -j check --var ACT=true --pull=false -P ubuntu-latest=qrier-dev:local --container-daemon-socket -

# Два контейнери в окремій docker-мережі (запуск на хості): mDNS, зустріч TCP, доставка в обидва боки й ACK;
# потім те саме з пасивним вузлом B. Збірка з test-support лише заради малих профілів (ADR-0069).
lan-test:
    docker compose --profile lan down
    docker compose run --rm dev cargo build --locked -p qrier-cli --features test-support
    docker compose --profile lan run --rm lan-a bash tests/lan/prepare.sh
    docker compose --profile lan up lan-a lan-b
    docker compose --profile lan run --rm lan-a bash tests/lan/verify.sh
    docker compose --profile lan run --rm lan-a bash tests/lan/prepare.sh
    docker compose --profile lan up lan-a lan-b-passive
    docker compose --profile lan run --rm lan-a bash tests/lan/verify.sh
    docker compose --profile lan run --rm lan-a bash tests/lan/prepare.sh
    docker compose --profile lan up lan-a-courier lan-b-courier lan-c-courier
    docker compose --profile lan run --rm lan-a bash tests/lan/verify-courier.sh
    docker compose --profile lan run --rm lan-a bash tests/lan/prepare.sh
    docker compose --profile lan up lan-a-ll4 lan-b-ll4
    docker compose --profile lan run --rm lan-a bash tests/lan/verify.sh
    docker compose --profile lan run --rm lan-a bash tests/lan/prepare.sh
    docker compose --profile lan up lan-a-ll6 lan-b-ll6
    docker compose --profile lan run --rm lan-a bash tests/lan/verify.sh
    docker compose --profile lan run --rm -e LAN_SCENARIO=timing lan-a bash tests/lan/prepare.sh
    docker compose --profile lan up lan-a-time lan-b-time
    docker compose --profile lan run --rm lan-a bash tests/lan/verify-timing.sh
    docker compose --profile lan run --rm lan-a bash tests/lan/prepare.sh
    docker compose --profile lan up lan-a-64 lan-b-64
    docker compose --profile lan run --rm lan-a bash tests/lan/verify.sh
    docker compose --profile lan run --rm lan-a bash tests/lan/prepare.sh
    docker compose --profile lan up --exit-code-from lan-r-bob lan-r-router lan-r-alice lan-r-bob
    docker compose --profile lan run --rm lan-a grep -q '^routed: ok' /lan/routed.result

# Оцінка wake lock застосунку Android (android-lan, рішення власника 2026-11-19): два вузли в мережі lan, remeet
# 900 с, події «вузли поруч» і секунди з wake lock на 60 с на годину (запуск на хості; tests/lan/wake-events.sh).
lan-wake seconds="1800":
    bash tests/lan/wake-events.sh {{ seconds }}

# Windows-версія: лише на Windows-хості, не в контейнері (AGENTS.md §4; вимоги до хоста — docs/overview.md,
# «Збірка під Windows»). LNK4099 від статичного OpenSSL приглушує .cargo/config.toml.
# tools/build-windows.ps1 знаходить NASM (PATH або Strawberry Perl) і додає його в PATH лише на час рецепта:
# без NASM — помилка, тихої збірки OpenSSL `no-asm` бути не може. Після збірки перевіряє, що в libcrypto є
# aesni_* і vpaes_*, а в exe — AESENC (ADR-0086), і друкує SHA-256 та версії інструментів
# (tools/build-windows-report.ps1; відмінність версій збірку не зупиняє, рішення власника 2026-11-10).
[windows]
build-windows:
    powershell -NoProfile -ExecutionPolicy Bypass -File tools/build-windows.ps1

# Тести крейтів із платформним кодом на Windows-хості (AGENTS.md §5, §7; рішення власника 2026-11-13): сховище з
# точками падіння, keystore (DPAPI), LAN-транспорт, ядро й десктоп. Перед злиттям змін у цих крейтах — зелений.
# На початку — попередження, якщо фізичний адаптер у публічній мережі (tools/network-check.ps1): тести LAN тоді
# можуть падати через брандмауер. Рецепт від цього не зупиняється. Наприкінці — підсумок пропущених тестів
# (tools/test-windows.ps1): тест fe80 без адрес IPv6 link-local не падає, а пропускається вголос (рішення власника
# 2026-11-25: IPv6 на хості вимкнено навмисно).
[windows]
test-windows:
    powershell -NoProfile -ExecutionPolicy Bypass -File tools/test-windows.ps1

# Linux-бінарники для приймання (docs/acceptance-stage1.md): release qrier-desktop і qrier-cli з контейнера в
# dist/linux разом із SHA256SUMS. Бінарники прив'язані до glibc образу (bookworm, 2.36), але просять не новіше
# GLIBC_2.35: найстаріша Ubuntu — 22.04.
build-linux:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --release --locked -p qrier-desktop -p qrier-cli
    mkdir -p dist/linux
    cp "${CARGO_TARGET_DIR:-target}/release/qrier-desktop" "${CARGO_TARGET_DIR:-target}/release/qrier-cli" dist/linux/
    cd dist/linux
    sha256sum qrier-desktop qrier-cli | tee SHA256SUMS
    echo "найновіша версія glibc, якої просять бінарники:"
    objdump -T qrier-desktop qrier-cli | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1

# Дві чисті release-збірки і порівняння sha256 (запуск на хості)
build-repro:
    bash tools/disk-guard.sh "build-repro"
    docker compose build repro
    docker compose run --rm repro just _repro-clean
    docker compose run --rm repro just _repro-once a
    docker compose run --rm repro just _repro-once b
    docker compose run --rm repro just _repro-compare

[private]
_repro-clean:
    rm -rf /out/a /out/b /out/SHA256SUMS

# Одна збірка в чистому контейнері: залежності лише з vendor, шляхи очищені
[private]
_repro-once slot:
    #!/usr/bin/env bash
    set -euo pipefail
    QRIER_DISK_FALLBACK=/out bash tools/disk-guard.sh "відтворювана збірка {{ slot }}"
    export CARGO_TARGET_DIR=/tmp/repro-target
    export RUSTFLAGS="--remap-path-prefix=/workspace=/qrier --remap-path-prefix=/tmp/vendor=/vendor --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$RUSTUP_HOME=/rustup"
    mkdir -p "/out/{{ slot }}"
    cargo vendor --locked --versioned-dirs /tmp/vendor > /tmp/vendor.toml
    # Симулятор виключено: він вмикає test-support у qrier-cli, і об'єднання фіч у спільній збірці
    # внесло б малі профілі й мінімальний Argon2 у бінарник qrier-cli. Місток qrier-ffi і його генератор
    # прив'язок — так само (ADR-0090): генератор вмикає фічу cli UniFFI, а сам місток змінює фічі спільних
    # залежностей (indexmap, serde_core), тож бінарники CLI й десктопа залежали б від того, чи зібрано поруч
    # місток. Місток збирається окремо, як збирається для Android; генератор — інструмент, не артефакт.
    # Шляхи артефактів — із JSON-повідомлень Cargo, а не з розкладки каталогу збірки (ADR-0091).
    json=/tmp/repro-artifacts.json
    cargo build --release --locked --offline --workspace --exclude qrier-sim --exclude qrier-ffi-bindgen --exclude qrier-ffi --config /tmp/vendor.toml --message-format=json-render-diagnostics > "$json"
    cargo build --release --locked --offline -p qrier-ffi --lib --config /tmp/vendor.toml --message-format=json-render-diagnostics >> "$json"
    # Порівнюються rlib, бінарники qrier-cli і qrier-desktop (з вбудованим шрифтом) і приклад сховища, що
    # лінкує SQLCipher і OpenSSL (ADR-0024).
    cargo build --release --locked --offline -p qrier-store --example bench_reconcile --config /tmp/vendor.toml --message-format=json-render-diagnostics >> "$json"
    for exe in qrier-cli qrier-desktop bench_reconcile; do
        cp "$(python3 tools/cargo-artifacts.py "$json" exe "$exe")" "/out/{{ slot }}/"
    done
    python3 tools/cargo-artifacts.py "$json" rlib qrier- | xargs cp -t "/out/{{ slot }}"
    cp "$(python3 tools/cargo-artifacts.py "$json" cdylib qrier_ffi)" "/out/{{ slot }}/"

# Розбіжність будь-якого артефакту є помилкою
[private]
_repro-compare:
    #!/usr/bin/env bash
    set -euo pipefail
    cd /out
    (cd a && find . -type f | LC_ALL=C sort | xargs -r sha256sum) > /tmp/a.sums
    (cd b && find . -type f | LC_ALL=C sort | xargs -r sha256sum) > /tmp/b.sums
    # Порожнє порівняння нічого не доводить.
    test -s /tmp/a.sums
    diff -u /tmp/a.sums /tmp/b.sums
    cp /tmp/a.sums SHA256SUMS
    echo "Збірки ідентичні, артефактів: $(wc -l < SHA256SUMS)"
    cat SHA256SUMS
