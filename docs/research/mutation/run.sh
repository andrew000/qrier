#!/usr/bin/env bash
# Мутаційна перевірка qrier-crypto, qrier-bundle, qrier-store, qrier-sync, qrier-router, qrier-cli, qrier-core, qrier-transport і qrier-transport-lan. Методику описано в docs/research/mutation-testing.md.
# Запуск у контейнері: docker compose run --rm dev just mutation [файл результату]
#
# Кожна мутація застосовується до окремої копії коду в /tmp і збирається в окремому target-томі
# (AGENTS.md §8), тому робоче дерево і том cargo-target не зачіпаються, а OpenSSL і SQLCipher
# збираються лише під час першого прогону.
# Кожен тест виконується окремим процесом під timeout: тест, що висить на мутанті, зупиняє лише себе.
# Стан прогону: dist/mutation-progress.txt. Кожен результат одразу дописується в dist/mutation-partial.txt,
# тож і перерваний прогін лишає файл, з якого його можна продовжити: just mutation-resume <файл> [результат].
# Не редагуйте цей файл, поки прогін іде: bash читає скрипт частинами за зсувом (AGENTS.md §8).
# Формат рядка результату: індекс|модуль|стан|мутація|кількість тестів|тести
#   caught    виявив хоча б один тест, не лише власний KAT; тест, який не вклався в час, має позначку (timeout)
#   kat-only  виявили лише зафіксовані власні KAT
#   survived  не виявив жоден тест
#   nocompile мутація не збирається або збірка не вклалась у час (дефект цього списку)
#   notapplied шаблон не знайшов код (дефект цього списку)
set -u

WORKERS="${MUTATION_WORKERS:-6}"
JOBS="${MUTATION_JOBS:-2}"
export TEST_TIMEOUT="${MUTATION_TEST_TIMEOUT:-120}"
export MODEL_TIMEOUT="${MUTATION_MODEL_TIMEOUT:-300}"
# Позначка модельних тестів: послідовності proptest проти моделі, скорочення випадку після падіння
# може тривати довго. Звичайні властивості proptest цієї позначки не мають.
export MODEL_TESTS='^(store_follows_the_model|store_follows_the_model_with_tight_row_limits|model_k1|model_k2|model_k4|model_k8|sync_follows_the_model)$'
# Збереження випадків proptest зробило б результат залежним від порядку тестів і мутацій.
export PROPTEST_DISABLE_FAILURE_PERSISTENCE=1
# Мутаційний режим (ADR-0035). PROPTEST_CASES діє лише на блоки, що читають його зі змінної: крейти
# до qrier-store мають явне `cases` у коді, яке її перекриває (mutation-testing.md).
export PROPTEST_CASES=32
# Скорочення випадку йде вже після падіння, тож на стан мутації не впливає.
export PROPTEST_MAX_SHRINK_ITERS=0
# Файли тестів у пам'яті: атомарність перевіряється через abort, а не через fsync.
export MUTATION_TMP="${MUTATION_TMP:-/dev/shm/qrier-mutation}"
BUILD_TIMEOUT="${MUTATION_BUILD_TIMEOUT:-1800}"
# Каталоги збірки процесів — у пам'яті, на tmpfs /mutation-tmpfs контейнера dev з exec (рішення власника 2026-11-27,
# mutation-testing.md, «Каталоги збірки на tmpfs»): записи мутацій не ростять віртуальний диск Docker. /dev/shm не
# годиться: Docker монтує його з noexec. MUTATION_TARGET=/mutation-target повертає іменований том.
TARGET_ROOT="${MUTATION_TARGET:-/mutation-tmpfs/target}"
mkdir -p "$TARGET_ROOT"
TARGET_FSTYPE="$(df --output=fstype "$TARGET_ROOT" | tail -1 | tr -d ' ')"
OUT="${1:-docs/research/data/mutation-all.txt}"
COMMIT="$(git -c safe.directory='*' rev-parse HEAD 2>/dev/null || echo unknown)"
DIRTY="$(git -c safe.directory='*' status --porcelain -- crates 2>/dev/null | wc -l)"
ROOT="$(pwd)"
PROGRESS="$ROOT/${MUTATION_PROGRESS:-dist/mutation-progress.txt}"
mkdir -p "$(dirname "$OUT")" "$(dirname "$PROGRESS")"
PLAN=0
KAT_TESTS='^(session_init_and_first_ratchet_step|hybrid_kem|hybrid_signature|tags_and_ack_commit|sender_keys|pin_slots|direct_bundle|group_bundle_without_hint_or_commit|channel_bundle|ack_bundle_and_proof|envelope_and_padding|frame_encoding|merkle_tree_vectors|file_cid_and_chunk_envelope|fingerprints_match_the_vectors)$'

note() {
    echo "$(date -u +%FT%TZ) $*" >> "$PROGRESS"
}

PARTIAL="$ROOT/${MUTATION_PARTIAL:-dist/mutation-partial.txt}"

# Запобіжник місця (tools/disk-guard.sh, рішення власника 2026-11-10): Docker на WSL2 не має межі
# диска й падає, коли місце скінчиться. Перевірка — перед стартом, перед прогрівом кожного процесу й
# далі перед кожною мутацією (DISK_CHECK_EVERY, типово 1; рішення власника 2026-11-26). Якщо місця менше
# за поріг, спільний файл DISK_STOP зупиняє всі процеси перед наступною мутацією; решта мутацій дістає
# стан `stopped`, а прогін продовжується з файлу результату (just mutation-resume).
DISK_CHECK_EVERY="${MUTATION_DISK_CHECK_EVERY:-1}"
DISK_STOP=/tmp/mutation-disk-stop
DISK_GUARD="$ROOT/tools/disk-guard.sh"

# Каталог збірки процесу не росте разом із прогоном (рішення власника 2026-11-26). Перед кожною
# мутацією з incremental-каталогу кожного крейта прибираються всі сесії, крім найновішої: rustc сам
# лишає по одній, але сесії перерваних і задовгих збірок лишаються назавжди. Кожні TARGET_CHECK_EVERY
# власних мутацій процесу розмір його каталогу збірки порівнюється з розміром після прогріву; якщо він
# виріс більш ніж на TARGET_SLACK_GIB, incremental-каталог видаляється цілком (наступна збірка мутованого
# крейта — з нуля, залежності лишаються). Каталог іншого процесу ніхто не чіпає.
TARGET_CHECK_EVERY="${MUTATION_TARGET_CHECK_EVERY:-5}"
# На tmpfs кожен ГіБ росту — пам'ять, тож типова межа там 1 ГіБ (4,5 ГіБ на процес разом із прогрівом).
if [ "$TARGET_FSTYPE" = tmpfs ]; then
    TARGET_SLACK_GIB="${MUTATION_TARGET_SLACK_GIB:-1}"
else
    TARGET_SLACK_GIB="${MUTATION_TARGET_SLACK_GIB:-4}"
fi
WARM_KIB=""

prune_target() {
    local inc="$CARGO_TARGET_DIR/debug/incremental" dir old size
    if [ -d "$inc" ]; then
        for dir in "$inc"/*/; do
            [ -d "$dir" ] || continue
            find "$dir" -mindepth 1 -maxdepth 1 -type d -name 's-*' -printf '%T@ %p\n' | sort -rn | tail -n +2 | cut -d' ' -f2- \
                | while IFS= read -r old; do rm -rf "$old" "$old.lock"; done
        done
    fi
    if [ -z "$WARM_KIB" ] || [ $((MINE % TARGET_CHECK_EVERY)) -ne 0 ]; then
        return 0
    fi
    size="$(du -sk "$CARGO_TARGET_DIR" 2> /dev/null | cut -f1)"
    if [ -n "$size" ] && [ "$size" -gt $((WARM_KIB + TARGET_SLACK_GIB * 1024 * 1024)) ]; then
        note "target worker=$WORKER: $((size / 1024)) МіБ проти $((WARM_KIB / 1024)) МіБ після прогріву, incremental видалено"
        rm -rf "$inc"
    fi
}

# Запобіжник пам'яті (рішення власника 2026-11-27): каталоги збірки на tmpfs і файли тестів займають пам'ять ВМ, а
# її нестача вбиває rustc (OOM) і дає хибний `nocompile`. Перед прогрівом і перед кожною мутацією: MemAvailable ВМ
# не менше MEM_MIN_GIB, а вільне місце tmpfs, на якому лежать каталоги збірки (межа 36 ГіБ у compose), — не менше
# TMPFS_MIN_GIB. Повний tmpfs дає помилку запису в rustc, а не OOM, але наслідок той самий: хибний `nocompile`. Інакше той самий файл зупинки,
# що й для диска: решта мутацій дістає `stopped`, прогін продовжується з файлу результату.
MEM_MIN_GIB="${MUTATION_MEM_MIN_GIB:-8}"
TMPFS_MIN_GIB="${MUTATION_TMPFS_MIN_GIB:-2}"

mem_ok() {
    local avail_kib shm_kib
    avail_kib="$(awk '/^MemAvailable:/ { print $2 }' /proc/meminfo)"
    if [ -n "$avail_kib" ] && [ "$avail_kib" -lt $((MEM_MIN_GIB * 1024 * 1024)) ]; then
        note "memory stop: $1: MemAvailable $((avail_kib / 1024)) МіБ, менше за ${MEM_MIN_GIB} ГіБ"
        echo "мало пам'яті" > "$DISK_STOP"
        return 1
    fi
    if [ "$TARGET_FSTYPE" = tmpfs ]; then
        shm_kib="$(df -k --output=avail "$TARGET_ROOT" | tail -1 | tr -d ' ')"
        if [ "$shm_kib" -lt $((TMPFS_MIN_GIB * 1024 * 1024)) ]; then
            note "memory stop: $1: на tmpfs каталогів збірки вільно $((shm_kib / 1024)) МіБ, менше за ${TMPFS_MIN_GIB} ГіБ"
            echo "мало пам'яті" > "$DISK_STOP"
            return 1
        fi
    fi
    return 0
}

disk_ok() {
    local message
    if message="$(bash "$DISK_GUARD" "$1" 2>&1)"; then
        mem_ok "$1"
        return
    fi
    note "disk stop: $(echo "$message" | tr '\n' ' ')"
    echo "$message" >&2
    echo "мало місця на диску" > "$DISK_STOP"
    return 1
}

# Причина зупинки з файлу DISK_STOP: місце на диску чи пам'ять.
stop_reason() {
    local reason
    reason="$(cat "$DISK_STOP" 2> /dev/null)"
    echo "${reason:-мало місця на диску}"
}

# Записує результат мутації і стан прогону. Використовує змінні mut() через динамічну область видимості.
report() {
    local state="$1" count="$2" tests="$3" done_count line
    line="$INDEX|$module|$state|$name|$count|$tests"
    echo "$line"
    (
        flock 9
        # Одразу на диск: перерваний прогін продовжується з цього файлу.
        echo "$line" >> "$PARTIAL"
        done_count=$(($(grep -c ' done=' "$PROGRESS") + 1))
        note "done=$done_count/$TOTAL worker=$WORKER $state $((SECONDS - started))s (збірка $((built - started))s, найдовший тест ${slowest:-немає}) $module | $name"
    ) 9> /tmp/mutation-progress.lock
}

# Збирає тести крейта без обмеження тестовим таймаутом. EXES: їхні файли, BUILD_LOG: вивід cargo.
# Залежності оптимізовано лише тут: тести qrier-store стають на 40 % швидшими, а мутований крейт
# збирається як і раніше (mutation-testing.md).
build_tests() {
    local status=0 features=()
    # Журнал діагностики між запусками qrier-ffi є лише з фічею debug-diagnostics: без неї його тести не збираються.
    if [ "$1" = qrier-ffi ]; then
        features=(--features debug-diagnostics)
    fi
    # Шляхи тестів — із JSON-повідомлень Cargo (stdout), діагностика — у BUILD_LOG (stderr; ADR-0091).
    local json="$TEST_TMP.build.json"
    # Без налагоджувальної інформації (вимога власника 2026-11-26 стежити за місцем): прогону вона не потрібна, а
    # саме вона робить тестові програми важкими (qrier-desktop — ~500 МіБ кожна). Кожна мутація переписує їх
    # наново, і віртуальний диск Docker ріс від сумарного обсягу записаного, а не від того, що лишається.
    BUILD_LOG="$(timeout "$BUILD_TIMEOUT" cargo test --config 'profile.dev.package."*".opt-level=2' --config profile.dev.debug=0 -p "$1" "${features[@]}" --locked --lib --tests --no-run --message-format=json-render-diagnostics 2>&1 > "$json")" || status=$?
    EXES="$(python3 tools/cargo-artifacts.py "$json" tests "$1" || true)"
    return "$status"
}

# Виконує кожен тест окремим процесом. Вивід: код виходу, секунди, назва тесту, його таймаут.
run_tests() {
    local exe
    # Перервані й аварійні тести не прибирають за собою, а тут вони займали б пам'ять.
    rm -rf "$TEST_TMP"
    mkdir -p "$TEST_TMP"
    (
        cd "crates/$1" || exit 1
        export TMPDIR="$TEST_TMP"
        for exe in $EXES; do
            # Ігноровані тести є вимірами і породжувачами, вони запускаються лише окремо.
            "$exe" --list 2> /dev/null | sed -n 's/: test$//p' \
                | grep -vxFf <("$exe" --list --ignored 2> /dev/null | sed -n 's/: test$//p') \
                | sed "s|^|$exe |"
        done | xargs -r -n 2 -P "$JOBS" bash -c '
            start=$SECONDS
            code=0
            limit=$TEST_TIMEOUT
            if [[ "${1##*::}" =~ $MODEL_TESTS ]]; then
                limit=$MODEL_TIMEOUT
            fi
            timeout -k 5 "$limit" "$0" --exact "$1" > /dev/null 2>&1 || code=$?
            echo "$code $((SECONDS - start)) $1 $limit"'
    )
    rm -rf "$TEST_TMP"
}

# Мутації нового й зміненого коду (швидкий рівень, рішення власника 2026-11-27): MUTATION_SINCE — commit, від
# якого рахуються зміни (типово tools/tier.sh дає merge-base з master). Мутація виконується, якщо:
# - її рядок у цьому списку новий або змінений від MUTATION_SINCE;
# - або вона змінює рядок файла, який від MUTATION_SINCE додано чи змінено (git diff -U0 робочого дерева);
# - або її шаблон більше не знаходить коду в зміненому файлі: тоді вона дасть `notapplied`, дефект списку.
# Вибір робиться один раз, у плані прогону, і лягає у файл SINCE_KEYS; робочі процеси лише читають його.
SINCE_KEYS=/tmp/mutation-since-keys
SINCE_FILE=/tmp/mutation-since-file.rs
declare -A SINCE_LINES=() SINCE_NEW=()

load_since() {
    local base="$1" line file="" c d key
    if ! git -c safe.directory='*' cat-file -e "$base^{commit}" 2> /dev/null; then
        echo "MUTATION_SINCE: commit $base не знайдено" >&2
        return 1
    fi
    while IFS= read -r line; do
        case "$line" in
            '+++ b/'*) file="${line#+++ b/}" ;;
            '+++ '*) file="" ;;
            '@@ '*)
                [ -n "$file" ] || continue
                c="$(echo "$line" | sed -n 's/^@@ -[0-9,]* +\([0-9]*\)\(,\([0-9]*\)\)\{0,1\} @@.*/\1/p')"
                d="$(echo "$line" | sed -n 's/^@@ -[0-9,]* +\([0-9]*\)\(,\([0-9]*\)\)\{0,1\} @@.*/\3/p')"
                d="${d:-1}"
                # Вилучені рядки (d = 0) — між рядками c і c + 1 нового файла.
                if [ "$d" -eq 0 ]; then
                    SINCE_LINES["$file"]+="$c-$((c + 1)) "
                else
                    SINCE_LINES["$file"]+="$c-$((c + d - 1)) "
                fi
                ;;
        esac
    done < <(git -c safe.directory='*' diff -U0 --no-color "$base" -- 'crates/*.rs')
    while IFS= read -r key; do
        SINCE_NEW["$key"]=1
    done < <(git -c safe.directory='*' diff --no-color "$base" -- docs/research/mutation/run.sh \
        | sed -n 's/^+    mut \([^ ]*\) "\([^"]*\)".*/\1|\2/p' | sed 's/@[^|]*|/|/')
    : > "$SINCE_KEYS"
}

# Чи змінює мутація expr рядки файла file, змінені від MUTATION_SINCE.
mutates_changed_lines() {
    local file="$1" expr="$2" ranges="${SINCE_LINES["$1"]:-}" a b lo hi r
    [ -n "$ranges" ] || return 1
    cp "$file" "$SINCE_FILE"
    perl -0pi -e "$expr" "$SINCE_FILE"
    # Шаблон не знайшов коду в зміненому файлі: мутація має виконатися й показати `notapplied`.
    if cmp -s "$file" "$SINCE_FILE"; then
        return 0
    fi
    while read -r a b; do
        lo="$a"
        if [ "$b" -eq 0 ]; then
            hi=$((a + 1))
        else
            hi=$((a + b - 1))
        fi
        for r in $ranges; do
            if [ "${r%-*}" -le "$hi" ] && [ "${r#*-}" -ge "$lo" ]; then
                return 0
            fi
        done
    done < <(diff -U0 "$file" "$SINCE_FILE" | sed -n 's/^@@ -\([0-9]*\)\(,\([0-9]*\)\)\{0,1\} .*/\1 \3/p' | awk '{ print $1, ($2 == "" ? 1 : $2) }')
    return 1
}

since_selected() {
    local key="$1" file="$2" expr="$3"
    if [ "$PLAN" -ne 1 ]; then
        grep -qxF -- "$key" "$SINCE_KEYS"
        return
    fi
    if [ -n "${SINCE_NEW["$key"]+x}" ] || mutates_changed_lines "$file" "$expr"; then
        echo "$key" >> "$SINCE_KEYS"
        return 0
    fi
    return 1
}

# Кожен робочий процес обробляє свою частину списку.
mut() {
    local module="$1" name="$2" expr="$3"
    INDEX=$((INDEX + 1))
    # `модуль@крейт`: мутується файл модуля, а тести запускаються іншого крейта (`core` → qrier-core). Так
    # перевіряються зміни, які бачить лише тест іншого крейта, — затирання секретів у qrier-sync бачить
    # аллокатор-свідок у тестах qrier-core (гілка core-zeroize).
    local tests_of=""
    if [[ "$module" == *@* ]]; then
        tests_of="qrier-${module#*@}"
        module="${module%@*}"
    fi
    # MUTATION_ONLY: регулярний вираз над «модуль|назва», щоб перевірити лише змінений код.
    if [ -n "${MUTATION_ONLY:-}" ] && ! [[ "$module|$name" =~ $MUTATION_ONLY ]]; then
        return 0
    fi
    # Продовження: результат із попереднього файлу переноситься з нинішнім індексом, мутація не виконується.
    if [ -n "${KEEP["$module|$name"]+x}" ]; then
        if [ "$PLAN" -eq 1 ]; then
            local kept="${KEEP["$module|$name"]}"
            echo "keep|$INDEX|$module|${kept%%|*}|$name|${kept#*|}"
        fi
        return 0
    fi
    # Модулі `bundle/x`, `store/x`, `sync/x`, `router/x`, `cli/x`, `core/x`, `transport/x`, `lan/x`, `desktop/x` і `ffi/x` належать крейтам qrier-bundle, qrier-store, qrier-sync, qrier-router, qrier-cli, qrier-core, qrier-transport, qrier-transport-lan, qrier-desktop і qrier-ffi, решта qrier-crypto.
    local crate=qrier-crypto stem="$module"
    case "$module" in
        bundle/*)
            crate=qrier-bundle
            stem="${module#bundle/}"
            ;;
        store/*)
            crate=qrier-store
            stem="${module#store/}"
            ;;
        sync/*)
            crate=qrier-sync
            stem="${module#sync/}"
            ;;
        router/*)
            crate=qrier-router
            stem="${module#router/}"
            ;;
        cli/*)
            crate=qrier-cli
            stem="${module#cli/}"
            ;;
        keystore/*)
            crate=qrier-keystore
            stem="${module#keystore/}"
            ;;
        core/*)
            crate=qrier-core
            stem="${module#core/}"
            ;;
        transport/*)
            crate=qrier-transport
            stem="${module#transport/}"
            ;;
        lan/*)
            crate=qrier-transport-lan
            stem="${module#lan/}"
            ;;
        desktop/*)
            crate=qrier-desktop
            stem="${module#desktop/}"
            ;;
        ffi/*)
            crate=qrier-ffi
            stem="${module#ffi/}"
            ;;
    esac
    local test_crate="${tests_of:-$crate}"
    if [ -n "${MUTATION_SINCE:-}" ] && ! since_selected "$module|$name" "crates/$crate/src/$stem.rs" "$expr"; then
        return 0
    fi
    if [ "$PLAN" -eq 1 ]; then
        echo "run|$test_crate"
        return 0
    fi
    # Розподіл за лічильником виконуваних мутацій, а не за індексом: перенесені й відкинуті MUTATION_ONLY
    # мутації не перекошують навантаження процесів.
    PICK=$((PICK + 1))
    [ $((PICK % WORKERS)) -eq "$WORKER" ] || return 0
    MINE=$((MINE + 1))
    # До перевірки місця: `report` бере ці змінні, а під `set -u` зупинка без них ламала прогін (2026-11-25).
    local started=$SECONDS built=$SECONDS slowest=""
    if [ ! -e "$DISK_STOP" ] && [ $((MINE % DISK_CHECK_EVERY)) -eq 0 ]; then
        disk_ok "мутація $INDEX, процес $WORKER" || true
    fi
    if [ -e "$DISK_STOP" ]; then
        report stopped 0 "$(stop_reason)"
        return 0
    fi
    prune_target
    started=$SECONDS
    built=$SECONDS
    note "start worker=$WORKER $module | $name"
    local file="crates/$crate/src/$stem.rs"
    cp "$file" "$WORK/orig.rs"
    perl -0pi -e "$expr" "$file"
    if cmp -s "$file" "$WORK/orig.rs"; then
        report notapplied 0 ""
        return 0
    fi
    local build_status=0
    build_tests "$test_crate" || build_status=$?
    built=$SECONDS
    if [ "$build_status" -ne 0 ]; then
        cp "$WORK/orig.rs" "$file"
        if [ "$build_status" -eq 124 ]; then
            report nocompile 0 "timeout збірки"
        else
            report nocompile 0 "$(echo "$BUILD_LOG" | grep -m1 -E '^error')"
        fi
        return 0
    fi
    local results
    results="$(run_tests "$test_crate")"
    cp "$WORK/orig.rs" "$file"
    # Порожній результат означає, що тести не запускалися, а не що мутація вижила.
    if [ -z "$results" ]; then
        report nocompile 0 "тести не запускалися"
        return 0
    fi
    slowest="$(echo "$results" | sort -k2,2n | tail -1 | awk '{ print $2 "s " $3 }')"
    local failed count list
    failed="$(echo "$results" | awk '$1 != 0 {
        test_name = $3
        sub(/^.*::/, "", test_name)
        print test_name (($1 == 124 || $1 == 137) ? "(timeout)" : "")
    }' | sort -u)"
    count="$(echo "$failed" | grep -c .)"
    list="$(echo "$failed" | tr '\n' ' ' | sed 's/ $//')"
    if [ "$count" -eq 0 ]; then
        report survived 0 ""
    elif ! echo "$failed" | grep -qvE "$KAT_TESTS"; then
        report kat-only "$count" "$list"
    else
        report caught "$count" "$list"
    fi
}

mutations() {
    # kem: комбайнер і перевірка нульового секрету.
    # X-Wing (рішення власника 2026-11-25): одержувач лише RejectNonContrib, відправник перевіряє pk_X, ключ автентифікації — X25519.
    mut xwing "декапсуляція без RejectNonContrib" 's/key: DecapsulationKeyRejectNonContrib,/key: x_wing::DecapsulationKey,/; s/let key = DecapsulationKeyRejectNonContrib::from\(\*seed\);/let key = x_wing::DecapsulationKey::from(*seed);/'
    mut xwing "pk_X не перевіряється" 's/\n\s+check_x25519_public\(&pk_x\)\?;//'
    mut xwing "неканонічний u приймається" 's/let canonical = u\[31\] & 0x80 == 0 && \{/let canonical = true || {/'
    mut xwing "малий порядок приймається" 's/\.was_contributory\(\)\n/.was_contributory() | true\n/'
    mut xwing "u = p вважається канонічним" 's/let mut less = false;/let mut less = true;/'
    mut kem "DH автентифікації без перевірки ключа" 's/\n\s+check_x25519_public\(public\)\?;//'
    mut kem "нульовий DH автентифікації приймається" 's/if shared\.was_contributory\(\) \{/if true {/'
    mut kem "ключ автентифікації не перевіряється" 's/\n\s+check_x25519_public\(&auth\)\?;//'

    # qrier-bundle: bundle_id, AAD, перевірки розбору, padding, конверт, ACK.
    mut bundle/bundle "payload не входить до bundle_id" 's/tagged\(CONTEXT_ID, &\[&header\.aad\(\), payload\]\)/{ let _ = payload; tagged(CONTEXT_ID, \&[\&header.aad()]) }/'
    mut bundle/bundle "незмінні поля не входять до bundle_id" 's/tagged\(CONTEXT_ID, &\[&header\.aad\(\), payload\]\)/{ let _ = header; tagged(CONTEXT_ID, \&[payload]) }/'
    mut bundle/bundle "контекст bundle_id змінено" 's/CONTEXT_ID: &str = "qrier 2026-11-25 bundle-id v1"/CONTEXT_ID: \&str = "qrier 2026-11-25 bundle-id v2"/'
    mut bundle/header "версія 1 приймається" 's/if self\.version != VERSION \{/if self.version != VERSION \&\& self.version != 1 {/'
    mut bundle/bundle "bundle_id не перевіряється під час розбору" 's/if id_of\(&header, payload\) != header\.bundle_id \{\n\s+return Err\(BundleError::IdMismatch\);\n\s+\}//'
    mut bundle/bundle "значення полів не перевіряються під час розбору" 's/\n\s+header\.validate\(\)\?;//'
    mut bundle/bundle "size_class не звіряється з довжиною" 's/if header\.size_class\(\) != Some\(class\) \{\n\s+return Err\(BundleError::ClassMismatch\);\n\s+\}/let _ = class;/'
    mut bundle/bundle "created_at не округлюється" 's/let created_at = params\.created_at - params\.created_at % CREATED_AT_PRECISION;/let created_at = params.created_at; let _ = CREATED_AT_PRECISION;/'
    mut bundle/bundle "prepare приймає ACK" 's/if self\.kind == Kind::Ack \{\n\s+return Err\(BundleError::UnsupportedKind\);\n\s+\}//'
    mut bundle/bundle "відсутній route_hint нульовий" 's/Some\(hint\) => \*hint\.as_bytes\(\),\n\s+None => random\(rng\),/Some(hint) => *hint.as_bytes(),\n            None => [0u8; 16],/'
    mut bundle/bundle "відсутній ack_commit нульовий" 's/Some\(commit\) => \*commit\.as_bytes\(\),\n\s+None => random\(rng\),/Some(commit) => *commit.as_bytes(),\n            None => [0u8; 16],/'
    mut bundle/bundle "довжина payload не перевіряється" 's/if payload\.len\(\) == self\.payload_capacity\(\) \{/if payload.len() != usize::MAX {/'
    mut bundle/bundle "priority не перевіряється в prepare" 's/\n\s+validate_priority\(params\.priority\)\?;//'
    mut bundle/bundle "ttl не перевіряється в prepare" 's/\n\s+validate_ttl\(params\.ttl\)\?;//'
    mut bundle/bundle "hops переповнюється" 's/self\.header\.hops\.saturating_add\(1\)/self.header.hops.wrapping_add(1)/'
    mut bundle/bundle "strip_route_hint нічого не змінює" 's/self\.header\.route_hint = random\(rng\);/let _: [u8; 16] = random(rng);/'
    mut bundle/bundle "strip_route_hint пише нулі" 's/self\.header\.route_hint = random\(rng\);/let _ = \&rng; self.header.route_hint = [0u8; 16];/'
    mut bundle/header "version не входить до AAD" 's/&\[self\.version\]\[\.\.\],/\&[0u8][..],/'
    mut bundle/header "kind не входить до AAD" 's/\n\s+&\[self\.kind\],//'
    mut bundle/header "flags не входить до AAD" 's/\n\s+&\[self\.flags\],//'
    mut bundle/header "dest_tag не входить до AAD" 's/\n\s+&self\.dest_tag,//'
    mut bundle/header "ack_commit не входить до AAD" 's/\n\s+&self\.ack_commit,//'
    mut bundle/header "created_at не входить до AAD" 's/\n\s+&self\.created_at,//'
    mut bundle/header "ttl не входить до AAD" 's/\n\s+&self\.ttl,//'
    mut bundle/header "priority не входить до AAD" 's/\n\s+&\[self\.priority\],//'
    mut bundle/header "size_class не входить до AAD" 's/\n\s+&\[self\.size_class\],//'
    mut bundle/header "версія не перевіряється" 's/if self\.version != VERSION \{\n\s+return Err\(BundleError::UnsupportedVersion\);\n\s+\}//'
    mut bundle/header "вид не перевіряється" 's/\n\s+self\.kind\(\)\?;//'
    mut bundle/header "прапорці не перевіряються" 's/\n\s+Flags::from_byte\(self\.flags\)\.ok_or\(BundleError::UnknownFlags\)\?;//'
    mut bundle/header "priority не перевіряється під час розбору" 's/\n\s+validate_priority\(self\.priority\)\?;//'
    mut bundle/header "ttl не перевіряється під час розбору" 's/\n\s+validate_ttl\(self\.ttl\(\)\)\?;//'
    mut bundle/header "created_at не перевіряється під час розбору" 's/if !self\.created_at\(\)\.is_multiple_of\(CREATED_AT_PRECISION\) \{\n\s+return Err\(BundleError::InvalidCreatedAt\);\n\s+\}//'
    mut bundle/header "межа priority" 's/if priority > MAX_PRIORITY/if priority >= MAX_PRIORITY/'
    mut bundle/header "межа ttl" 's/ttl > MAX_TTL_SECONDS/ttl >= MAX_TTL_SECONDS/'
    mut bundle/header "нульовий ttl приймається" 's/if ttl == 0 \|\| ttl > MAX_TTL_SECONDS/if ttl > MAX_TTL_SECONDS/'
    mut bundle/class "smallest_for ігнорує накладні витрати" 's/\.plaintext_capacity\(overhead\)\n\s+\.is_ok_and/.plaintext_capacity(0)\n                    .is_ok_and/'
    mut bundle/class "межа класу зсунута" 's/\.is_ok_and\(\|capacity\| plaintext_len <= capacity\)/.is_ok_and(|capacity| plaintext_len < capacity)/'
    mut bundle/class "ємність без заголовка" 's/self\.bytes\(\) - HEADER_LEN/self.bytes()/'
    mut bundle/padding "ненульове доповнення приймається" 's/if padding\.iter\(\)\.any\(\|byte\| \*byte != 0\) \{\n\s+return Err\(BundleError::InvalidEncoding\);\n\s+\}/let _ = padding;/'
    mut bundle/padding "ємність не враховує префікс" 's/data\.len\(\) > capacity\.saturating_sub\(PADDING_OVERHEAD\)/data.len() > capacity/'
    mut bundle/padding "префікс довжини не записується" 's/out\[\.\.PADDING_OVERHEAD\]\.copy_from_slice\(&length\.to_le_bytes\(\)\);/let _ = length;/'
    mut bundle/envelope "зайві байти приймаються" 's/if !rest\.is_empty\(\) \{\n\s+return Err\(BundleError::InvalidEncoding\);\n\s+\}/let _ = rest;/'
    mut bundle/envelope "межа вхідної довжини не перевіряється" 's/if bytes\.len\(\) > Bundle::MAX_LEN \{\n\s+return Err\(BundleError::TooLarge\);\n\s+\}//'
    mut bundle/envelope "межа довжини під час кодування не перевіряється" 's/if capacity > Bundle::MAX_LEN \{\n\s+return Err\(BundleError::TooLarge\);\n\s+\}//'
    mut bundle/ack "matches не звіряє секрет" 's/AckSecret::verify\(&self\.secret, &bundle\.ack_commit\(\)\)/{ let _ = bundle; true }/'
    mut bundle/ack "commit не від секрету" 's/AckSecret::from_bytes\(&self\.secret\)\.commit\(\)/AckCommit::from_bytes([0u8; 16])/'
    mut bundle/ack "from_bundle не звіряє вид" 's/if bundle\.kind\(\) != Kind::Ack \{\n\s+return Err\(BundleError::UnsupportedKind\);\n\s+\}//'
    mut bundle/ack "from_bundle не звіряє клас" 's/if bundle\.size_class\(\) != SizeClass::K1\n\s+\|\| bundle\.ack_commit/if bundle.ack_commit/'
    mut bundle/ack "from_bundle не звіряє ack_commit" 's/if bundle\.size_class\(\) != SizeClass::K1\n\s+\|\| bundle\.ack_commit\(\) != AckCommit::from_bytes\(\[0u8; 16\]\)/if bundle.size_class() != SizeClass::K1/'
    mut bundle/ack "from_bundle не звіряє flags" 's/\n\s+\|\| bundle\.flags\(\) != Flags::NONE//'
    mut bundle/ack "from_bundle не звіряє priority" 's/\n\s+\|\| bundle\.priority\(\) != 0//'
    mut bundle/ack "from_bundle приймає ненульове доповнення" 's/if padding\.iter\(\)\.any\(\|byte\| \*byte != 0\) \{\n\s+return Err\(BundleError::InvalidEncoding\);\n\s+\}/let _ = padding;/'
    mut bundle/ack "ACK із випадковим ack_commit" 's/PreparedBundle::new\(&params, route_hint, \[0u8; 16\]\)\?/PreparedBundle::new(\&params, route_hint, route_hint)?/'
    mut bundle/ack "route_hint ACK нульовий" 's/rng\.fill_bytes\(&mut route_hint\);/let _ = \&rng;/'
    mut bundle/ack "доказ записано не на початок payload" 's/payload\[\.\.Self::LEN\]\.copy_from_slice\(&self\.to_bytes\(\)\);/payload[1..=Self::LEN].copy_from_slice(\&self.to_bytes());/'

    # qrier-bundle: дерево Меркла.
    mut bundle/merkle "контекст листка дорівнює контексту вузла" 's/CONTEXT_LEAF: &str = "qrier 2026-11-25 merkle-leaf v1"/CONTEXT_LEAF: \&str = "qrier 2026-11-25 merkle-node v1"/'
    mut bundle/merkle "контекст листка змінено" 's/CONTEXT_LEAF: &str = "qrier 2026-11-25 merkle-leaf v1"/CONTEXT_LEAF: \&str = "qrier 2026-11-25 merkle-leaf v2"/'
    mut bundle/merkle "контекст вузла змінено" 's/CONTEXT_NODE: &str = "qrier 2026-11-25 merkle-node v1"/CONTEXT_NODE: \&str = "qrier 2026-11-25 merkle-node v2"/'
    mut bundle/merkle "вузол не залежить від лівого" 's/tagged\(CONTEXT_NODE, &\[left, right\]\)/{ let _ = left; tagged(CONTEXT_NODE, \&[right]) }/'
    mut bundle/merkle "вузол не залежить від правого" 's/tagged\(CONTEXT_NODE, &\[left, right\]\)/{ let _ = right; tagged(CONTEXT_NODE, \&[left]) }/'
    mut bundle/merkle "діти вузла переставлені" 's/tagged\(CONTEXT_NODE, &\[left, right\]\)/tagged(CONTEXT_NODE, \&[right, left])/'
    mut bundle/merkle "поділ навпіл замість степеня двійки" 's/1 << \(count - 1\)\.ilog2\(\)/count.div_ceil(2)/'
    mut bundle/merkle "proof_len не перевіряє індекс" 's/if index >= count \{\n\s+return None;\n\s+\}//'
    mut bundle/merkle "довжина доказу не перевіряється" 's/if proof_len\(index, count\)\? != proof\.len\(\) \{\n\s+return None;\n\s+\}//'
    mut bundle/merkle "сусід зліва в лівій гілці" 's/node_hash\(&walk\(leaf, index, k, rest\), sibling\)/node_hash(sibling, \&walk(leaf, index, k, rest))/'
    mut bundle/merkle "сусід справа в правій гілці" 's/node_hash\(sibling, &walk\(leaf, index - k, count - k, rest\)\)/node_hash(\&walk(leaf, index - k, count - k, rest), sibling)/'
    mut bundle/merkle "доказ лівої гілки бере лівого сусіда" 's/out\.push\(root\(right\)\?\);/out.push(root(left)?);/'
    mut bundle/merkle "доказ правої гілки бере правого сусіда" 's/out\.push\(root\(left\)\?\);/out.push(root(right)?);/'
    mut bundle/merkle "індекс у правій гілці не зміщується" 's/collect_proof\(right, index - left\.len\(\), out\)\?;/collect_proof(right, index, out)?;/'

    # qrier-bundle: файли.
    mut bundle/chunk "cid не залежить від довжини" 's/tagged\(CONTEXT_CID, &\[root, &file_len\.to_le_bytes\(\)\]\)/{ let _ = file_len; tagged(CONTEXT_CID, \&[root]) }/'
    mut bundle/chunk "cid не залежить від кореня" 's/tagged\(CONTEXT_CID, &\[root, &file_len\.to_le_bytes\(\)\]\)/{ let _ = root; tagged(CONTEXT_CID, \&[\&file_len.to_le_bytes()]) }/'
    mut bundle/chunk "контекст cid змінено" 's/CONTEXT_CID: &str = "qrier 2026-11-25 cid v1"/CONTEXT_CID: \&str = "qrier 2026-11-25 cid v2"/'
    mut bundle/chunk "verify не звіряє cid" 's/if cid_of\(&root, self\.file_len\) != self\.cid \{\n\s+return Err\(BundleError::InvalidChunk\);\n\s+\}/let _ = root;/'
    mut bundle/chunk "форма не звіряє довжину доказу" 's/if merkle::proof_len\(index, count\) != Some\(proof_hashes\)\n\s+\|\| data_len/let _ = proof_hashes;\n        if data_len/'
    mut bundle/chunk "форма не звіряє довжину даних" 's/ != Some\(proof_hashes\)\n\s+\|\| data_len != chunk_len\(file_len, index, count\)\n/ != Some(proof_hashes)\n/'
    mut bundle/chunk "межа файлу меша" 's/file_len <= MAX_MESH_FILE/file_len < MAX_MESH_FILE/'
    mut bundle/chunk "межа файлу прямого лінку" 's/file_len <= MAX_DIRECT_FILE/file_len < MAX_DIRECT_FILE/'
    mut bundle/chunk "порожній файл дозволено" 's/if file_len == 0 \{\n\s+Err\(BundleError::EmptyFile\)\n\s+\} else if file_len <= MAX_MESH_FILE/if file_len <= MAX_MESH_FILE/'
    mut bundle/chunk "великий файл без no_relay" 's/Self::DirectOnly => Flags::NO_RELAY/Self::DirectOnly => Flags::NONE/'
    mut bundle/chunk "кратний файл із порожнім останнім фрагментом" 's/if rest == 0 \{/if false {/'
    mut bundle/chunk "кількість фрагментів без межі файлу" 's/FilePolicy::for_len\(file_len\)\?;\n\s+usize::try_from\(file_len\.div_ceil/usize::try_from(file_len.div_ceil/'
    mut bundle/chunk "дерево будується без межі файлу" 's/FilePolicy::for_len\(file_len\)\?;\n\s+let leaves/let leaves/'
    mut bundle/chunk "begin ігнорує межу кількості файлів" 's/if self\.files\.len\(\) >= self\.limits\.max_files \|\| reserved/if reserved/'
    mut bundle/chunk "begin ігнорує межу байтів" 's/self\.files\.len\(\) >= self\.limits\.max_files \|\| reserved > self\.limits\.max_buffered_bytes/{ let _ = reserved; self.files.len() >= self.limits.max_files }/'
    mut bundle/chunk "межа кількості файлів зсунута" 's/self\.files\.len\(\) >= self\.limits\.max_files/self.files.len() > self.limits.max_files/'
    mut bundle/chunk "межа байтів зсунута" 's/reserved > self\.limits\.max_buffered_bytes/reserved >= self.limits.max_buffered_bytes/'
    mut bundle/chunk "резервування не враховує новий файл" 's/self\.reserved_bytes\(\)\.saturating_add\(file_len\)/self.reserved_bytes()/'
    mut bundle/chunk "begin приймає іншу довжину" 's/existing\.file_len == file_len/existing.file_len != 0/'
    mut bundle/chunk "push не звіряє file_len із begin" 's/if info\.file_len != file\.file_len \{\n\s+return Err\(BundleError::InvalidChunk\);\n\s+\}//'
    mut bundle/chunk "push не перевіряє фрагмент" 's/\n\s+info\.verify\(data\)\?;//'
    mut bundle/chunk "дублікат записується знову" 's/if file\.chunks\.contains_key\(&info\.index\) \{\n\s+return Ok\(None\);\n\s+\}//'
    mut bundle/chunk "файл завершується передчасно" 's/if file\.chunks\.len\(\) < file\.count \{/if file.chunks.len() + 1 < file.count {/'
    mut bundle/chunk "отримані байти не рахуються" 's/\n\s+file\.received \+= data\.len\(\) as u64;//'
    mut bundle/chunk "reset нічого не робить" 's/pub fn reset\(&mut self, cid: &Cid\) \{\n\s+self\.files\.remove\(cid\);/pub fn reset(\&mut self, cid: \&Cid) {\n        let _ = cid;/'
    mut bundle/chunk "накладні витрати занижено" 's/const MAX_PROOF_BYTES: usize = 10 \* 32;/const MAX_PROOF_BYTES: usize = 9 * 32;/'

    # qrier-bundle: конверт із фрагментом.
    mut bundle/envelope "форма фрагмента не перевіряється під час розбору" 's/\n\s+ChunkInfo::check_shape\(index, file_len, hashes\.len\(\), data\.len\(\)\)\?;//'
    mut bundle/envelope "неціла кількість хешів приймається" 's/if !remainder\.is_empty\(\) \{\n\s+return Err\(BundleError::InvalidChunk\);\n\s+\}/let _ = remainder;/'

    # qrier-bundle: кадри.
    mut bundle/frame "невідомі прапорці приймаються" 's/if self\.flags & !\(Self::FIRST \| Self::LAST\) != 0\n\s+\|\| self\.data\.is_empty\(\)/if self.data.is_empty()/'
    mut bundle/frame "порожні дані приймаються" 's/\n\s+\|\| self\.data\.is_empty\(\)//'
    mut bundle/frame "завеликі дані приймаються" 's/\n\s+\|\| u16::try_from\(self\.data\.len\(\)\)\.is_err\(\)//'
    mut bundle/frame "прапорець першого кадру не звіряється" 's/\n\s+\|\| \(self\.flags & Self::FIRST != 0\) != \(self\.seq == 0\)//'
    mut bundle/frame "decode не перевіряє кадр" 's/frame\.validate\(\)\?;\n\s+Ok\(\(frame, rest\)\)/Ok((frame, rest))/'
    mut bundle/frame "encode не перевіряє кадр" 's/pub fn encode\(&self, out: &mut Vec<u8>\) -> Result<\(\), BundleError> \{\n\s+self\.validate\(\)\?;/pub fn encode(\&self, out: \&mut Vec<u8>) -> Result<(), BundleError> {/'
    mut bundle/frame "decode не звіряє len із вхідними байтами" 's/if body\.len\(\) < len \{\n\s+return Err\(BundleError::InvalidFrame\);\n\s+\}//'
    mut bundle/frame "кадр довший за MTU" 's/\(mtu - Frame::HEADER_LEN\)\.min/mtu.min/'
    mut bundle/frame "межа MTU зсунута" 's/mtu <= Frame::HEADER_LEN/mtu < Frame::HEADER_LEN/'
    mut bundle/frame "split не обмежує потік" 's/if bytes\.len\(\) > MAX_STREAM_LEN \{\n\s+return Err\(BundleError::TooLarge\);\n\s+\}//'
    mut bundle/frame "split перевищує поле len" 's/\.min\(usize::from\(u16::MAX\)\)//'
    mut bundle/frame "split без останнього кадру" 's/if position \+ 1 == count \{/if position == count {/'
    mut bundle/frame "split без першого кадру" 's/if position == 0 \{\n\s+flags \|= Frame::FIRST;\n\s+\}//'
    mut bundle/frame "вікно не перевіряється" 's/if u32::from\(frame\.seq\) >= self\.limits\.window \{\n\s+return Err\(BundleError::FrameOutOfWindow\);\n\s+\}//'
    mut bundle/frame "межа вікна зсунута" 's/u32::from\(frame\.seq\) >= self\.limits\.window/u32::from(frame.seq) > self.limits.window/'
    mut bundle/frame "завершені потоки не ігноруються" 's/if self\.recent\.contains\(&frame\.stream_id\) \{\n\s+return Ok\(None\);\n\s+\}//'
    mut bundle/frame "завершений потік не запам.ятовується" 's/self\.remember\(frame\.stream_id\);//'
    mut bundle/frame "дублікат завершеного потоку дає помилку" 's/if self\.recent\.contains\(&frame\.stream_id\) \{\n\s+return Ok\(None\);/if self.recent.contains(\&frame.stream_id) {\n            return Err(BundleError::StreamLimit);/'
    mut bundle/frame "список завершених не витісняє найстаріший" 's/if self\.recent\.len\(\) >= self\.limits\.recent_streams \{\n\s+self\.recent\.pop_front\(\);\n\s+\}//'
    mut bundle/frame "межа списку завершених зсунута" 's/self\.recent\.len\(\) >= self\.limits\.recent_streams/self.recent.len() > self.limits.recent_streams/'
    mut bundle/frame "нульовий список завершених не вимикає його" 's/if self\.limits\.recent_streams == 0 \{\n\s+return;\n\s+\}//'
    mut bundle/frame "типова довжина списку завершених інша" 's/DEFAULT_RECENT_STREAMS: usize = 16/DEFAULT_RECENT_STREAMS: usize = 15/'
    mut bundle/frame "reset лишає номер у списку завершених" 's/\n\s+self\.recent\.retain\(\|recent\| \*recent != stream_id\);//'
    mut bundle/frame "межа потоків не перевіряється" 's/if !self\.streams\.contains_key\(&frame\.stream_id\)\n\s+&& self\.streams\.len\(\) >= self\.limits\.max_streams\n\s+\{\n\s+return Err\(BundleError::StreamLimit\);\n\s+\}//'
    mut bundle/frame "межа діє і на наявні потоки" 's/if !self\.streams\.contains_key\(&frame\.stream_id\)\n\s+&& self\.streams\.len\(\)/if self.streams.len()/'
    mut bundle/frame "межа потоків зсунута" 's/self\.streams\.len\(\) >= self\.limits\.max_streams/self.streams.len() > self.limits.max_streams/'
    mut bundle/frame "reset нічого не робить" 's/pub fn reset\(&mut self, stream_id: u16\) \{\n\s+self\.streams\.remove\(&stream_id\);/pub fn reset(\&mut self, stream_id: u16) {\n        let _ = stream_id;/'
    mut bundle/frame "кадр після останнього приймається" 's/if self\.last\.is_some_and\(\|last\| frame\.seq > last\) \{\n\s+return Err\(BundleError::FrameOutOfWindow\);\n\s+\}//'
    mut bundle/frame "дублікат із іншими даними приймається" 's/existing == frame\.data && same_end/same_end/'
    mut bundle/frame "дублікат з іншою роллю приймається" 's/existing == frame\.data && same_end/{ let _ = same_end; existing == frame.data }/'
    mut bundle/frame "другий останній кадр приймається" 's/if self\.last\.is_some\(\) \{\n\s+return Err\(BundleError::InvalidFrame\);\n\s+\}//'
    mut bundle/frame "останній кадр раніше за отриманий" 's/if self\n\s+\.frames\n\s+\.last_key_value\(\)\n\s+\.is_some_and\(\|\(highest, _\)\| \*highest > frame\.seq\)\n\s+\{\n\s+return Err\(BundleError::FrameOutOfWindow\);\n\s+\}//'
    mut bundle/frame "межа довжини потоку зсунута" 's/if bytes > MAX_STREAM_LEN/if bytes >= MAX_STREAM_LEN/'
    mut bundle/frame "межа довжини потоку не перевіряється" 's/if bytes > MAX_STREAM_LEN \{\n\s+return Err\(BundleError::TooLarge\);\n\s+\}//'
    mut bundle/frame "потік завершується без усіх кадрів" 's/\.is_some_and\(\|last\| self\.frames\.len\(\) == usize::from\(last\) \+ 1\)/.is_some()/'
    mut bundle/frame "байти потоку не рахуються" 's/\n\s+self\.bytes = bytes;//'
    mut bundle/frame "останній кадр не запам.ятовується" 's/if frame\.is_last\(\) \{\n\s+self\.last = Some\(frame\.seq\);\n\s+\}//'

    # Маска довжини і next_overhead (ADR-0016).
    mut kdf "маска не залежить від ключа" 's/hmac\(key, &\[CONTEXT_LENGTH_MASK\.as_bytes\(\), nonce\]\)/hmac(\&[0u8; 32], \&[CONTEXT_LENGTH_MASK.as_bytes(), nonce])/'
    mut kdf "маска не залежить від nonce" 's/hmac\(key, &\[CONTEXT_LENGTH_MASK\.as_bytes\(\), nonce\]\)/{ let _ = nonce; hmac(key, \&[CONTEXT_LENGTH_MASK.as_bytes()]) }/'
    mut kdf "маска нульова" 's/u16::from_le_bytes\(\[output\[0\], output\[1\]\]\)/{ let _ = output; 0 }/'
    mut ratchet "перелік довжин заголовка не перевіряється" 's/if !\[\n\s+HEADER_BASE_LEN,.*?\.contains\(&plain_len\)\n\s+\|\| rest\.len\(\) < header_len/if rest.len() < header_len/s'
    mut ratchet "next_overhead без ek" 's/if ek \{\n\s+plain_header \+= XWING_EK_LEN;\n\s+\}//'
    mut ratchet "next_overhead без ct" 's/if ct \{\n\s+plain_header \+= XWING_CT_LEN;\n\s+\}//'
    mut ratchet "next_overhead ігнорує майбутній крок" 's/let \(ek, ct\) = if self\.pending_send \{/let (ek, ct) = if false {/'
    mut session "next_overhead без Initiation" 's/Some\(pending\) => ratchet \+ 2 \+ WRAP_NONCE_LEN \+ pending\.inner\.len\(\) \+ aead::TAG_LEN,/Some(_) => ratchet,/'
    mut session "чужий ключ у FirstMessage дає InvalidEncoding" 's/sealed_len > reader\.rest\(\)\.len\(\) \{\n\s+return Err\(CryptoError::Aead\);/sealed_len > reader.rest().len() {\n            return Err(CryptoError::InvalidEncoding);/'

    # kdf і aead.
    mut kdf "ключ повідомлення збігається з наступним ключем ланцюга" 's/const CHAIN_MESSAGE: &\[u8\] = &\[0x01\];/const CHAIN_MESSAGE: \&[u8] = \&[0x02];/'
    mut kdf "вхід KDF_CK наступного ключа змінено" 's/const CHAIN_NEXT: &\[u8\] = &\[0x02\];/const CHAIN_NEXT: \&[u8] = \&[0x03];/'
    mut kdf "кореневий крок не залежить від кореня" 's/hkdf\(\n(\s+)root,\n(\s+)input,/hkdf(\n$1\&[0u8; 32],\n$2input,/'
    mut kdf "кореневий крок не залежить від входу" 's/(hkdf\(\n\s+root,\n\s+)input,/${1}{ let _ = input; \&[] as \&[\&[u8]] },/'
    mut aead "seal не прив'язує aad" 's/(pub fn seal\(.*?)aad,\n(\s+\},)/$1aad: b"",\n$2/s'
    mut aead "open не прив'язує aad" 's/(pub fn open\(.*?)Payload \{ msg: wire, aad \}/$1Payload { msg: wire, aad: b"" }/s'
    mut aead "xseal не прив'язує aad" 's/(pub fn xseal\(.*?)aad,\n(\s+\},)/$1aad: b"",\n$2/s'
    mut aead "xopen не прив'язує aad" 's/(pub fn xopen\(.*?)Payload \{ msg: wire, aad \}/$1Payload { msg: wire, aad: b"" }/s'

    # sig і identity.
    mut sig "успіх лише за Ed25519" 's/if ed_ok & ml_ok/if ed_ok/'
    mut sig "успіх лише за ML-DSA" 's/if ed_ok & ml_ok/if ml_ok/'
    mut sig "успіх за будь-яким компонентом" 's/if ed_ok & ml_ok/if ed_ok | ml_ok/'
    mut sig "домен не підписується" 's/\n\s+signed\.push\(domain\.as_byte\(\)\);//'
    mut sig "node_id не підписується" 's/\n\s+signed\.extend_from_slice\(node_id\.as_bytes\(\)\);//'
    mut sig "префікс не підписується" 's/\n\s+signed\.extend_from_slice\(SIGNED_PREFIX\);//'
    mut sig "контекст ML-DSA змінено" 's/b"qrier-hybrid-v1"/b"qrier-hybrid-v2"/'
    mut identity "ключ підпису не входить до Node ID" 's/&\[&verifying\.to_bytes\(\), &kem\.to_bytes\(\)\]/\&[\&kem.to_bytes()]/'
    mut identity "ключ KEM не входить до Node ID" 's/&\[&verifying\.to_bytes\(\), &kem\.to_bytes\(\)\]/\&[\&verifying.to_bytes()]/'

    # prekey.
    mut prekey "картка без перевірки підпису" 's/self\.identity\n\s+\.verify\(SigDomain::PreKeyBundle, &signed, &self\.signature\)\?;/let _ = (\&signed, \&self.signature);/'
    mut prekey "картка без перевірки терміну" 's/if now >= self\.expires_at \{\n\s+return Err\(CryptoError::PreKeyExpired\);\n\s+\}//'
    mut prekey "межа терміну картки" 's/if now >= self\.expires_at/if now > self.expires_at/'
    mut prekey "зобов'язання завжди збігається" 's/expected\[\.\.\]\.ct_eq\(&self\.to_bytes\(\)\[\.\.\]\)\.into\(\)/{ let _ = expected; true }/'
    mut prekey "ключ тега не підписано" 's/\n\s+out\.extend_from_slice\(first_contact_tag_key\);//'
    mut prekey "термін не підписано" 's/(out\.extend_from_slice\(route_hint_key\);)\n\s+out\.extend_from_slice\(&expires_at\.to_le_bytes\(\)\);/$1/'
    mut prekey "одноразовий ключ не видаляється" 's/\n\s+self\.one_time\.remove\(&id\);//'
    mut prekey "init_id не запам'ятовується" 's/\n\s+self\.responded\.push_back\(init_id\);//'
    mut prekey "init_id не витісняються" 's/self\.responded\.pop_front\(\);//'

    # session: входи SK і поведінка.
    mut session "K не входить до SK" 's/\n\s+&k\.to_le_bytes\(\),//'
    mut session "dh_a не входить до SK" 's/&\[ss_1, ss_2, dh_initiator\]/\&[ss_1, ss_2]/'
    mut session "node_id ініціатора не входить до прозапису" 's/(CONTEXT_SESSION_TRANSCRIPT,\n\s+&\[)\n\s+initiator\.as_bytes\(\),/$1/'
    mut session "node_id відповідача не входить до SK" 's/(initiator\.as_bytes\(\),)\n\s+responder\.as_bytes\(\),(\n\s+prekey_id)/$1$2/'
    mut session "prekey_id не входить до SK" 's/(responder\.as_bytes\(\),)\n\s+prekey_id\.as_bytes\(\),(\n\s+&k\.to_le)/$1$2/'
    mut session "ct_1 не входить до SK" 's/(&k\.to_le_bytes\(\),)\n\s+&ct_1\.to_bytes\(\),/$1/'
    mut session "ct_2 не входить до SK" 's/(&k\.to_le_bytes\(\),\n\s+&ct_1\.to_bytes\(\),)\n\s+&ct_2\.to_bytes\(\),/$1/'
    mut session "відповідач не входить до ключа запису про відправника" 's/(CONTEXT_SENDER_BOX\.as_bytes\(\),)\n\s+responder\.as_bytes\(\),/$1/'
    mut session "прозапис не входить до ключів сесії" 's/&\[CONTEXT_SESSION_KEYS\.as_bytes\(\), &transcript\]/\&[CONTEXT_SESSION_KEYS.as_bytes()]/'
    mut kdf "контекст ключів сесії змінено" 's/"qrier 2026-11-25 session-keys v1"/"qrier 2026-11-25 session-keys v2"/'
    mut session "init_id не входить до AAD запису про відправника" 's/&\[0u8; 12\], &init_id, /\&[0u8; 12], b"", /; s/&\[0u8; 12\], &first\.init_id, /\&[0u8; 12], b"", /'
    mut session "pre-key споживається до AEAD" 's/(let plaintext = ratchet\.decrypt\(&first\.ratchet_wire, aad, now\)\?;)/pool.mark_responded(first.prekey_id, first.init_id);\n        $1/'
    mut session "pre-key не споживається" 's/\n\s+pool\.mark_responded\(first\.prekey_id, first\.init_id\);//'
    mut session "без перевірки AlreadyResponded" 's/if pool\.has_responded\(&first\.init_id\) \{\n\s+return Err\(CryptoError::AlreadyResponded\);\n\s+\}//'
    mut session "чужі ключі під Node ID приймаються" 's/if peer\.node_id\(\) != node_id \{\n\s+return Err\(CryptoError::UnknownSender\);\n\s+\}//'
    mut session "Initiation із фіксованим nonce" 's/(let mut nonce = \[0u8; WRAP_NONCE_LEN\];)\n\s+rng\.fill_bytes\(&mut nonce\);/$1/'
    mut session "Initiation не завершується відповіддю" 's/\n\s+self\.pending = None;//'
    mut session "без політики K" 's/if k > config\.max_kem_every_k \{\n\s+return Err\(CryptoError::Policy\);\n\s+\}//'
    mut session "межа політики K" 's/if k > config\.max_kem_every_k/if k >= config.max_kem_every_k/'
    mut session "без абсолютної межі K у відповідача" 's/let k = reader\.u32\(\)\?;\n\s+if k == 0 \|\| k > MAX_KEM_EVERY_K \{\n\s+return Err\(CryptoError::InvalidEncoding\);\n\s+\}/let k = reader.u32()?;/'
    mut session "ключі тегів напрямків переплутано" 's/send_tag: keys\.tag_initiator,\n(\s+)recv_tag: keys\.tag_responder,/send_tag: keys.tag_responder,\n$1recv_tag: keys.tag_initiator,/'
    mut session "ініціатор зберігає невикористаний секрет" 's/dh_secret: None,\n(\s+dh_remote: Some\(\*prekey)/dh_secret: Some(Zeroizing::new([1u8; 32])),\n$1/'
    mut kdf "контекст зовнішнього шару змінено" 's/"qrier 2026-11-25 init-wrap v1"/"qrier 2026-11-25 init-wrap v2"/'

    # ratchet.
    mut ratchet "decrypt не атомарний" 's/let mut next = self\.clone\(\);\n\s+let plaintext = next\.decrypt_in_place\(wire, aad, now\)\?;\n\s+\*self = next;/let plaintext = self.decrypt_in_place(wire, aad, now)?;/'
    mut ratchet "encrypt не атомарний" 's/let mut next = self\.clone\(\);\n\s+let wire = next\.encrypt_in_place\(plaintext, aad, rng\)\?;\n\s+\*self = next;/let wire = self.encrypt_in_place(plaintext, aad, rng)?;/'
    mut ratchet "PQ-крок не виконується при надсиланні" 's/let shared = if carries_ct\(self\.chain, self\.k\) \{\n(\s+let ek = self\.peer_ek)/let shared = if false \&\& carries_ct(self.chain, self.k) {\n$1/'
    mut ratchet "немає звіряння з розкладом" 's/if header\.ek\.is_some\(\) != publishes_ek\(self\.chain, self\.k\)\n\s+\|\| header\.ct\.is_some\(\) != carries_ct\(self\.chain, self\.k\)\n\s+\{\n\s+return Err\(CryptoError::InvalidEncoding\);\n\s+\}//'
    mut ratchet "ct лише в першому повідомленні ланцюга" 's/ct: self\.send_ct\.clone\(\),/ct: if self.send_number == 0 { self.send_ct.clone() } else { None },/'
    mut ratchet "ek лише в першому повідомленні ланцюга" 's/ek: self\.send_ek\.clone\(\),/ek: if self.send_number == 0 { self.send_ek.clone() } else { None },/'
    mut ratchet "секрет ML-KEM не стирається" 's/\.my_decapsulation\n\s+\.take\(\)/.my_decapsulation\n                .clone()/'
    mut ratchet "ключ пропущеного не стирається" 's/\n\s+self\.skipped\.remove\(position\);//'
    mut ratchet "aad не входить до AEAD тіла" 's/\n\s+out\.extend_from_slice\(aad\);//'
    mut ratchet "довжина aad не кодується" 's/\n\s+out\.extend_from_slice\(&\(aad\.len\(\) as u64\)\.to_le_bytes\(\)\);//'
    mut ratchet "заголовок не входить до AAD тіла" 's/\n\s+out\.extend_from_slice\(sealed_header\);//'
    mut ratchet "ad не входить до AAD тіла" 's/(Vec::with_capacity\(AD_LEN \+ 8 \+ aad\.len\(\) \+ sealed_header\.len\(\)\);)\n\s+out\.extend_from_slice\(ad\);/$1/'
    mut ratchet "Replay не перевіряється" 's/if header\.number < self\.recv_number \{\n\s+return Err\(CryptoError::Replay\);\n\s+\}//'
    mut ratchet "max_skip не перевіряється" 's/if until - self\.recv_number > self\.max_skip \{\n\s+return Err\(CryptoError::TooManySkipped\);\n\s+\}//'
    mut ratchet "межа max_skip" 's/if until - self\.recv_number > self\.max_skip/if until - self.recv_number >= self.max_skip/'
    mut ratchet "витіснення не працює" 's/if self\.skipped\.len\(\) > limit \{\n\s+self\.skipped\.drain\(\.\.self\.skipped\.len\(\) - limit\);\n\s+\}//'
    mut ratchet "витісняються найновіші" 's/self\.skipped\.drain\(\.\.self\.skipped\.len\(\) - limit\);/self.skipped.truncate(limit);/'
    mut ratchet "термін ключів не застосовується" 's/\n\s+self\.expire_skipped\(now\);//'
    mut ratchet "новий ланцюг без нашої відповіді" 's/if self\.pending_send \{\n\s+\/\/[^\n]*\n\s+return Err\(CryptoError::InvalidEncoding\);\n\s+\}//'
    mut ratchet "ek співрозмовника не перевіряється" 's/\n\s+xwing_check_ek\(ek\)\?;//'
    mut ratchet "використаний X25519 не стирається" 's/let secret = self\.dh_secret\.take\(\)\.ok_or/let secret = self.dh_secret.clone().ok_or/'
    mut ratchet "межа K у стані не перевіряється" 's/let k = reader\.u32\(\)\?;\n\s+if k == 0 \|\| k > MAX_KEM_EVERY_K \{\n\s+return Err\(CryptoError::InvalidEncoding\);\n\s+\}/let k = reader.u32()?;/'
    mut kdf "контекст ratchet змінено" 's/"qrier 2026-11-25 ratchet-root v1"/"qrier 2026-11-25 ratchet-root v2"/'

    # tags.
    mut tags "route_hint має мітку dest_tag" 's/self\.tag\(ROUTE_HINT_LABEL, epoch\)/self.tag(DEST_TAG_LABEL, epoch)/'
    mut tags "епоха не хешується" 's/hmac\(&self\.0\[\.\.\], &\[label, &epoch\.0\.to_le_bytes\(\)\]\)/{ let _ = epoch; hmac(\&self.0[..], \&[label]) }/'
    mut tags "вікно зсунуто" 's/\(WINDOW_LEN as u64 - 1\) \/ 2/1/'
    mut tags "вікно з переповненням" 's/\.saturating_sub\(/.wrapping_sub(/'
    mut tags "епоха триває годину" 's/SECONDS_PER_EPOCH: u64 = 86_400/SECONDS_PER_EPOCH: u64 = 3_600/'
    mut tags "ACK перевіряється завжди успішно" 's/ack_commit_of\(revealed\)\.ct_eq\(&commit\.0\)\.into\(\)/{ let _ = (revealed, commit); true }/'
    mut tags "ACK звіряє 15 байтів" 's/ack_commit_of\(revealed\)\.ct_eq\(&commit\.0\)\.into\(\)/ack_commit_of(revealed)[..15].ct_eq(\&commit.0[..15]).into()/'
    mut tags "мітку dest_tag змінено" 's/b"qrier 2026-11-25 dest-tag v1"/b"qrier 2026-11-25 dest-tag v2"/'

    # sender_keys.
    mut sender_keys "підпис не перевіряється" 's/\.map_err\(\|_\| CryptoError::Signature\)\?;/.map_err(|_| CryptoError::Signature).ok();/'
    mut sender_keys "chain_id не перевіряється" 's/if chain_id != self\.chain_id \{\n\s+return Err\(CryptoError::Signature\);\n\s+\}//'
    mut sender_keys "counter не підписано" 's/\n\s+signed\.extend_from_slice\(&counter\.to_le_bytes\(\)\);//'
    mut sender_keys "chain_id не підписано" 's/\n\s+signed\.extend_from_slice\(chain_id\);//'
    mut sender_keys "ciphertext не підписано" 's/\n\s+signed\.extend_from_slice\(ciphertext\);//'
    mut sender_keys "aad не входить до ключа тіла" 's/\n\s+&tagged\(CONTEXT_SENDER_KEY_AAD, &\[aad\]\),//'
    mut sender_keys "counter не входить до ключа тіла" 's/(chain_id,)\n\s+&counter\.to_le_bytes\(\),/$1/'
    mut sender_keys "chain_id не входить до ключа тіла" 's/(CONTEXT_SENDER_KEY_BODY\.as_bytes\(\),)\n\s+chain_id,/$1/'
    mut sender_keys "пропущений ключ не стирається" 's/\n\s+self\.skipped\.remove\(position\);//'
    mut sender_keys "слабкий ключ приймається" 's/if key\.is_weak\(\) \{\n\s+return Err\(CryptoError::InvalidKey\);\n\s+\}//'
    mut sender_keys "стан просувається до AEAD" 's/(let key = body_key\(&message_key, &self\.chain_id, counter, aad\);\n\s+let plaintext = aead::open)/self.next_counter = next_counter;\n        $1/'
    mut sender_keys "без межі пропуску" 's/if gap > MAX_SKIP \{\n\s+return Err\(CryptoError::TooManySkipped\);\n\s+\}//'
    mut sender_keys "межа пропуску" 's/if gap > MAX_SKIP/if gap >= MAX_SKIP/'
    mut sender_keys "витіснення не працює" 's/if self\.skipped\.len\(\) > MAX_SKIPPED_TOTAL \{\n\s+self\.skipped\.drain\(\.\.self\.skipped\.len\(\) - MAX_SKIPPED_TOTAL\);\n\s+\}//'
    mut sender_keys "витісняються найновіші" 's/self\.skipped\.drain\(\.\.self\.skipped\.len\(\) - MAX_SKIPPED_TOTAL\)/self.skipped.truncate(MAX_SKIPPED_TOTAL)/'
    mut sender_keys "прострочений ключ діє" 's/now\.saturating_sub\(stored_at\) < SKIPPED_KEY_TTL_SECONDS/{ let _ = (stored_at, now); true }/'
    mut sender_keys "межа терміну ключів" 's/now\.saturating_sub\(stored_at\) < SKIPPED_KEY_TTL_SECONDS/now.saturating_sub(stored_at) <= SKIPPED_KEY_TTL_SECONDS/'
    mut sender_keys "ланцюг не просувається під час шифрування" 's/\n\s+self\.chain_key = next_chain;\n\s+self\.counter = next_counter;\n\s+Ok\(wire\)/\n        let _ = next_chain;\n        self.counter = next_counter;\n        Ok(wire)/'
    mut sender_keys "читання не прибирає прострочені ключі" 's/(self\.skipped\.append\(&mut new_skipped\);)\n\s+self\.expire_skipped\(now\);/$1/'
    mut sender_keys "розсилка починається з нуля" 's/counter: self\.counter,\n(\s+chain_key: self\.chain_key\.clone\(\),)/counter: 0,\n$1/'

    # hash: тегований SHA-256 (ADR-0001).
    mut hash "мітка входить один раз" 's/hasher\.update\(tag_hash\);\n\s+hasher\.update\(tag_hash\);/hasher.update(tag_hash);/'
    mut hash "мітка не хешується" 's/let tag_hash = Sha256::digest\(tag\.as_bytes\(\)\);/let tag_hash = Sha256::digest(tag.as_bytes()); let tag_hash = { let _ = tag_hash; Sha256::digest(b"") };/'
    mut noise "нульовий DH Noise приймається" 's/if !shared\.was_contributory\(\) \{/if false {/'

    # pin_slots.
    mut pin_slots "вихід після першого успіху" 's/attempt\.found \|= opened;/attempt.found |= opened; if bool::from(attempt.found) { break; }/'
    mut pin_slots "останній запис пропускається" 's/for index in 0\.\.SLOT_COUNT as u8 \{\n(\s+let key = slot_key\(master, index\);)/for index in 0..(SLOT_COUNT as u8 - 1) {\n$1/'
    mut pin_slots "індекс не входить до ключа запису" 's/&\[CONTEXT_PIN_SLOT\.as_bytes\(\), &\[index\]\]/\&[CONTEXT_PIN_SLOT.as_bytes()]/'
    mut pin_slots "індекс не входить до AAD" 's/aad\[HEADER_LEN\] = index;/let _ = index;/'
    mut pin_slots "заголовок не входить до AAD" 's/aad\[\.\.HEADER_LEN\]\.copy_from_slice\(&self\.header\(\)\);//'
    mut pin_slots "pepper ігнорується" 's/Argon2::new_with_secret\(pepper, /Argon2::new_with_secret(\&[0u8; 32], /'
    mut pin_slots "сіль фіксована" 's/\.hash_password_into\(pin, &self\.salt, /.hash_password_into(pin, \&[0u8; 32], /'
    mut pin_slots "файл іншої версії відкривається" 's/if !bool::from\(attempt\.found\) \|\| self\.version != VERSION \{/if !bool::from(attempt.found) {/'
    mut pin_slots "файл іншої версії не розбирається" 's/let version = reader\.u8\(\)\?;/let version = reader.u8()?;\n        if version != VERSION {\n            return Err(CryptoError::InvalidEncoding);\n        }/'
    mut pin_slots "файл іншої версії змінюється" 's/if session\.kind != SlotKind::Profile \|\| self\.version != VERSION \{/if session.kind != SlotKind::Profile {/'
    mut pin_slots "сесія Nuke змінює файл" 's/if session\.kind != SlotKind::Profile \|\| self\.version != VERSION \{/if self.version != VERSION {/'
    mut pin_slots "позиції не перевіряються під час відкриття" 's/            positions\(&attempt\.record, attempt\.index\)\?;\n//'
    mut pin_slots "позиція збігається з власною" 's/let valid = \|index: u8\| usize::from\(index\) < SLOT_COUNT && index != own;/let valid = |index: u8| usize::from(index) < SLOT_COUNT;/'
    mut pin_slots "позиція поза файлом" 's/let valid = \|index: u8\| usize::from\(index\) < SLOT_COUNT && index != own;/let valid = |index: u8| index != own;/'
    mut pin_slots "позиції другого профілю й стирання збігаються" 's/if valid\(peer_at\) && valid\(nuke_at\) && peer_at != nuke_at \{/if valid(peer_at) \&\& valid(nuke_at) {/'
    mut pin_slots "claim не читається" 's/            claim\.copy_from_slice\(&attempt\.record\[CLAIM_OFFSET\.\.CLAIM_OFFSET \+ CLAIM_LEN\]\);\n//'
    mut pin_slots "claim не пишеться" 's/    record\[CLAIM_OFFSET\.\.CLAIM_OFFSET \+ CLAIM_LEN\]\.copy_from_slice\(claim\);\n//'
    mut pin_slots "claim створеного профілю нульовий" 's/        let mut claim = \[0u8; CLAIM_LEN\];\n        rng\.fill_bytes\(&mut claim\);/        let claim = [0u8; CLAIM_LEN];/'
    mut pin_slots "новий профіль не знає позиції сесії" 's/let record = profile_record\(session\.slot, nuke_at, claim, &profile_key\);/let record = profile_record(peer_at, nuke_at, claim, \&profile_key);/'
    mut pin_slots "новий профіль не знає позиції стирання" 's/let record = profile_record\(session\.slot, nuke_at, claim, &profile_key\);/let record = profile_record(session.slot, peer_at, claim, \&profile_key);/'
    mut pin_slots "заміна пише на власне місце" 's/let sealed = self\.seal_slot\(&slot_key\(&master, peer_at\), peer_at, &record, rng\)\?;\n        self\.slots\[usize::from\(peer_at\)\] = sealed;/let sealed = self.seal_slot(\&slot_key(\&master, session.slot), session.slot, \&record, rng)?;\n        self.slots[usize::from(session.slot)] = sealed;/'
    mut pin_slots "PIN стирання пише на місце другого профілю" 's/let \(_, nuke_at\) = self\.own_positions\(session\)\?;/let (nuke_at, _) = self.own_positions(session)?;/'
    mut pin_slots "запис стирання іншого виду" 's/record\[KIND_OFFSET\] = SlotKind::Nuke\.as_byte\(\);/record[KIND_OFFSET] = SlotKind::Profile.as_byte();/'
    mut pin_slots "новий PIN без перевірки збігу" 's/if bool::from\(taken\.found\) && taken\.index != replaced \{/if false \&\& bool::from(taken.found) {/'
    mut pin_slots "відмова й на той самий запис" 's/if bool::from\(taken\.found\) && taken\.index != replaced \{/if bool::from(taken.found) {/'
    mut pin_slots "change_pin без перевірки збігу PIN" 's/let master = self\.derive_master\(new_pin, pepper\)\?;\n\s+if bool::from\(self\.try_all_slots\(&master\)\.found\) \{\n\s+return Err\(CryptoError::PinInUse\);\n\s+\}/let master = self.derive_master(new_pin, pepper)?;/'
    mut pin_slots "ключ сесії не оновлюється після зміни PIN" 's/session\.slot_key = key;/let _ = key;/'
    mut pin_slots "change_pin змінює сіль" 's/(self\.slots\[usize::from\(session\.slot\)\] = self\.seal_slot\(&key, session\.slot, &own, rng\)\?;)/$1 rng.fill_bytes(\&mut self.salt);/'
    mut pin_slots "власний запис не перевіряється" 's/\.map_err\(\|_\| CryptoError::SlotDenied\)\?;/.unwrap_or_else(|_| Zeroizing::new(vec![0u8; RECORD_LEN]));/'
    mut pin_slots "незайняті записи нульові" 's/for slot in &mut slots \{\n\s+rng\.fill_bytes\(slot\);\n\s+\}//'
    mut pin_slots "позиція першого запису стала" 's/let index = random_free_index\(0, rng\);/let index = 0u8;/'
    mut pin_slots "позиція другого профілю стала" 's/let peer_at = random_free_index\(1 << index, rng\);/let peer_at = (index + 1) % 8;/'
    mut pin_slots "вибір позиції ігнорує маску" 's/if mask & \(1 << index\) == 0 \{/if mask \& (1 << index) <= 255 {/'
    mut pin_slots "без верхньої межі пам'яті" 's/\(MIN_MEM_KIB\.\.=MAX_MEM_KIB\)\.contains\(&self\.mem_kib\)/(MIN_MEM_KIB..).contains(\&self.mem_kib)/'
    mut pin_slots "без нижньої межі пам'яті" 's/\(MIN_MEM_KIB\.\.=MAX_MEM_KIB\)\.contains\(&self\.mem_kib\)/(..=MAX_MEM_KIB).contains(\&self.mem_kib)/'
    mut pin_slots "без межі проходів" 's/\|\| !\(1\.\.=MAX_ITERATIONS\)\.contains\(&self\.iterations\)//'
    mut pin_slots "без межі ліній" 's/\|\| !\(1\.\.=MAX_PARALLELISM\)\.contains\(&self\.parallelism\)//'
    mut pin_slots "from_bytes не перевіряє параметри" 's/\};\n\s+params\.validate\(\)\?;\n\s+let salt = reader/};\n        let salt = reader/'
    mut pin_slots "create не перевіряє параметри" 's/params\.validate\(\)\?;\n\s+let mut salt = \[0u8; SALT_LEN\];/let mut salt = [0u8; SALT_LEN];/'
    mut pin_slots "індекс результату не вибирається" 's/attempt\.index\.conditional_assign\(&index, opened\);//'
    mut pin_slots "ключ результату не вибирається" 's/for \(target, source\) in attempt\.key\.iter_mut\(\)\.zip\(key\.iter\(\)\) \{\n\s+target\.conditional_assign\(source, opened\);\n\s+\}//'
    mut pin_slots "інший алгоритм" 's/Algorithm::Argon2id, Version::V0x13, params\)/Algorithm::Argon2i, Version::V0x13, params)/'
    mut pin_slots "типова пам'ять змінена" 's/mem_kib: 64 \* 1024,/mem_kib: 32 * 1024,/' 

    # noise.
    mut noise "версія не входить до prologue" 's/out\[\.\.2\]\.copy_from_slice\(&self\.protocol_version\.to_le_bytes\(\)\);//'
    mut noise "транспорт не входить до prologue" 's/out\[2\.\.\]\.copy_from_slice\(&self\.transport_id\.to_le_bytes\(\)\);//'
    mut noise "prologue не передається" 's/\.prologue\(prologue\)/.prologue(\&prologue[..0])/'
    mut noise "хеш рукостискання нульовий" 's/\.state\n\s+\.get_handshake_hash\(\)\n\s+\.try_into\(\)\n\s+\.map_err\(noise_error\)\?;/.state.get_handshake_hash().try_into().map(|_: [u8; HANDSHAKE_HASH_LEN]| [0u8; HANDSHAKE_HASH_LEN]).map_err(noise_error)?;/'
    mut noise "rekey переставляє напрямки" 's/\.rekey_manually\(Some\(initiator_key\), Some\(responder_key\)\)/.rekey_manually(Some(responder_key), Some(initiator_key))/'
    mut noise "rekey лише напрямку ініціатора" 's/\.rekey_manually\(Some\(initiator_key\), Some\(responder_key\)\)/.rekey_manually(Some(initiator_key), { let _ = responder_key; None })/'
    mut noise "rekey лише напрямку відповідача" 's/\.rekey_manually\(Some\(initiator_key\), Some\(responder_key\)\)/.rekey_manually({ let _ = initiator_key; None }, Some(responder_key))/'
    mut noise "відповідач IK працює за XX" 's/ResponderPattern::Ik => IK/ResponderPattern::Ik => XX/'
    mut noise "ініціатор IK працює за XX" 's/InitiatorPattern::Ik \{ remote_static \} => \(IK, Some\(remote_static\)\)/InitiatorPattern::Ik { remote_static } => (XX, { let _ = remote_static; None })/'
    mut noise "локальний ключ не використовується" 's/\.local_private_key\(&local\[\.\.\]\)/.local_private_key(\&[1u8; 32])/'

    # qrier-store: сесії, доставка і надсилання.
    mut store/session "пошук за init_id пропущено" 's/match find_session\(&tx, first\.init_id\(\)\)\? \{/match None::<(i64, Session)> {/'
    mut store/session "пул не зберігається" 's/save_pool\(&tx, &pool\)\?;\s*failpoint::hit\("deliver:after_pool"\);/failpoint::hit("deliver:after_pool");/'
    mut store/session "deliver: стан сесії не зберігається" 's/(\.decrypt\(bundle\.payload\(\), &bundle\.aad\(\), now\)\s*\.map_err\(StoreError::from\)\?;\s*let delivered = open\(&session, &plaintext\)\?;\s*)save_session\(&tx, sid, &session, at\)\?;/$1/'
    mut store/session "deliver_first: стан наявної сесії не зберігається" 's/(\.decrypt\(first\.ratchet_wire\(\), &aad, now\)\s*\.map_err\(StoreError::from\)\?;\s*let delivered = open\(&session, &plaintext\)\?;\s*)save_session\(&tx, sid, &session, at\)\?;/$1/'
    mut store/session "send: стан сесії не зберігається" 's/(let outgoing = seal\(&mut session, lamport\)\?;\s*)save_session\(&tx, sid, &session, at\)\?;/$1/'
    mut store/session "send: лічильник не записується" 's/inbox::note_sent\(&tx, &peer, lamport\)\?;//'
    mut store/session "send: відомий bundle не відхиляється" 's/(failpoint::hit\("send:after_session"\);\n\s+)if !queue_own_in\(&tx, &limits, &outgoing\.bundle, outgoing\.copies, at\)\? \{\s*return Err\(StoreError::InvalidArgument\("bundle"\)\.into\(\)\);\s*\}/${1}let _ = queue_own_in(\&tx, \&limits, \&outgoing.bundle, outgoing.copies, at)?;/'
    mut store/session "send: прострочені ключі лишаються" 's/session\.expire_skipped\(now\);\s*let peer = session\.peer\(\);/let peer = session.peer();/'
    mut store/session "доказ не звіряється з bundle" 's/if !own\.proof\.matches\(bundle\) \{\s*return Err\(StoreError::InvalidArgument\("ack"\)\);\s*\}//'
    mut store/session "ACK не застосовується" 's/ack::apply_in\(conn, limits, &own\.proof, now\)\?;//'
    mut store/session "власний ACK не ставиться в чергу" 's/queue_own_in\(conn, limits, &own\.bundle, own\.copies, now\)\?;//'
    mut store/session "доставлений bundle не видаляється" 's/conn\.execute\("DELETE FROM bundles WHERE id = \?1", \[&bundle\.id\(\)\[\.\.\]\]\)\?;//'
    mut store/session "seen не записується після доставки" 's/remember_seen\(conn, limits, bundle, now\)\?;//'
    mut store/session "ідентичність можна замінити" 's/if load_identity\(&tx\)\?\.is_some\(\) \{\s*return Err\(StoreError::InvalidArgument\("identity"\)\);\s*\}/tx.execute("DELETE FROM identity", [])?;/'
    mut store/session "пул можна замінити" 's/if load_pool\(&tx\)\?\.is_some\(\) \{\s*return Err\(StoreError::InvalidArgument\("prekey_pool"\)\);\s*\}//'
    mut store/session "картка не перевіряється" 's/card\.clone\(\)\.verify\(now\)\?;//'
    mut store/session "контакт не знаходиться" 's/IdentityPublic::from_bytes\(card\.get\(\.\.IdentityPublic::LEN\)\?\)\.ok\(\)/{ let _ = card; None }/'
    mut store/session "update_prekeys не зберігає" 's/let value = update\(&mut pool\)\?;\s*save_pool\(&tx, &pool\)\?;/let value = update(&mut pool)?;/'
    mut store/session "сесія без руху не оновлюється" 's/session\.expire_skipped\(now\);\s*save_session\(conn, sid, &session, at\)\?;/session.expire_skipped(now);/'
    mut store/session "updated_at не оновлюється" 's/updated_at = \?2 WHERE sid/updated_at = min(updated_at, ?2) WHERE sid/'

    # qrier-store: inbox і дірки.
    mut store/inbox "дірка не створюється" 's/if lamport > known \+ 1 \{/if false {/'
    mut store/inbox "дірка на одне значення пропущена" 's/if lamport > known \+ 1 \{/if lamport > known + 2 {/'
    mut store/inbox "дірка живе нуль часу" 's/let until = now\.saturating_add\(to_i64\(ACK_RETENTION_SECONDS, "retention"\)\?\);/let _ = ACK_RETENTION_SECONDS; let until = now;/'
    mut store/inbox "лічильник не росте за отриманим" 's/return set_clock\(conn, peer, lamport\);/return Ok(());/'
    mut store/inbox "ліва частина дірки втрачається" 's/if first < lamport \{\s*insert_gap\(conn, peer, first, lamport - 1, until\)\?;\s*\}//'
    mut store/inbox "права частина дірки втрачається" 's/if lamport < last \{\s*insert_gap\(conn, peer, lamport \+ 1, last, until\)\?;\s*\}//'
    mut store/inbox "значення за діркою руйнує її" 's/if lamport > last \{\s*return Ok\(\(\)\);\s*\}//'
    mut store/inbox "нульовий lamport приймається" 's/if lamport == 0 \|\| lamport > MAX_LAMPORT \{/if lamport > MAX_LAMPORT {/'
    mut store/inbox "межа lamport не діє" 's/if lamport == 0 \|\| lamport > MAX_LAMPORT \{/if lamport == 0 {/'
    mut store/inbox "межа власного lamport не діє" 's/if next > MAX_LAMPORT \{\s*return Err\(StoreError::InvalidArgument\("lamport"\)\);\s*\}//'
    mut store/inbox "inbox у порядку надходження" 's/ORDER BY peer, lamport, sent_at, mid LIMIT \?1/ORDER BY peer, mid LIMIT ?1/'
    mut store/inbox "розмова у порядку надходження" 's/ORDER BY lamport, sent_at, mid LIMIT \?2/ORDER BY mid LIMIT ?2/'
    mut store/inbox "рівні lamport без часу" 's/ORDER BY lamport, sent_at, mid LIMIT \?2/ORDER BY lamport, mid LIMIT ?2/'
    mut store/inbox "розмова не обмежена" 's/items\.truncate\(usize::try_from\(limit\)\.map_err\(\|_\| StoreError::Corrupt\)\?\);//'
    mut store/inbox "take завжди true" 's/\[mid\]\)\?\s*== 1/[mid])? <= 1/'

    # qrier-store: оцінки PRoPHET.
    mut store/prophet "згасання немає" 's/p \* gamma\.powf\(elapsed as f64 \/ HOUR as f64\)/{ let _ = (elapsed, gamma); p }/'
    mut store/prophet "годинник назад збільшує оцінку" 's/now\.saturating_sub\(updated_at\)\.max\(0\)/now.saturating_sub(updated_at)/'
    mut store/prophet "час оцінки точний" 's/now - now\.rem_euclid\(HOUR\)/now/'
    mut store/prophet "gamma не перевіряється" 's/if gamma > 0\.0 && gamma <= 1\.0 \{/if !gamma.is_nan() || gamma.is_nan() {/'
    mut store/prophet "p не перевіряється" 's/if !\(0\.0\.\.=1\.0\)\.contains\(&p\) \{/if p.is_nan() \&\& false {/'
    mut store/prophet "обмін віддає зайві контакти" 's/let unique: BTreeSet<\[u8; 32\]> = common\.iter\(\)\.map\(\|node\| \*node\.as_bytes\(\)\)\.collect\(\);/let _ = common; let mut all = self.conn.prepare("SELECT contact_node_id FROM prophet")?; let raw: Vec<Vec<u8>> = all.query_map([], |row| row.get(0))?.collect::<Result<_, _>>()?; let unique: BTreeSet<[u8; 32]> = raw.into_iter().map(|bytes| bytes.try_into().unwrap()).collect();/'
    mut store/prophet "обмін без згасання" 's/out\.push\(\(node, decayed\(p, at, gamma, now\)\)\);/let _ = at; out.push((node, p));/'

    # qrier-store: очищення.
    mut store/sweep "дірки не очищаються" 's/left -= i64::try_from\(tx\.execute\(\s*"DELETE FROM inbox_gaps.*?\.map_err\(\|_\| StoreError::Corrupt\)\?;//s'
    mut store/sweep "сесії без руху не обробляються" 's/session::expire_idle\(&tx, now_unsigned, left\)\?;/let _ = now_unsigned;/'
    mut store/sweep "more не бачить дірок" 's/OR EXISTS \(SELECT 1 FROM inbox_gaps WHERE until <= \?1\) \\\n\s*//'
    mut store/sweep "more не бачить сесій" 's/OR EXISTS \(SELECT 1 FROM sessions WHERE updated_at <= \?3\)/OR ?3 IS NULL/'

    # qrier-store: квоти, витіснення, ACK, очищення, файли (код першої зупинки).
    local ORD='ORDER BY priority DESC, copies_left ASC, size DESC, first_seen ASC, rid ASC'
    mut store/accept "порядок: priority ASC" "s/$ORD/ORDER BY priority ASC, copies_left ASC, size DESC, first_seen ASC, rid ASC/"
    mut store/accept "порядок: copies DESC" "s/$ORD/ORDER BY priority DESC, copies_left DESC, size DESC, first_seen ASC, rid ASC/"
    mut store/accept "порядок: size ASC" "s/$ORD/ORDER BY priority DESC, copies_left ASC, size ASC, first_seen ASC, rid ASC/"
    mut store/accept "порядок: age DESC" "s/$ORD/ORDER BY priority DESC, copies_left ASC, size DESC, first_seen DESC, rid ASC/"
    mut store/accept "витіснення бере власні" 's/WHERE source = \?1 AND origin = 0 /WHERE source = ?1 /'
    mut store/accept "прострочені беруть власні" 's/WHERE origin = 0 AND expires_at <= \?1/WHERE expires_at <= ?1/'
    mut store/accept "прострочені не першими" 's/"DELETE FROM bundles WHERE origin = 0 AND expires_at <= \?1"/"DELETE FROM bundles WHERE origin = 0 AND expires_at <= ?1 AND 0"/'
    mut store/accept "не найбільший peer" 's/ELSE 0 END DESC, pid ASC LIMIT 1/ELSE 0 END ASC, pid ASC LIMIT 1/'
    mut store/accept "новий не врахований у найбільшому" 's/CASE WHEN pid = \?1 THEN \?2 ELSE 0 END DESC/CASE WHEN pid = ?1 THEN 0*?2 ELSE 0 END DESC/'
    mut store/accept "квота peer: без неї" 's/while scalar\(conn, "SELECT held_bytes FROM peers WHERE pid = \?1", pid\)\? \+ size\s*> limits\.peer_bytes/while false \&\& scalar(conn, "SELECT held_bytes FROM peers WHERE pid = ?1", pid)? + size > limits.peer_bytes/'
    mut store/accept "квота peer: межа >=" 's/\+ size\s*> limits\.peer_bytes/+ size >= limits.peer_bytes/'
    mut store/accept "квота: межа >=" 's/while used\(conn\)\? \+ size > limits\.foreign_bytes/while used(conn)? + size >= limits.foreign_bytes/'
    mut store/accept "квота: без size" 's/while used\(conn\)\? \+ size > limits\.foreign_bytes/while used(conn)? > limits.foreign_bytes/'
    mut store/accept "квота: ранній вихід >" 's/if used\(conn\)\? \+ size <= limits\.foreign_bytes/if used(conn)? + size < limits.foreign_bytes/'
    mut store/accept "відмова новому прибрана" 's/if largest == pid \&\& new_rank < rank \{\s*return Ok\(Room::Exhausted\);\s*\}//'
    mut store/accept "ранг peer: гірший витісняє" 's/Some\(\(rid, rank\)\) if new_rank >= rank =>/Some((rid, _)) =>/'
    mut store/accept "ранг рівний: новий поступається" 's/largest == pid \&\& new_rank < rank/largest == pid \&\& new_rank <= rank/'
    mut store/accept "відкат savepoint: Exhausted" 's/Room::Exhausted => \{\s*conn\.execute_batch\("ROLLBACK TO item; RELEASE item;"\)\?;/Room::Exhausted => {\n            conn.execute_batch("RELEASE item;")?;/'
    mut store/accept "відкат savepoint: PeerQuota" 's/Room::PeerQuota => \{\s*conn\.execute_batch\("ROLLBACK TO item; RELEASE item;"\)\?;/Room::PeerQuota => {\n            conn.execute_batch("RELEASE item;")?;/'
    mut store/accept "перевірка місця у файлі прибрана" 's/Room::Evicted\(_\) if !file_has_room\(conn, size\)\? => Room::Exhausted,//'
    mut store/accept "copies: межа 8" 's/let copies = i64::from\(item\.copies\.clamp\(1, MAX_COPIES\)\);/let copies = i64::from(item.copies.clamp(1, 8));/'
    mut store/accept "copies: без нижньої межі" 's/let copies = i64::from\(item\.copies\.clamp\(1, MAX_COPIES\)\);/let copies = i64::from(item.copies.min(MAX_COPIES));/'
    mut store/accept "first_seen не округлено" 's/now - now\.rem_euclid\(HOUR\)/now/'
    mut store/accept "стеля TTL прибрана" 's/if now > ceiling \|\| expires_at <= now \{/if expires_at <= now {/'
    mut store/accept "стеля: >=" 's/if now > ceiling \|\|/if now >= ceiling ||/'
    mut store/accept "стеля без ttl" 's/let ceiling = created_at\s*\.saturating_add\(ttl\)\s*\.saturating_add/let ceiling = created_at\n        .saturating_add/'
    mut store/accept "короткий TTL не перевіряється" 's/if now > ceiling \|\| expires_at <= now \{/if now > ceiling {/'
    mut store/accept "acked не перевіряється" 's/if is_acked\(conn, bundle\)\? \{\s*return Ok\(Accepted::AlreadyAcked\);\s*\}//'
    mut store/accept "власний за acked приймається" 's/known\(conn, bundle\.id\(\)\)\? \|\| is_acked\(conn, bundle\)\?/known(conn, bundle.id())?/'
    mut store/accept "seen не записується" 's/"INSERT INTO seen \(id, until\) VALUES \(\?1, \?2\)"/"INSERT INTO seen (id, until) SELECT ?1, ?2 WHERE 0"/'
    mut store/accept "seen без 30 діб" 's/Ok\(expires_at\.saturating_add\(to_i64\(SEEN_RETENTION_SECONDS, "retention"\)\?\)\)/Ok(expires_at)/'
    mut store/accept "known лише за seen" 's/ OR \\\n\s*EXISTS \(SELECT 1 FROM bundles WHERE id = \?1\)//'
    mut store/ack "ACK не пише acked" 's/"INSERT INTO acked \(ack_commit, ack_secret, until\) VALUES \(\?1, \?2, \?3\) \\\n\s*ON CONFLICT \(ack_commit\) DO UPDATE SET until = max\(until, excluded\.until\)"/"INSERT INTO acked (ack_commit, ack_secret, until) SELECT ?1, ?2, ?3 WHERE 0"/'
    mut store/ack "ACK не повідомляє власні" 's/if origin == 1 \{/if origin == 7 {/'
    mut store/sweep "sweep: бере живі" 's/FROM bundles WHERE expires_at <= \?1 \\\n\s*ORDER BY/FROM bundles WHERE expires_at <= ?1 + 3600 \\\n                 ORDER BY/'
    mut store/sweep "sweep: не чистить peer" 's/WHERE pid != 0 AND last_seen < \?1 ORDER BY/WHERE pid != 0 AND last_seen < -1 AND ?1 = ?1 ORDER BY/'
    mut store/sweep "sweep: не повідомляє власні" 's/if origin == 1 \{/if origin == 7 {/'
    mut store/accept "коміт раніше за точку падіння" 's/let outcome = accept_one\(\&tx, \&limits, item, now\)\?;\n        failpoint::hit\("accept:before_commit"\);\n        tx\.commit\(\)\?;/let outcome = accept_one(\&tx, \&limits, item, now)?;\n        tx.commit()?;\n        failpoint::hit("accept:before_commit");/'
    mut store/ack "ACK: коміт раніше за точку падіння" 's/failpoint::hit\("ack:before_commit"\);\n        tx\.commit\(\)\?;/tx.commit()?;\n        failpoint::hit("ack:before_commit");/'
    mut store/conn "лог SQLCipher не вимкнено" 's/set\(\&conn, "PRAGMA cipher_log_level = NONE;"\)\?;//'
    mut store/conn "synchronous NORMAL" 's/set\(\&conn, "PRAGMA synchronous = FULL;"\)\?;\n    expect_int\(\&conn, "PRAGMA synchronous", 2\)\?;/set(\&conn, "PRAGMA synchronous = NORMAL;")?;/'
    mut store/conn "secure_delete вимкнено" 's/set\(\&conn, "PRAGMA secure_delete = ON;"\)\?;\n    expect_int\(\&conn, "PRAGMA secure_delete", 1\)\?;/set(\&conn, "PRAGMA secure_delete = OFF;")?;/'
    mut store/conn "memory security вимкнено" 's/\("PRAGMA cipher_memory_security = ON;", 1\)/("PRAGMA cipher_memory_security = OFF;", 0)/'
    mut store/conn "memory security не перевіряється" 's/expect_int\(\&conn, "PRAGMA cipher_memory_security", memory_expected\)\?;//'
    mut store/conn "перемикач не вимикає" 's/return \("PRAGMA cipher_memory_security = OFF;", 0\);/return ("PRAGMA cipher_memory_security = ON;", 1);/'
    mut store/conn "перемикач інвертовано" 's/MEMORY_SECURITY_OFF\.store\(!on,/MEMORY_SECURITY_OFF.store(on,/'
    mut store/conn "EXCLUSIVE пізніше читання" 's/set\(\&conn, "PRAGMA locking_mode = EXCLUSIVE;"\)\?;\n\n(.*?)\n\n    expect_int\(\&conn, "PRAGMA cipher_memory_security", memory_expected\)\?;/$1\n\n    set(\&conn, "PRAGMA locking_mode = EXCLUSIVE;")?;\n    expect_int(\&conn, "PRAGMA cipher_memory_security", memory_expected)?;/s'
    mut store/store "max_page_count прибрано" 's/conn::set_max_pages\(\&conn, file_len\)\?;//'
    mut store/store "час не вирівнюється при закритті" 's/align_times\(\&path, other\.as_deref\(\), created_at\)/{ let _ = created_at; Ok(()) }/'
    mut store/store "квота: частка неправильна" 's/let foreign = file_len \/ 100 \* u64::from\(self\.foreign_percent\);/let foreign = file_len \/ 100 * u64::from(self.foreign_percent) + 1024;/'
    mut store/profile "інший файл обрізається" 's/let other = self\.other_file\(key\)\?;/let other = self.other_file(key)?;\n        std::fs::OpenOptions::new().write(true).open(other)?.set_len(self.file_len()? - 4096)?;/'
    mut store/profile "ім.я файлу не залежить від ключа" 's/derive_key\(CONTEXT_FILE_NAME, \&\[key\]\)/derive_key(CONTEXT_FILE_NAME, \&[\&[0u8; 32]])/'
    mut store/profile "короткий файл не добирається" 's/if len < file_len \{/if len > file_len {/'
    mut store/schema "міграція без транзакції-коміту" 's/failpoint::hit\("migrate:before_commit"\);\n\s*tx\.commit\(\)\?;/tx.commit()?;\n        failpoint::hit("migrate:before_commit");/'
    mut store/schema "нова база приймається як стара" 's/if found > known \{/if found > known + 100 {/'
    mut store/ack "ACK лише один рядок" 's/WHERE ack_commit = \?1"\)\?;/WHERE ack_commit = ?1 LIMIT 1")?;/'

    # qrier-store: спільна межа seen і acked (ADR-0033).
    mut store/accept "межа рядків прибрана" 's/for _ in 0\.\.rows\.saturating_sub\(limits\.tombstone_rows\)/for _ in 0..0 * rows.saturating_sub(limits.tombstone_rows)/'
    mut store/accept "межа рядків зсунута" 's/rows\.saturating_sub\(limits\.tombstone_rows\)/rows.saturating_sub(limits.tombstone_rows + 1)/'
    mut store/accept "межа лічить лише seen" 's/"SELECT sum\(rows\) FROM tombstones"/"SELECT rows FROM tombstones WHERE id = 0"/'
    mut store/accept "acked ніколи не витісняється першим" 's/\(Some\(seen\), Some\(acked\)\) if acked\.0 < seen\.0 =>/(Some(seen), Some(acked)) if acked.0 < seen.0 \&\& false =>/'
    mut store/accept "за рівності until першим acked" 's/if acked\.0 < seen\.0 =>/if acked.0 <= seen.0 =>/'
    mut store/accept "порожній seen зупиняє витіснення" 's/\(None, Some\(acked\)\) => \{\s*conn\.execute\("DELETE FROM acked WHERE ack_commit = \?1", \[acked\.1\]\)\?;\s*\}/(None, Some(_)) => break,/'
    mut store/store "частка рядків інша" 's/TOMBSTONE_PERCENT: u64 = 10;/TOMBSTONE_PERCENT: u64 = 20;/'
    mut store/store "занижено місце на рядок" 's/TOMBSTONE_ROW_BYTES: u64 = 115;/TOMBSTONE_ROW_BYTES: u64 = 50;/'
    mut store/store "межу рядків можна підняти" 's/Some\(rows\) if \(1\.\.=ceiling\)\.contains\(&rows\) => rows,/Some(rows) if rows >= 1 => rows,/'
    mut store/store "нульова межа рядків приймається" 's/Some\(rows\) if \(1\.\.=ceiling\)\.contains\(&rows\) => rows,/Some(rows) if rows <= ceiling => rows,/'

    # qrier-store: шляхи, які знайшло покриття.
    mut store/accept "ACK із чужим вмістом приймається" 's/Err\(_\) => return Ok\(Accepted::Invalid\),/Err(_) => None,/'
    mut store/accept "вид group поза схемою" 's/Kind::Group => 1,/Kind::Group => 9,/'

    # qrier-store: функції для qrier-sync.
    mut store/ack "apply_acks: лише перший доказ" 's/for proof in proofs \{/for proof in proofs.iter().take(1) {/'
    mut store/ack "apply_acks: власні останнього доказу" 's/total\.own_acked\.extend\(result\.own_acked\);/total.own_acked = result.own_acked;/'
    mut store/ack "apply_acks: removed останнього доказу" 's/total\.removed \+= result\.removed;/total.removed = result.removed;/'
    mut store/ack "apply_acks: власні не впорядковано" 's/total\.own_acked\.sort_unstable\(\);//'
    mut store/ack "відомий доказ без until" 's/UPDATE acked SET until = max\(until, \?1\) WHERE ack_commit = \?2/UPDATE acked SET until = until + 0 * ?1 WHERE ack_commit = ?2/'
    mut store/ack "витіснений відомий доказ не застосовується" 's/if changed == 0 \{\s*return Ok\(false\);\s*\}//'

    # qrier-store: історія власних повідомлень і позначки контакта (ADR-0071).
    mut store/history "історія не обрізається" 's/if used <= limits\.outbox_bytes \{/if true {/'
    mut store/history "обрізання не з доставлених" 's/ORDER BY delivered_at IS NULL, oid LIMIT 1/ORDER BY oid LIMIT 1/'
    mut store/history "доставка ставиться двічі" 's/ WHERE bundle_id = \?2 AND delivered_at IS NULL"/ WHERE bundle_id = ?2"/'
    mut store/history "історія — перші замість останніх" 's/ORDER BY lamport DESC, oid DESC LIMIT \?2/ORDER BY lamport, oid LIMIT ?2/'
    mut store/history "позначка heard не замінюється" 's/verified = excluded\.verified, heard = excluded\.heard/verified = excluded.verified/'
    # qrier-store: запити від незнайомих (ADR-0085, гілка ui-requests).
    mut store/requests "межі діють і на контакти" 's/(\) -> Result<\(\), StoreError> \{\n)    if knows\(conn, peer\)\? \{\n        return Ok\(\(\)\);\n    \}\n/$1/'
    mut store/requests "відхилений приймається" 's/    if declined\(conn, peer\)\? \{\n        return refuse/    if false {\n        return refuse/'
    mut store/requests "новий запит не перевіряється" 's/    if messages == 0 \{/    if messages == 1 {/'
    mut store/requests "межа запитів не діє" 's/if to_u64\(open\)\? >= REQUESTS_MAX \{/if to_u64(open)? > u64::MAX - 1 {/'
    mut store/requests "межа запитів зсунута" 's/if to_u64\(open\)\? >= REQUESTS_MAX \{/if to_u64(open)? > REQUESTS_MAX {/'
    mut store/requests "лічильник запитів рахує прийнятих" 's/(WHERE peer NOT IN \(SELECT node_id FROM contacts\)) \\\n\s+AND peer NOT IN \(SELECT node_id FROM accepted\)",\n(\s+\[\],)/$1",\n$2/'
    mut store/requests "межа повідомлень не діє" 's/    if messages >= REQUEST_MESSAGES_MAX \{/    if false {/'
    mut store/requests "межа повідомлень зсунута" 's/    if messages >= REQUEST_MESSAGES_MAX \{/    if messages > REQUEST_MESSAGES_MAX {/'
    mut store/requests "межа байтів не діє" 's/    if bytes\.saturating_add\(body_len\) > REQUEST_BYTES_MAX \{/    if false {/'
    mut store/requests "межа байтів без нового тексту" 's/    if bytes\.saturating_add\(body_len\) > REQUEST_BYTES_MAX \{/    if bytes > REQUEST_BYTES_MAX {/'
    mut store/requests "межа байтів зсунута" 's/    if bytes\.saturating_add\(body_len\) > REQUEST_BYTES_MAX \{/    if bytes.saturating_add(body_len) >= REQUEST_BYTES_MAX {/'
    mut store/requests "запас для контактів не діє" 's/\.percent\(\) >= 100 - REQUEST_RESERVE_PERCENT \{/.percent() > 100 {/'
    mut store/requests "картка не знімає відхилення" 's/"DELETE FROM declined WHERE node_id = \?1"/"DELETE FROM declined WHERE 0 = 1 AND node_id = ?1"/'
    mut store/requests "картка лишає контакт без картки" 's/"DELETE FROM accepted WHERE node_id = \?1"/"DELETE FROM accepted WHERE 0 = 1 AND node_id = ?1"/'
    mut store/requests "запити — спершу давніші" 's/GROUP BY peer ORDER BY max\(received_at\) DESC, peer/GROUP BY peer ORDER BY max(received_at), peer/'
    mut store/requests "контакт теж запит" 's/    Ok\(!knows\(conn, peer\)\?\n        && conn\.query_row\(/    Ok(true\n        \&\& conn.query_row(/'
    mut store/requests "приймається не запит" 's/(            \.transaction_with_behavior\(TransactionBehavior::Immediate\)\?;\n)        if !is_open\(&tx, peer\)\? \{\n            return Err\(StoreError::InvalidArgument\("request"\)\);\n        \}\n(        let key = &peer\.as_bytes\(\)\[\.\.\];\n        tx\.execute\(\n            "INSERT INTO accepted)/$1$2/'
    mut store/requests "прийняття ставить взаємно" 's/VALUES \(\?1, 0, 0, 1\) \\\n(\s+)ON CONFLICT \(node_id\) DO UPDATE SET mutual = 0,/VALUES (?1, 1, 0, 1) \\\n$1ON CONFLICT (node_id) DO UPDATE SET mutual = 1,/'
    mut store/requests "прийняття без позначки heard" 's/VALUES \(\?1, 0, 0, 1\) \\\n(\s+)ON CONFLICT \(node_id\) DO UPDATE SET mutual = 0, verified = 0, heard = 1/VALUES (?1, 0, 0, 0) \\\n$1ON CONFLICT (node_id) DO UPDATE SET mutual = 0, verified = 0, heard = 0/'
    mut store/requests "прийняття лишає старі позначки" 's/ON CONFLICT \(node_id\) DO UPDATE SET mutual = 0, verified = 0, heard = 1/ON CONFLICT (node_id) DO NOTHING/'
    mut store/requests "відхилення лишає повідомлення" 's/tx\.execute\("DELETE FROM inbox WHERE peer = \?1", \[key\]\)\?;\n//'
    mut store/requests "відхилення лишає дірки" 's/        tx\.execute\("DELETE FROM inbox_gaps WHERE peer = \?1", \[key\]\)\?;\n//'
    mut store/requests "відхилення лишає лічильник розмови" 's/        tx\.execute\("DELETE FROM conversations WHERE peer = \?1", \[key\]\)\?;\n//'
    mut store/requests "відхилення видаляє сплячу сесію" 's/(        failpoint::hit\("request:decline"\);\n)/$1        tx.execute("DELETE FROM sessions WHERE peer = ?1", [key])?;\n/'
    mut store/requests "відхилення лишає позначки" 's/        tx\.execute\("DELETE FROM contact_marks WHERE node_id = \?1", \[key\]\)\?;\n//'
    mut store/requests "відхилення лишає мітку" 's/        tx\.execute\("DELETE FROM contact_labels WHERE node_id = \?1", \[key\]\)\?;\n//'
    mut store/requests "відхилення лишає оцінку PRoPHET" 's/        tx\.execute\("DELETE FROM prophet WHERE contact_node_id = \?1", \[key\]\)\?;\n//'
    mut store/requests "відхилення лишає передачі" 's/        tx\.execute\("DELETE FROM handoffs WHERE contact_node_id = \?1", \[key\]\)\?;\n//'
    mut store/requests "відхилення лишає суми передач" 's/        tx\.execute\(\n            "DELETE FROM contact_stats WHERE contact_node_id = \?1",\n            \[key\],\n        \)\?;\n//'
    mut store/requests "відхилення лишає власну історію" 's/        tx\.execute\("DELETE FROM outbox WHERE peer = \?1", \[key\]\)\?;\n//'
    mut store/requests "відхилення не пишеться в список" 's/"INSERT INTO declined \(node_id, declined_at\) VALUES \(\?1, \?2\) \\/"INSERT INTO declined (node_id, declined_at) SELECT ?1, ?2 WHERE 0 \\/'
    mut store/requests "список відхилених без межі" 's/        if over > 0 \{/        if false {/'
    mut store/requests "витісняється найновіше відхилення" 's/(DELETE FROM declined WHERE node_id IN \\\n\s+\(SELECT node_id FROM declined) ORDER BY declined_at, node_id LIMIT/$1 ORDER BY declined_at DESC, node_id LIMIT/'
    mut store/requests "витіснення видаляє сесії найновішого" 's/(DELETE FROM sessions WHERE peer IN \\\n\s+\(SELECT node_id FROM declined) ORDER BY declined_at, node_id LIMIT/$1 ORDER BY declined_at DESC, node_id LIMIT/'
    mut store/requests "витіснення лишає сплячі сесії" 's/            tx\.execute\(\n                "DELETE FROM sessions WHERE peer IN \\\n[^\n]*\n                \[over\],\n            \)\?;\n//'
    mut store/session "доставка без перевірки запиту" 's/    crate::requests::admit\(conn, peer, delivered\.body\.len\(\)\)\?;\n//'
    mut store/session "картка без зняття відхилення" 's/        crate::requests::on_card_added\(&tx, &node\)\?;\n//'
    mut store/requests "відкинуте лишає тіло" 's/        tx\.execute\("DELETE FROM bundles WHERE id = \?1", \[&bundle\.id\(\)\[\.\.\]\]\)\?;\n        crate::accept::remember_seen/        crate::accept::remember_seen/'
    mut store/requests "відкинуте не пишеться в seen" 's/        crate::accept::remember_seen\(&tx, &limits, bundle, at\)\?;\n        tx\.commit\(\)\?;\n        Ok\(\(\)\)\n    \}\n\n    \/\/\/ Коли відправника/        let _ = (\&limits, at);\n        tx.commit()?;\n        Ok(())\n    }\n\n    \/\/\/ Коли відправника/'
    mut store/session "send_recorded не пише історії" 's/self\.send_in\(sid, now, Some\(body\), seal\)/{ let _ = body; self.send_in(sid, now, None, seal) }/'
    mut store/store "межа історії вдвічі більша" 's/file_len \/ 100 \* crate::history::OUTBOX_PERCENT/file_len \/ 100 * 2 * crate::history::OUTBOX_PERCENT/'
    # Заморожений момент створення профілю на часі файлів (ADR-0077).
    mut store/store "відкриття ставить поточний час" 's/align_times\(path, other, created_at\)\?;/align_times(path, other, now)?;/'
    mut store/store "закриття ставить поточний час" 's/align_times\(&path, other\.as_deref\(\), created_at\)/align_times(\&path, other.as_deref(), now)/'
    mut store/store "момент створення перезаписується" 's/if let Some\(stored\) = stored \{/if let Some(stored) = stored.filter(|_| false) {/'
    mut store/times "файл слотів без часу" 's/\n\s+paths\.push\(dir\.join\(SLOTS_NAME\)\);//'
    mut store/profile "файл слотів із часом запису" 's/        file\.set_times\(times_of\(&self\.files\[0\]\)\?\)\?;\n//'
    mut store/profile "заміна змінює час нового профілю" 's/        file\.set_times\(times\)\?;\n        drop\(file\);\n        failpoint::hit\("takeover:after_head"\);/        drop(file);\n        failpoint::hit("takeover:after_head");/'
    mut store/profile "порядок створення сталий" 's/let order: \[\(&Path, &\[u8\]\); 2\] = if coin\[0\] & 1 == 0 \{/let order: [(\&Path, \&[u8]); 2] = if true {/'
    mut store/profile "заміна без затирання" 's/        scrub_head\(&mut file, rng\)\?;\n        failpoint::hit\("takeover:after_scrub"\);/        failpoint::hit("takeover:after_scrub");/'
    mut store/profile "заміна без перейменування" 's/        fs::rename\(&source, &target\)\?;\n        sync_dir\(&self\.path\)\?;\n        crate::times::refreeze_dir\(&self\.path\)\?;\n        failpoint::hit\("takeover:after_rename"\);\n        self\.files\[position\] = target;/        failpoint::hit("takeover:after_rename");/'
    mut store/profile "заміна вже зробленої знову затирає" 's/        if self\.files\.contains\(&target\) \{\n            return Ok\(\(\)\);\n        \}//'
    mut store/profile "затирання нулями" 's/    write_random\(file, half, rng, &mut \|_\| \{\}\)\?;/    file.write_all(\&vec![0u8; usize::try_from(half).unwrap_or(0)])?;/'
    mut store/profile "затирання лише половини" 's/    write_random\(file, len - half, rng, &mut \|_\| \{\}\)\?;//'
    mut store/profile "ім.я запасного файлу — справжнього" 's/name_bytes\(self\.other_file\(active\.as_bytes\(\)\)\?\)/name_bytes(\&self.path.join(file_name(active.as_bytes())))/'
    mut store/ack "apply_acks: фіксація на кожному доказі" 's/failpoint::hit\("acks:between_items"\);/tx.execute_batch("COMMIT; BEGIN IMMEDIATE;")?;\n            failpoint::hit("acks:between_items");/'
    mut store/ack "ACK адресата зберігає тіло" 's/tx\.execute\("DELETE FROM bundles WHERE id = \?1", \[&bundle\.id\(\)\[\.\.\]\]\)\?;\n\s+remember_seen\(&tx/remember_seen(\&tx/'
    mut store/ack "ACK адресата не пише seen" 's/remember_seen\(&tx, &limits, bundle, now\)\?;\n//'
    mut store/ack "доказ адресата не застосовується" 's/let result = apply_in\(&tx, &limits, &proof, now\)\?;/let result = AckResult::default();\n        let _ = \&proof;/'
    mut store/relay "set_copies_batch: лише перший елемент" 's/for \(id, copies\) in items \{/for (id, copies) in items.iter().take(1) {/'
    mut store/relay "set_copies_batch: без межі копій" 's/\(\*copies\)\.clamp\(1, MAX_COPIES\)/*copies/'
    mut store/relay "set_copies_batch: нижня межа копій" 's/\(\*copies\)\.clamp\(1, MAX_COPIES\)/(*copies).clamp(0, MAX_COPIES)/'
    mut store/relay "set_copies_batch: фіксація на кожному елементі" 's/failpoint::hit\("copies:between_items"\);/tx.execute_batch("COMMIT; BEGIN IMMEDIATE;")?;\n            failpoint::hit("copies:between_items");/'
    mut store/relay "set_copies_batch: коміт раніше за точку падіння" 's/failpoint::hit\("copies:before_commit"\);\n\s+tx\.commit\(\)\?;/tx.commit()?;\n        failpoint::hit("copies:before_commit");/'
    mut store/relay "нуль копій не видаляє чужий" 's/if \*copies == 0 \{/if false {/'
    mut store/relay "нуль копій видаляє і власний" 's/DELETE FROM bundles WHERE id = \?1 AND origin = 0/DELETE FROM bundles WHERE id = ?1/'
    mut store/relay "одна копія теж видаляє" 's/if \*copies == 0 \{/if *copies <= 1 {/'
    mut store/relay "seen: обхід від найдавнішого" 's/ORDER BY until DESC, id DESC/ORDER BY until ASC, id DESC/'
    mut store/relay "seen: id за зростанням" 's/ORDER BY until DESC, id DESC/ORDER BY until DESC, id ASC/'
    mut store/relay "seen: зупинка ігнорується" 's/if visit\(id\)\.is_break\(\) \{\n\s+break;\n\s+\}/let _ = visit(id);/'
    mut store/relay "relay_meta: priority замість size" 's/SELECT rid, priority, size, copies_left, route_hint, origin FROM bundles WHERE id = \?1/SELECT rid, priority, priority, copies_left, route_hint, origin FROM bundles WHERE id = ?1/'
    mut store/relay "relay_meta: size замість priority" 's/SELECT rid, priority, size, copies_left, route_hint, origin FROM bundles WHERE id = \?1/SELECT rid, size & 3, size, copies_left, route_hint, origin FROM bundles WHERE id = ?1/'
    mut store/relay "relay_meta: priority замість copies_left" 's/SELECT rid, priority, size, copies_left, route_hint, origin FROM bundles WHERE id = \?1/SELECT rid, priority, size, priority, route_hint, origin FROM bundles WHERE id = ?1/'
    mut store/relay "relay_meta: rid замість id" 's/SELECT rid, priority, size, copies_left, route_hint, origin FROM bundles WHERE id = \?1/SELECT 1, priority, size, copies_left, route_hint, origin FROM bundles WHERE id = ?1/'
    mut store/relay "relay_meta: тег замість підказки" 's/copies_left, route_hint, origin FROM bundles WHERE id = \?1/copies_left, dest_tag, origin FROM bundles WHERE id = ?1/'
    mut store/relay "relay_meta: власний вважається чужим" 's/own: origin != 0,/own: false,/'
    mut store/relay "relay_meta: чужий вважається власним" 's/own: origin != 0,/own: true,/'
    mut store/session "ключі тегів: від найдавнішого руху" 's/ORDER BY updated_at DESC, sid DESC LIMIT/ORDER BY updated_at ASC, sid DESC LIMIT/'
    mut store/session "ключі тегів: sid за зростанням" 's/ORDER BY updated_at DESC, sid DESC LIMIT/ORDER BY updated_at DESC, sid ASC LIMIT/'
    mut store/session "ключі тегів: limit ігнорується" 's/let mut rows = statement\.query\(\[limit\]\)\?;/let mut rows = statement.query([limit.max(1000)])?;/'
    mut store/session "ключі тегів: send замість recv" 's/recv_tag_key: TagKey::from_bytes\(session\.recv_tag_key\(\)\.as_bytes\(\)\)/recv_tag_key: TagKey::from_bytes(session.send_tag_key().as_bytes())/'
    mut store/session "ключі тегів: recv замість send" 's/send_tag_key: TagKey::from_bytes\(session\.send_tag_key\(\)\.as_bytes\(\)\)/send_tag_key: TagKey::from_bytes(session.recv_tag_key().as_bytes())/'
    mut store/session "ключі тегів: від'ємний час приймається" 's/u64::try_from\(row\.get::<_, i64>\(1\)\?\)\s*\.map_err\(\|_\| StoreError::Corrupt\)\?/row.get::<_, i64>(1)?.cast_unsigned()/'
    # Сесії для синхронізації — лише сесії контактів (рішення власника 2026-11-13, ADR-0085, п. 10).
    mut store/session "синхронізація: контакт із карткою не бере участі" 's/WHERE EXISTS \(SELECT 1 FROM contacts WHERE contacts\.node_id = sessions\.peer\)/WHERE 0/'
    mut store/session "синхронізація: прийнятий запит не бере участі" 's/OR EXISTS \(SELECT 1 FROM accepted WHERE accepted\.node_id = sessions\.peer\)/OR 0/'
    mut store/session "синхронізація: бере участь будь-яка сесія" 's/WHERE EXISTS \(SELECT 1 FROM contacts WHERE contacts\.node_id = sessions\.peer\)/WHERE 1/'
    mut store/session "синхронізація: межа до відбору" 's/pub fn sync_tag_keys\(&self, limit: u32\) -> Result<Vec<SessionTags>, StoreError> \{/pub fn sync_tag_keys(\&self, limit: u32) -> Result<Vec<SessionTags>, StoreError> { if limit < 1000 { let all = self.recv_tag_keys(limit)?; let keep = self.sync_tag_keys(1000)?; return Ok(all.into_iter().filter(|t| keep.iter().any(|k| k.peer == t.peer)).collect()); }/'

    # qrier-sync: лінк, rekey, фільтр, формат (зупинка 1).
    mut sync/link "handshake_hash не входить до виведення" 's/hkdf\(\n(\s+)handshake_hash,/{ let _ = handshake_hash; () }; hkdf(\n$1\&[0u8; 32],/'
    mut sync/link "ss не входить до виведення" 's/&\[ss\.as_bytes\(\)\],/\&[\&[0u8; 32] as \&[u8]],/'
    mut sync/link "контекст i2r змінено" 's/"qrier 2026-11-25 link-i2r v1"/"qrier 2026-11-25 link-i2r v2"/'
    mut sync/link "контекст r2i змінено" 's/"qrier 2026-11-25 link-r2i v1"/"qrier 2026-11-25 link-r2i v2"/'
    mut sync/link "контекст binding змінено" 's/"qrier 2026-11-25 link-binding v1"/"qrier 2026-11-25 link-binding v2"/'
    mut sync/link "ключі напрямків переставлені" 's/transport\.rekey\(&keys\.initiator, &keys\.responder\);/transport.rekey(\&keys.responder, \&keys.initiator);/'
    mut sync/link "відповідач міняє ключі до PqResp" 's/let sealed = self\.seal\(&plain\)\?;\n\s+self\.rekey\(&ss\)\?;/self.rekey(\&ss)?;\n        let sealed = self.seal(\&plain)?;/'
    mut sync/link "rekey не виконується" 's/transport\.rekey\(&keys\.initiator, &keys\.responder\);//'
    mut sync/link "payload рукостискання приймається" 's/Ok\(0\) => \{\n\s+\*turn \+= 1;\n\s+Ok\(\(\)\)\n\s+\}/Ok(_) => {\n                *turn += 1;\n                Ok(())\n            }/'
    mut sync/link "версія не входить до prologue" 's/protocol_version: PROTOCOL_VERSION,/protocol_version: 3,/'
    mut sync/link "транспорт не входить до prologue" 's/transport_id,\n\s+\};/transport_id: { let _ = transport_id; 0 },\n        };/'
    mut sync/filter "сіль не входить до індексів" 's/&\[salt, item, /\&[\&[0u8; 32], item, /g'
    mut sync/filter "елемент не входить до індексів" 's/&\[salt, item, /\&[salt, \&item[..0], /g'
    mut sync/filter "доповнення не доводить вагу до половини" 's/fill_to_half\(&mut bits, rng\);//'
    mut sync/filter "вага понад половину приймається при побудові" 's/if weight\(&bits\) <= \(total \/ 2\) as u64 \{/if true {/'
    mut sync/filter "межа ваги при побудові зсунута" 's/if weight\(&bits\) <= \(total \/ 2\) as u64 \{/if weight(\&bits) < (total \/ 2) as u64 {/'
    mut sync/filter "вага не перевіряється на прийомі" 's/weight\(bits\) == \(bits\.len\(\) as u64\) \* 4/weight(bits) != u64::MAX/'
    mut sync/filter "вага перевіряється як не більша" 's/weight\(bits\) == \(bits\.len\(\) as u64\) \* 4/weight(bits) <= (bits.len() as u64) * 4/'
    mut sync/filter "contains перевіряє лише перший індекс" 's/for &position in &positions\(&self\.salt, item, total, self\.hashes\)\[\.\.self\.hashes\] \{/for \&position in \&positions(\&self.salt, item, total, self.hashes)[..1] {/'
    mut sync/filter "межа класу зсунута" 's/if contacts <= CAPACITY_K2 \{/if contacts < CAPACITY_K2 {/'
    mut sync/filter "доповнення бере перші нулі" 's/let pick = taken \+ below\(rng, rest as u32\) as usize;/let _ = (\&rng, rest); let pick = taken;/'
    mut sync/filter "власні теги не входять до фільтра" 's/\.chain\(first_contact\)/.chain(first_contact.iter().take(0))/'
    mut sync/framing "довжина на потоці little-endian" 's/out\.extend_from_slice\(&len\.to_be_bytes\(\)\);/out.extend_from_slice(\&len.to_le_bytes());/'
    mut sync/framing "нульова довжина приймається" 's/if len == 0 \{\n\s+return Err\(SyncError::Malformed\);\n\s+\}//'
    mut sync/framing "номер потоку не росте" 's/self\.next_stream = self\.next_stream\.wrapping_add\(1\);//'
    mut sync/framing "номер потоку не звільняється" 's/assembler\.reset\(stream_id\);\n\s+started\.remove\(&stream_id\);/let _ = (assembler, started, stream_id);/'
    mut sync/framing "незавершений потік не завершується за часом" 's/assembler\.reset\(\*id\);//'
    mut sync/framing "межа часу потоку зсунута" 's/now_ms\.saturating_sub\(\*\*since\) >= limit_ms/now_ms.saturating_sub(**since) > limit_ms/'
    mut sync/session "Hello до rekey" 's/if self\.stage != Stage::Hello \|\| self\.hello_sent \{/if self.hello_sent {/'
    mut sync/session "Hello приймається вдруге" 's/\(Stage::Hello, Message::Hello\(hello\)\) if self\.peer_filter\.is_none\(\) => \{/(Stage::Hello | Stage::Reveal, Message::Hello(hello)) => {/'
    mut sync/session "межа порушень зсунута" 's/if self\.violations >= MAX_VIOLATIONS \{/if self.violations > MAX_VIOLATIONS {/'
    mut sync/session "підробка не лічиться порушенням" 's/self\.deframer\.forget\(stream\);\n\s+\}\n\s+self\.add_violations\(1\);/self.deframer.forget(stream);\n            }/'
    mut sync/session "порядок за часом до rekey" 's/now_ms\.saturating_sub\(self\.started_ms\) >= self\.class\.handshake_timeout_ms\(\)/now_ms.saturating_sub(self.started_ms) > self.class.handshake_timeout_ms()/'
    mut sync/session "простій не закриває" 's/now_ms\.saturating_sub\(self\.last_activity_ms\) >= self\.class\.idle_timeout_ms\(\)/false/'
    mut sync/session "усі сесії йдуть до фільтра" 's/if local\.sessions\.len\(\) > capacity \{/if false {/'
    mut sync/session "Abort не надсилається" 's/if self\.link\.has_transport\(\) \{/if false {/'
    mut sync/session "зведення точне: час без округлення" 's/time\.unwrap_or\(0\) \/ 3_600/time.unwrap_or(0)/'
    mut sync/wire "зайві байти приймаються" 's/reader\.finish\(\)\?;\n\s+Ok\(message\)/Ok(message)/'
    mut sync/wire "порожнє сховище з ненульовими годинами" 's/let empty_is_exact = count_log2 != 0 \|\| \(newest_hour == 0 && oldest_hour == 0\);/let empty_is_exact = true;/'
    mut sync/wire "порядок годин не перевіряється" 's/ \|\| oldest_hour > newest_hour//'
    mut sync/wire "межа count_log2 зсунута" 's/if count_log2 > 63 /if count_log2 > 64 /'
    mut sync/wire "вага Hello не перевіряється" 's/if !Filter::has_half_weight\(filter\) \{\n\s+return Err\(SyncError::Malformed\);\n\s+\}\n\s+Ok\(Self \{\n\s+count_log2/Ok(Self {\n            count_log2/'
    mut sync/wire "NaN приймається" 's/\(0\.0\.\.=1\.0\)\.contains\(&value\) && value\.is_sign_positive\(\)/value.is_nan() || ((0.0..=1.0).contains(\&value) \&\& value.is_sign_positive())/'
    mut sync/wire "від'ємний нуль приймається" 's/\(0\.0\.\.=1\.0\)\.contains\(&value\) && value\.is_sign_positive\(\)/(0.0..=1.0).contains(\&value)/'
    mut sync/wire "зарезервований байт приймається" 's/\|\| reserved != 0\n//'
    mut sync/wire "копії на першій частині без межі" 's/            copies <= MAX_COPIES\n/            true\n/'
    mut sync/wire "copies 0 на першій відкидається" 's/            copies <= MAX_COPIES\n/            copies >= 1 \&\& copies <= MAX_COPIES\n/'
    mut sync/wire "порожні дані частини приймаються" 's/\|\| data\.is_empty\(\)\n//'
    # qrier-sync: розкриття, контакти, докази, звіряння (зупинка 2).
    mut sync/reveal "binding не входить до слота" 's/let key = hmac\(\n(\s+)binding,/let key = hmac(\n$1\&[0u8; 32],/'
    mut sync/reveal "роль не входить до слота" 's/\n\s+&\[role_byte\(sender\)\],//'
    mut sync/reveal "ключ send не входить до слота" 's/\n\s+sender_send_key,//'
    mut sync/reveal "ключ recv не входить до слота" 's/\n\s+sender_recv_key,//'
    mut sync/reveal "контекст reveal змінено" 's/"qrier 2026-11-25 reveal v1"/"qrier 2026-11-25 reveal v2"/'
    mut sync/reveal "контекст contact змінено" 's/"qrier 2026-11-25 contact v1"/"qrier 2026-11-25 contact v2"/'
    mut sync/reveal "binding не входить до префікса" 's/hmac\(binding, &\[CONTEXT_CONTACT\.as_bytes\(\), node\.as_bytes\(\)\]\)/{ let _ = binding; hmac(\&[0u8; 32], \&[CONTEXT_CONTACT.as_bytes(), node.as_bytes()]) }/'
    mut sync/reveal "кандидат за одним тегом" 's/all &= filter\.contains/all = filter.contains/'
    mut sync/reveal "кандидатів менше за 8" 's/if chosen\.len\(\) == REVEAL_SLOTS \{/if chosen.len() == REVEAL_SLOTS - 1 {/'
    mut sync/reveal "порожні слоти нульові" 's/rng\.fill_bytes\(slot\);/let _ = slot;/'
    mut sync/reveal "слоти не тасуються" 's/slots\.swap\(position, usize::from\(byte\[0\] % bound\)\);//'
    mut sync/reveal "ключі слота не розвернуто під час перевірки" 's/session\.recv_tag_key\.as_bytes\(\),\n\s+session\.send_tag_key\.as_bytes\(\),/session.send_tag_key.as_bytes(),\n            session.recv_tag_key.as_bytes(),/'
    mut sync/reveal "перевіряється лише перший слот" 's/for slot in slots\.as_chunks::<REVEAL_SLOT_LEN>\(\)\.0 \{/for slot in slots.as_chunks::<REVEAL_SLOT_LEN>().0.iter().take(1) {/'
    mut sync/reveal "будь-який слот збігається" 's/b\.len\(\) == REVEAL_SLOT_LEN && bool::from\(a\[\.\.\]\.ct_eq\(b\)\)/{ let _ = (a, b); true }/'
    mut sync/session "розкриття не взаємне" 's/\n\s+\/\/ Взаємне:[^\n]*\n\s+\.filter\(\|index\| self\.reveal_sent\.contains\(index\)\)//'
    mut sync/session "роль відправника власна" 's/Role::Initiator => Role::Responder,\n\s+Role::Responder => Role::Initiator,/Role::Initiator => Role::Initiator,\n            Role::Responder => Role::Responder,/'
    mut sync/session "Contacts приймається вдруге" 's/if revealed\.contacts_received \|\| /if /'
    mut sync/session "межа Contacts не перевіряється" 's/ \|\| count > self\.class\.max_contacts\(\)//'
    mut sync/session "усі контакти вважаються спільними" 's/prefixes\.as_chunks::<PREFIX_LEN>\(\)\.0\.contains\(&prefix\)/prefixes.as_chunks::<PREFIX_LEN>().0.iter().all(|_| true)/'
    mut sync/session "співрозмовник у списку контактів" 's/\.filter\(\|contact\| \*\*contact != node\)\n(\s+\.take)/$1/'
    mut sync/session "співрозмовник вважається спільним" 's/\.filter\(\|contact\| \*\*contact != node\)\n(\s+\.filter)/$1/'
    mut sync/session "список контактів без межі" 's/\n\s+\.take\(self\.class\.max_contacts\(\)\)//'
    mut sync/session "Prophet приймається вдруге" 's/if revealed\.prophet_received \{/if false {/'
    mut sync/session "оцінка за чужим префіксом пропускається" 's/let Some\(\(_, node\)\) = known else \{\n\s+self\.fail\(AbortReason::Malformed, Outcome::Malformed\);\n\s+return;\n\s+\};/let Some((_, node)) = known else {\n                continue;\n            };/'
    mut sync/session "чужому надсилається як контакту" 's/let send_limit = if node\.is_some\(\) \{/let send_limit = if true {/'
    mut sync/session "квота контакту для чужого" 's/ProofQuota::new\(node\.is_some\(\)\)/ProofQuota::new(true)/'
    mut sync/session "квота доказів чужого для контакту" 's/ProofQuota::new\(node\.is_some\(\)\)/ProofQuota::new(false)/'
    mut sync/session "порушення понад квоту не лічиться" 's/if admitted\.violation \{\n\s+self\.add_violations\(1\);\n\s+\}//'
    mut sync/session "квота не обмежує застосування" 's/\n\s+\.take\(admitted\.count\)//'
    mut sync/session "докази без дії не лічаться" 's/&& quota\.record\(applied, result\.removed\)/\&\& { let _ = (quota, applied); false }/'
    mut sync/session "Reconcile приймається вдруге" 's/if self\.reconcile_received \|\| /if /'
    mut sync/session "межа довжини Reconcile не перевіряється" 's/if self\.reconcile_received \|\| bits\.len\(\) > 1 << self\.class\.max_reconcile_log2\(\) \{/if self.reconcile_received {/'
    mut sync/session "фільтр іде порожньому сховищу" 's/summary\.count_log2 > 0/summary.count_log2 < 64/'
    mut sync/session "збій сховища не закриває" 's/Reply::Failed => \{.*?\n            \}\n/Reply::Failed => {}\n/s'
    mut sync/session "збій запису під час закриття чекає на час" 's/if self\.stage == Stage::Flush \{\n\s+self\.close\(Outcome::Internal\);\n\s+\} else \{\n\s+self\.fail\(AbortReason::Internal, Outcome::Internal\);\n\s+\}/self.fail(AbortReason::Internal, Outcome::Internal);/'
    mut sync/session "простій обміну є збоєм" 's/self\.begin_flush\(Outcome::Idle\);/self.fail(AbortReason::Internal, Outcome::Idle);/'
    mut sync/session "простій Reveal не закриває" 's/Stage::Hello \| Stage::Reveal => \{\n\s+if idle \{/Stage::Hello | Stage::Reveal => {\n                if idle \&\& self.stage == Stage::Hello {/'
    mut sync/session "зустріч не записується" 's/\.push_back\(Command::TouchPeer \{ peer: self\.peer \}\);/.retain(|_| true);/'
    mut sync/session "Reconcile будує фільтр із k = 10" 's/RECONCILE_HASHES,\n(\s+ids\.iter)/RECIPIENT_HASHES,\n$1/'
    mut sync/session "Reconcile читає фільтр із k = 10" 's/Filter::parse\(salt, bits, RECONCILE_HASHES\)/Filter::parse(salt, bits, RECIPIENT_HASHES)/'
    mut sync/session "Hello читає фільтр із k = 11" 's/Filter::parse\(hello\.filter_salt, hello\.filter, RECIPIENT_HASHES\)/Filter::parse(hello.filter_salt, hello.filter, RECONCILE_HASHES)/'
    mut sync/session "Hello читає фільтр із k = 9" 's/Filter::parse\(hello\.filter_salt, hello\.filter, RECIPIENT_HASHES\)/Filter::parse(hello.filter_salt, hello.filter, RECIPIENT_HASHES - 1)/'
    mut sync/command "скан бере збіги" 's/if !filter\.contains\(&entry\.id\) \{/if filter.contains(\&entry.id) {/'
    mut sync/command "seen без межі" 's/if ids\.len\(\) == limit \{\n\s+return ControlFlow::Break\(\(\)\);\n\s+\}//'
    mut sync/command "контакти з карток не читаються" 's/for card in store\.contacts\(\)\? \{/for card in store.contacts()?.into_iter().take(0) {/'
    mut sync/command "зустріч бере й сесії відкритих запитів" 's/let tags = store\.sync_tag_keys\(limit\)\?;/let tags = store.recv_tag_keys(limit)?;/'
    mut sync/command "співрозмовники сесій не є контактами" 's/if known\.insert\(\*session\.peer\.as_bytes\(\)\) \{\n\s+contacts\.push\(session\.peer\);\n\s+\}//'
    mut sync/command "контакт дублюється" 's/if known\.insert\(\*node\.as_bytes\(\)\) \{/if true {/'
    mut sync/command "зустріч не пишеться у сховище" 's/store\.touch_peer\(&peer, now\)\?;/let _ = peer;/'
    mut sync/command "докази застосовуються лише перші" 's/store\.apply_acks\(&proofs, now\)\?/store.apply_acks(\&proofs[..1], now)?/'
    mut sync/quota "межа чужого більша" 's/STRANGER_PROOFS: u32 = 256/STRANGER_PROOFS: u32 = 257/'
    mut sync/quota "межа контакту більша" 's/CONTACT_PROOFS: u32 = 4_096/CONTACT_PROOFS: u32 = 4_097/'
    mut sync/quota "межа без дії чужого більша" 's/STRANGER_IDLE_PROOFS: u32 = 64/STRANGER_IDLE_PROOFS: u32 = 65/'
    mut sync/quota "межа без дії контакту більша" 's/CONTACT_IDLE_PROOFS: u32 = 1_024/CONTACT_IDLE_PROOFS: u32 = 1_025/'
    mut sync/quota "межа без дії зсунута" 's/self\.idle > self\.idle_limit/self.idle >= self.idle_limit/'
    mut sync/quota "порушення без дії повторюється" 's/self\.idle > self\.idle_limit && !self\.idle_exhausted/self.idle > self.idle_limit/'
    mut sync/quota "після вичерпання докази застосовуються" 's/if self\.idle_exhausted \{/if false {/'
    mut sync/quota "дієві докази лічаться як без дії" 's/applied\.saturating_sub\(removed\)/applied/'
    mut sync/filter "довжина фільтра звіряння завжди найбільша" 's/\.find\(\|log2\| count <= reconcile_capacity\(\*log2\)\)/.find(|_| false)/'
    mut sync/filter "ємність звіряння рахує k = 10" 's/LN_2 \/ RECONCILE_HASHES as f64/LN_2 \/ RECIPIENT_HASHES as f64/'

    # qrier-sync, зупинка 3: розклад і вартість.
    mut sync/schedule "вартість кадрів без заголовка" 's/sealed \+ Frame::HEADER_LEN \* sealed\.div_ceil\(payload\)/sealed/'
    mut sync/schedule "вартість потоку без довжини" 's/Framing::Stream => sealed \+ LEN_PREFIX,/Framing::Stream => sealed,/'
    mut sync/schedule "поріг униз" 's/\(cost \* 3\)\.div_ceil\(2\)/(cost * 3) \/ 2/'
    mut sync/schedule "поріг без запасу" 's/\(cost \* 3\)\.div_ceil\(2\)/cost/'
    mut sync/schedule "порожня частина наприкінці" 's/if rest > 0 \{/if rest > 0 || whole > 0 {/'
    mut sync/schedule "докази: строга межа місця" 's/framing\) <= room\)/framing) < room)/'
    mut sync/schedule "черга без класів" 's/\.sort_by_key\(\|offer\| \(offer\.class, offer\.priority, offer\.order\)\)/.sort_by_key(|offer| (offer.priority, offer.order))/'
    mut sync/schedule "черга без пріоритету" 's/\.sort_by_key\(\|offer\| \(offer\.class, offer\.priority, offer\.order\)\)/.sort_by_key(|offer| (offer.class, offer.order))/'
    mut sync/schedule "черга без порядку політики" 's/\.sort_by_key\(\|offer\| \(offer\.class, offer\.priority, offer\.order\)\)/.sort_by_key(|offer| (offer.class, offer.priority))/'
    mut sync/schedule "порядок політики важливіший за пріоритет" 's/\.sort_by_key\(\|offer\| \(offer\.class, offer\.priority, offer\.order\)\)/.sort_by_key(|offer| (offer.class, offer.order, offer.priority))/'
    mut sync/schedule "той самий bundle двічі" 's/if self\.known\.insert\(offer\.rid\) \{/self.known.insert(offer.rid);\n            {/'
    mut sync/schedule "відмова лишає ретрансляцію" 's/self\.items\.retain\(\|offer\| offer\.class == OfferClass::Match\);//'
    mut sync/schedule "ретрансляція після відмови" 's/if self\.foreign_refused && offer\.class != OfferClass::Match \{/if false {/'
    mut sync/schedule "відмова забирає збіги" 's/self\.items\.retain\(\|offer\| offer\.class == OfferClass::Match\);/self.items.clear();/'
    mut sync/schedule "терміновий до пріоритету 3" 's/const URGENT_PRIORITY: u8 = 2;/const URGENT_PRIORITY: u8 = 3;/'
    mut sync/schedule "терміновий до пріоритету 1" 's/const URGENT_PRIORITY: u8 = 2;/const URGENT_PRIORITY: u8 = 1;/'
    mut sync/schedule "великий рахується терміновим" 's/\.any\(\|offer\| offer\.size < LARGE_BUNDLE && offer\.priority <= URGENT_PRIORITY\)/.any(|offer| offer.priority <= URGENT_PRIORITY)/'
    mut sync/schedule "межа великих 4 KiB" 's/LARGE_BUNDLE: u32 = 64 \* 1024/LARGE_BUNDLE: u32 = 4 * 1024/'
    mut sync/schedule "межа великих 16 KiB" 's/LARGE_BUNDLE: u32 = 64 \* 1024/LARGE_BUNDLE: u32 = 16 * 1024/'
    mut sync/schedule "дрібні не випереджають великого" 's/if urgent \{\n\s+index \+= 1;\n\s+\} else if/if/'
    mut sync/schedule "без порога залишку" 's/\} else if remaining >= start_threshold\(cost\(offer\.size\)\) \{/} else if true {/'
    mut sync/schedule "поріг залишку строгий" 's/\} else if remaining >= start_threshold/} else if remaining > start_threshold/'
    mut sync/schedule "пропущений не лічиться" 's/self\.deferred \+= 1;//'
    mut sync/schedule "пропущений лишається в черзі" 's/\/\/ Залишок лише зменшується, тож на цій зустрічі цей bundle вже не почнеться\.\n\s+self\.items\.remove\(index\);/index += 1;/'
    mut sync/schedule "правило на широкому лінку" 's/let Some\(remaining\) = remaining else \{\n\s+return self\.items\.pop_front\(\);\n\s+\};/let remaining = remaining.unwrap_or(0);/'

    # qrier-sync, зупинка 3: збирання частин.
    mut sync/transfer "зміщення id" 's/const ID_AT: usize = 1;/const ID_AT: usize = 0;/'
    mut sync/transfer "зміщення виду" 's/const KIND_AT: usize = 33;/const KIND_AT: usize = 34;/'
    mut sync/transfer "зміщення тега" 's/const DEST_TAG_AT: usize = 35;/const DEST_TAG_AT: usize = 36;/'
    mut sync/transfer "зміщення зобов'язання" 's/const ACK_COMMIT_AT: usize = 67;/const ACK_COMMIT_AT: usize = 68;/'
    mut sync/transfer "зміщення класу" 's/const SIZE_CLASS_AT: usize = HEADER_LEN - 1;/const SIZE_CLASS_AT: usize = HEADER_LEN - 2;/'
    mut sync/transfer "клас 3 як 16 KiB" 's/3 => SizeClass::K64,/3 => SizeClass::K16,/'
    mut sync/transfer "сума понад клас" 's/if open\.read > open\.expected \|\| chunk\.last/if chunk.last/'
    mut sync/transfer "позначка останньої без перевірки" 's/\|\| chunk\.last != \(open\.read == open\.expected\)//'
    mut sync/transfer "номер частини без перевірки" 's/\|\| open\.next_seq != chunk\.seq//'
    mut sync/transfer "частина чужої передачі" 's/open\.transfer_id != chunk\.transfer_id \|\| //'
    mut sync/transfer "нова поверх незавершеної" 's/if self\.open\.as_ref\(\)\.is_some_and\(\|open\| !open\.declined\)\n\s+\|\| self\.expected_id/if self.expected_id/'
    mut sync/transfer "номер передачі без перевірки" 's/\n\s+\|\| self\.expected_id\(\) != Some\(chunk\.transfer_id\)//'
    mut sync/transfer "перша без заголовка" 's/let header = first\.get\(\.\.HEADER_LEN\)\?;/let header = first;/'
    mut sync/transfer "відмовлена дає bundle" 's/\(!open\.declined\)\.then_some\(/true.then_some(/'
    mut sync/transfer "відмовлена накопичує" 's/if !open\.declined \{\n\s+open\.bytes\.extend_from_slice\(chunk\.data\);\n\s+\}/open.bytes.extend_from_slice(chunk.data);/'
    mut sync/transfer "відмова не звільняє" 's/open\.bytes = Vec::new\(\);//'
    mut sync/transfer "відмова будь-якій передачі" 's/\.filter\(\|o\| o\.transfer_id == transfer_id\)//'
    mut sync/transfer "відмовлена вважається незавершеною" 's/self\.open\.as_ref\(\)\.is_some_and\(\|open\| !open\.declined\)\n\s+\}/self.open.is_some()\n    }/'
    mut sync/transfer "останній номер повторюється" 's/self\.next_id = chunk\.transfer_id\.checked_add\(1\);/self.next_id = Some(chunk.transfer_id.wrapping_add(1));/'

    # qrier-sync, зупинка 3: сесія.
    mut sync/session "квитанція до запису" 's/(fn push_batch\(&mut self, item: Unwritten\) \{\n)/$1        self.send_received(\&[item.transfer_id]);\n/'
    mut sync/session "квитанція свого до доставки" 's/self\.inbound\.mine\.insert\(transfer_id, \(copies, len\)\);/self.inbound.mine.insert(transfer_id, (copies, len));\n            self.send_received(\&[transfer_id]);/'
    mut sync/session "записане без квитанції" 's/Accepted::Stored \{ \.\. \} => stored\.push\(transfer_id\),/Accepted::Stored { .. } => {}/'
    mut sync/session "копії не зменшуються" 's/\n\s+copies\.extend\(keep\);\n/\n/'
    mut sync/session "копії за повторну квитанцію" 's/None => \{\n\s+self\.add_violations\(1\);\n\s+if self\.stage != Stage::Exchange \{\n\s+return;\n\s+\}\n\s+\}/None => {}/'
    mut sync/session "квитанція незавершеної" 's/if unfinished \|\| u32::from\(transfer_id\)/if u32::from(transfer_id)/'
    mut sync/session "квитанція майбутньої" 's/if unfinished \|\| u32::from\(transfer_id\) >= self\.outbound\.next_transfer \{/if unfinished {/'
    mut sync/session "відмова майбутньої" 's/(fn on_decline\(&mut self, transfer_id: u16, reason: DeclineReason\) \{\n\s+)if u32::from\(transfer_id\) >= self\.outbound\.next_transfer \{/$1if false {/'
    mut sync/session "повторна відмова без порушення" 's/if self\.outbound\.in_flight\.remove\(&transfer_id\)\.is_none\(\) \{\n\s+self\.add_violations\(1\);\n\s+return;\n\s+\}/self.outbound.in_flight.remove(\&transfer_id);/'
    mut sync/session "відмова не зупиняє частини" 's/\.is_some_and\(\|sending\| sending\.transfer_id == transfer_id\)\n\s+\{\n\s+self\.outbound\.sending = None;\n\s+\}\n\s+if reason ==/.is_some_and(|sending| sending.transfer_id == transfer_id)\n        {\n        }\n        if reason ==/'
    mut sync/session "немає місця не зупиняє ретрансляцію" 's/matches!\(reason, DeclineReason::PeerQuota \| DeclineReason::NoRoom\)/matches!(reason, DeclineReason::PeerQuota)/'
    mut sync/session "квота не зупиняє ретрансляцію" 's/matches!\(reason, DeclineReason::PeerQuota \| DeclineReason::NoRoom\)/matches!(reason, DeclineReason::NoRoom)/'
    mut sync/session "ліміт частоти не зупиняє ретрансляцію" 's/\|\| self\.outbound\.rate_refusals >= RATE_REFUSALS_TO_STOP//'
    mut sync/session "свій тег обмежено" 's/let tag = \(self\.tag_owner\(&header\.dest_tag, header\.created_at\) != Some\(TagOwner::Session\)\)\n\s+\.then_some\(&header\.dest_tag\);/let tag = Some(\&header.dest_tag);/'
    mut sync/session "перший контакт не обмежено" 's/!= Some\(TagOwner::Session\)\)\n(\s+)\.then_some\(&header\.dest_tag\);/.is_none())\n$1.then_some(\&header.dest_tag);/'
    mut sync/session "Done посеред передачі" 's/if self\.inbound\.assembly\.has_unfinished\(\) \{/if false {/'
    mut sync/session "після Done приймається все" 's/\) if self\.inbound\.peer_done => self\.fail/) if false => self.fail/'
    mut sync/session "пакет 17" 's/pub const BATCH_BUNDLES: usize = 16;/pub const BATCH_BUNDLES: usize = 17;/'
    mut sync/session "час пакета 251" 's/pub const BATCH_MS: u64 = 250;/pub const BATCH_MS: u64 = 251;/'
    mut sync/session "час пакета строгий" 's/saturating_sub\(self\.inbound\.batch_since_ms\) >= BATCH_MS/saturating_sub(self.inbound.batch_since_ms) > BATCH_MS/'
    mut sync/session "Done не пише пакет" 's/(fn on_done.*?self\.push_relay_scan\(filter\);\n\s+\}\n)\s+self\.emit_batch\(\);\n/$1/s'
    mut sync/session "пізній bundle чекає після Done" 's/\n\s+\|\| self\.inbound\.peer_done\n\s+\|\| self\.stage == Stage::Flush//'
    mut sync/session "кінець не пише пакет" 's/self\.outbound\.sending = None;\n\s+self\.emit_batch\(\);\n\s+self\.stage = Stage::Flush;/self.outbound.sending = None;\n        self.stage = Stage::Flush;/'
    mut sync/session "кінець лишає читання" 's/self\.commands\.retain\(\|command\| \{.*?\}\);\n\s+self\.outbound\.sending = None;/self.outbound.sending = None;/s'
    mut sync/session "кінець не чекає запису" 's/self\.flush_started_ms = self\.clock_ms;\n\s+if self\.writes_pending == 0 \{/self.flush_started_ms = self.clock_ms;\n        if true {/'
    mut sync/session "кінець без межі часу" 's/if now_ms\.saturating_sub\(self\.flush_started_ms\) >= self\.class\.idle_timeout_ms\(\) \{/if false {/'
    mut sync/session "закриття не чекає квитанцій" 's/\n\s+&& self\.outbound\.in_flight\.is_empty\(\)//'
    mut sync/session "закриття не чекає записів" 's/&& self\.inbound\.peer_done\n\s+&& self\.writes_pending == 0/\&\& self.inbound.peer_done/'
    mut sync/session "закриття без Done співрозмовника" 's/self\.outbound\.done\n\s+&& self\.inbound\.peer_done/self.outbound.done/'
    mut sync/session "простій обриває передачу" 's/if part\.is_some\(\) \{\n\s+self\.last_activity_ms = self\.clock_ms;\n\s+\}//'
    mut sync/session "надсилання після Abort" 's/self\.abort_sent = true;//'
    mut sync/session "надсилання без лінка" 's/if !self\.link_alive \|\| self\.abort_sent \{/if self.abort_sent {/'
    mut sync/session "Abort не записує завершене" 's/\(_, Message::Abort \{ reason \}\) => self\.begin_flush\(Outcome::PeerAborted\(reason\)\),/(_, Message::Abort { reason }) => self.close(Outcome::PeerAborted(reason)),/'
    mut sync/session "варіанти без порушення" 's/self\.refuse\(transfer_id, DeclineReason::RateLimit\);\n\s+self\.add_violations\(1\);\n\s+return false;/self.refuse(transfer_id, DeclineReason::RateLimit);\n            return false;/'
    mut sync/session "немає місця під час запису є неправильним" 's/Accepted::NoRoom => self\.refuse\(transfer_id, DeclineReason::NoRoom\),/Accepted::NoRoom => self.refuse(transfer_id, DeclineReason::Invalid),/'
    mut sync/session "відхилений сховищем без відмови" 's/_ => self\.refuse\(transfer_id, DeclineReason::Invalid\),/_ => {}/'
    mut sync/session "читання під час закриття виконується" 's/if self\.stage == Stage::Flush\n\s+&& matches!\(/if false\n            \&\& matches!(/'
    mut sync/session "закрита сесія приймає відповіді" 's/if self\.stage == Stage::Closed \{\n\s+return Ok\(\(\)\);\n\s+\}\n(\s+\/\/ [^\n]*\n\s+if self\.stage == Stage::Flush)/$1/'
    mut sync/session "повідомлення після закриття обробляються" 's/for inbound in read\.messages \{\n\s+if matches!\(self\.stage, Stage::Closed \| Stage::Flush\) \{\n\s+return;\n\s+\}/for inbound in read.messages {/'
    mut sync/session "бан посеред квитанції не зупиняє список" 's/self\.add_violations\(1\);\n\s+if self\.stage != Stage::Exchange \{\n\s+return;\n\s+\}/self.add_violations(1);/'
    mut sync/session "збій KEM у PqResp приймається" 's/if self\.link\.finish_rekey\(ct\)\.is_ok\(\) \{/if self.link.finish_rekey(ct).is_ok() || true {/'
    mut sync/session "заголовок без квот" 's/if !self\.bundles\.admit_header\(commit, tag\) \{/if false {/'
    mut sync/session "підтвердження лічить варіанти" 's/let commit = \(!header\.is_ack\)\.then_some\(&header\.ack_commit\);/let commit = Some(\&header.ack_commit);/'
    mut sync/session "квота peer без порушення" 's/if reason == DeclineReason::PeerQuota \{\n\s+self\.add_violations\(1\);\n\s+\}//'
    mut sync/session "квота сховища без порушення" 's/self\.refuse\(transfer_id, DeclineReason::PeerQuota\);\n\s+self\.add_violations\(1\);/self.refuse(transfer_id, DeclineReason::PeerQuota);/'
    mut sync/session "відмова не зупиняє збирання" 's/fn refuse\(&mut self, transfer_id: u16, reason: DeclineReason\) \{\n\s+self\.inbound\.assembly\.decline\(transfer_id\);/fn refuse(\&mut self, transfer_id: u16, reason: DeclineReason) {/'
    mut sync/session "неправильний bundle без порушення" 's/self\.refuse\(transfer_id, DeclineReason::Invalid\);\n\s+self\.add_violations\(1\);\n\s+return;/self.refuse(transfer_id, DeclineReason::Invalid);\n            return;/'
    mut sync/session "незаписане без межі" 's/if self\.inbound\.unwritten >= MAX_UNWRITTEN \{/if false {/'
    mut sync/session "межа незаписаного вдвічі" 's/pub const MAX_UNWRITTEN: usize = 4 \* 1024 \* 1024;/pub const MAX_UNWRITTEN: usize = 8 * 1024 * 1024;/'
    mut sync/session "розмір без незаписаного" 's/\.saturating_add\(u32::try_from\(self\.inbound\.unwritten\)\.unwrap_or\(u32::MAX\)\)//'
    mut sync/session "незаписане не зменшується" 's/self\.inbound\.unwritten = self\.inbound\.unwritten\.saturating_sub\(len\);\n\s+match result/match result/'
    mut sync/session "Initiation без межі" 's/if mine && \(!first \|\| self\.bundles\.admit_initiation\(\)\) \{/if mine {/'
    mut sync/session "теги сесій не впізнаються" 's/\.any\(\|session\| session\.recv_tag_key\.dest_tag\(epoch\)\.as_bytes\(\) == tag\)/.any(|_| false)/'
    mut sync/session "теги першого контакту не впізнаються" 's/\.any\(\|key\| key\.dest_tag\(epoch\)\.as_bytes\(\) == tag\)/.any(|key| { let _ = key; false })/'
    mut sync/session "свої теги за send" 's/session\.recv_tag_key\.dest_tag\(epoch\)\.as_bytes\(\) == tag/session.send_tag_key.dest_tag(epoch).as_bytes() == tag/'
    mut sync/session "тег за часом зустрічі" 's/let local = self\.local\.as_ref\(\)\?;\n(\s+)let epoch = Epoch::from_unix\(created_at\);/let local = self.local.as_ref()?;\n$1let epoch = Epoch::from_unix(local.now);/'
    mut sync/session "перше повідомлення як звичайне" 's/let first = owner == Some\(TagOwner::FirstContact\);/let first = false;/'
    mut sync/transfer "зміщення created_at" 's/const CREATED_AT_AT: usize = 83;/const CREATED_AT_AT: usize = 84;/'
    mut sync/filter "вікно без минулого TTL" 's/\.saturating_sub\(RECOGNITION_TTL_DAYS \+ CLOCK_SKEW_DAYS\)/.saturating_sub(CLOCK_SKEW_DAYS)/'
    mut sync/filter "вікно без запасу назад" 's/\.saturating_sub\(RECOGNITION_TTL_DAYS \+ CLOCK_SKEW_DAYS\)/.saturating_sub(RECOGNITION_TTL_DAYS)/'
    mut sync/filter "ємність за п'ятьма тегами" 's/const CAPACITY_K2: usize = 93;/const CAPACITY_K2: usize = 226;/'
    mut sync/filter "фільтр за старим вікном" 's/\.flat_map\(\|key\| recognition_window\(key, now\)\)/.flat_map(|key| key.window(now))/'
    mut sync/reveal "розкриття за поточною добою" 's/for tag in recognition_window\(&session\.send_tag_key, now\) \{/for tag in [session.send_tag_key.dest_tag(now)] {/'
    mut sync/session "NotMine без квитанції" 's/(Reply::NotMine \{ transfer_id \} => \{.*?self\.inbound\.unwritten = self\.inbound\.unwritten\.saturating_sub\(len\);\n)\s+self\.send_received\(&\[transfer_id\]\);\n/$1/s'
    mut sync/session "збіг без власника зберігається" 's/if !mine && copies == 0 \{/if false {/'
    mut sync/session "будь-яке не своє відкидається" 's/if !mine && copies == 0 \{/if !mine {/'
    mut sync/session "хибний збіг без квитанції" 's/(if !mine && copies == 0 \{\n\s+self\.inbound\.unwritten = self\.inbound\.unwritten\.saturating_sub\(len\);\n)\s+self\.send_received\(&\[transfer_id\]\);\n/$1/'
    mut sync/session "збіг понад ліміт зберігається" 's/if mine \{\n(\s+)\/\/ Наш тег, але понад ліміт/if false {\n$1\/\/ Наш тег, але понад ліміт/'
    mut sync/session "перше понад ліміт з копіями зберігається як чуже" 's/if mine \{\n(\s+)\/\/ Наш тег, але понад ліміт/if mine \&\& copies == 0 {\n$1\/\/ Наш тег, але понад ліміт/'
    mut sync/session "16 KiB не лічаться" 's/self\.stats\.k16_started \+= 1;\n//'
    mut sync/session "квитанція 16 KiB не лічиться" 's/self\.stats\.k16_received \+= 1;\n//'
    mut sync/session "відмова 16 KiB не лічиться" 's/self\.stats\.k16_declined \+= 1;\n//'
    mut sync/session "лічиться не лише 16 KiB" 's/if bundle\.size_class\(\) == SizeClass::K16 \{/if bundle.size_class() != SizeClass::K1 {/'
    mut sync/session "підтвердження без межі" 's/if header\.is_ack && !self\.bundles\.admit_ack_bundle\(\) \{/if false {/'
    mut sync/session "перехід не лічиться" 's/bundle\.increment_hops\(\);//'
    mut sync/session "частина Low" 's/const LOW_CHUNK_LEN: usize = 4_088;/const LOW_CHUNK_LEN: usize = 4_087;/'
    mut sync/session "частина High" 's/Self::High => MAX_PLAINTEXT - CHUNK_HEADER_LEN,/Self::High => MAX_PLAINTEXT - CHUNK_HEADER_LEN - 1,/'
    mut sync/session "частка доказів удвічі" 's/const ACK_SHARE_DIVISOR: u64 = 20;/const ACK_SHARE_DIVISOR: u64 = 10;/'
    mut sync/session "частка High без межі" 's/if acks \* ACK_RATIO <= self\.stats\.transfer \+ acks \{/if true {/'
    mut sync/session "перші докази High чекають" 's/if !self\.outbound\.acks_started \{\n\s+return limit;\n\s+\}//'
    mut sync/session "частка від усього контакту" 's/u64::from\(contact_bytes\)\.saturating_sub\(self\.exchange_base\)/u64::from(contact_bytes)/'
    mut sync/session "залишок без отриманого" 's/self\.stats\.sent\(\) \+ self\.stats\.received/self.stats.sent()/'
    mut sync/session "докази не йдуть посеред" 's/let paced = self\.paced_proofs\(\);/let paced = 0;/'
    mut sync/session "решта доказів не йде" 's/if rest > 0 \{\n\s+self\.send_proofs\(rest\);\n\s+return;\n\s+\}//'
    mut sync/session "Done без сканування тегів" 's/\n\s+&& out\.tags_scanned//'
    mut sync/session "Done до чужого фільтра" 's/\n\s+&& \(self\.own_count_log2 == 0 \|\| out\.relay_scanned\)//'
    mut sync/session "Done до власного фільтра" 's/\n\s+&& out\.reconcile_settled//'
    mut sync/session "Done до оцінок" 's/\n\s+&& self\s*\.revealed\s*\.as_ref\(\)\s*\.is_none_or\(\|revealed\| revealed\.prophet_sent\)//'
    mut sync/session "Done двічі" 's/!out\.done\n\s+&& out\.proofs_loaded/out.proofs_loaded/'
    mut sync/session "звіряння раніше за докази" 's/if self\.outbound\.reading\.is_some\(\) \|\| !self\.outbound\.proofs_loaded \{/if self.outbound.reading.is_some() {/'
    mut sync/session "про великі не повідомляється" 's/if deferred > 0 \{\n\s+self\.events\s*\.push_back\(Event::LargeDeferred \{ count: deferred \}\);\n\s+\}//'
    mut sync/session "сканування без межі байтів" 's/LinkClass::Low \{ contact_bytes \} => u64::from\(contact_bytes\),\n\s+LinkClass::High => u64::MAX,/_ => u64::MAX,/'
    mut sync/session "контакт не передається у пакет" 's/let from_contact = self\.revealed\.is_some\(\);/let from_contact = false;/'
    mut sync/session "контакт не передається у сканування" 's/peer_is_contact: self\.revealed\.is_some\(\),/peer_is_contact: false,/'
    mut sync/session "лінк сесії не передається у сканування" 's/link: self\.class,/link: LinkClass::High,/'
    mut sync/session "сканування контакта не чекає оцінок" 's/\.is_some_and\(\|revealed\| !revealed\.prophet_received\)/.is_some_and(|_| false)/'
    mut sync/session "сканування чужого теж чекає" 's/\.is_some_and\(\|revealed\| !revealed\.prophet_received\)/.is_none_or(|revealed| !revealed.prophet_received)/'
    mut sync/session "сканування чекає вже отриманих оцінок" 's/\.is_some_and\(\|revealed\| !revealed\.prophet_received\)/.is_some_and(|_| true)/'
    mut sync/session "оцінки не відпускають сканування" 's/(Event::ProphetReceived\(estimates\)\);)\n\s+if let Some\(filter\) = self\.outbound\.relay_waiting\.take\(\) \{\n\s+self\.push_relay_scan\(filter\);\n\s+\}/$1/'
    mut sync/session "Done не відпускає сканування" 's/(сканування не чекає \(ADR-0051\)\.)\n\s+if let Some\(filter\) = self\.outbound\.relay_waiting\.take\(\) \{\n\s+self\.push_relay_scan\(filter\);\n\s+\}/$1/'
    mut sync/session "стан сесії завжди обмін" 's/pub const fn stage\(&self\) -> Stage \{\n\s+self\.stage/pub const fn stage(\&self) -> Stage {\n        Stage::Exchange/'
    mut sync/session "квота bundle чужого для контакту" 's/self\.bundles = BundleQuota::new\(node\.is_some\(\)\);/self.bundles = BundleQuota::new(false);/'

    # qrier-sync, зупинка 3: команди.
    mut sync/command "скан лишає старші" 's/newest\.pop_front\(\);\n(\s+\}\n\s+newest\.push_back)/newest.pop_back();\n$1/'
    mut sync/command "скан без межі" 's/if newest\.len\(\) == limit \{\n\s+newest\.pop_front\(\);\n\s+\}//'
    mut sync/command "скан від найстаріших" 's/newest\.into_iter\(\)\.rev\(\)/newest.into_iter()/'
    mut sync/command "відомий не відхиляється" 's/if store\.has_seen\(&id\)\? \{/if false {/'
    mut sync/command "квота peer не перевіряється" 's/\} else if store\.peer_has_room\(&peer, size\)\? \{/} else if true {/'
    mut sync/command "теги без фільтра" 's/if filter\.contains\(entry\.dest_tag\.as_bytes\(\)\) \{/if true {/'
    mut sync/command "теги без межі кількості" 's/if offers\.len\(\) == limit as usize \|\| bytes >= byte_budget \{/if bytes >= byte_budget {/'
    mut sync/command "теги без межі байтів" 's/if offers\.len\(\) == limit as usize \|\| bytes >= byte_budget \{/if offers.len() == limit as usize {/'
    mut sync/command "великий вичерпує бюджет сканування" 's/if entry\.size < LARGE_BUNDLE \{\n\s+bytes \+= u64::from\(entry\.size\);\n\s+\}/bytes += u64::from(entry.size);/'
    mut sync/command "клас 64 KiB витрачає бюджет сканування" 's/if entry\.size < LARGE_BUNDLE \{/if entry.size <= LARGE_BUNDLE {/'
    mut sync/command "збіг витрачає копії" 's/give: 0,\n(\s+)keep: None,/give: 0,\n$1keep: Some(1),/'
    mut sync/command "збіг передається як копія" 's/give: 0,\n(\s+)keep: None,/give: 1,\n$1keep: None,/'
    mut sync/command "клас контакту як решта" 's/RelayClass::Contact => OfferClass::Contact,/RelayClass::Contact => OfferClass::Rest,/'
    mut sync/command "політика не вирішує" 's/link: meeting\.link,\n\s+\}\) else \{\n\s+continue;\n\s+\};/link: meeting.link,\n        }).or(Some(crate::policy::RelayDecision { class: RelayClass::Rest, give: 1, keep: 1, order: 0 })) else {\n            continue;\n        };/'
    mut sync/command "остання копія власного йде" 's/decision\.give == 0 \|\| \(meta\.own && decision\.keep == 0\)/decision.give == 0/'
    mut sync/command "нуль копій передається" 's/decision\.give == 0 \|\| \(meta\.own/(meta.own/'
    mut sync/command "копії лишаються незмінними" 's/keep: Some\(decision\.keep\.min\(meta\.copies_left\)\),/keep: Some(meta.copies_left),/'
    mut sync/command "контакт не доходить до політики" 's/peer_is_contact: meeting\.peer_is_contact,/peer_is_contact: false,/'
    mut sync/command "віддає більше, ніж є" 's/give: decision\.give\.min\(meta\.copies_left\),/give: decision.give,/'
    mut sync/command "лишає більше, ніж є" 's/keep: Some\(decision\.keep\.min\(meta\.copies_left\)\),/keep: Some(decision.keep),/'
    mut sync/command "порядок не від політики" 's/order: decision\.order,/order: 0,/'
    mut sync/command "підказка не доходить до політики" 's/route_hint: meta\.route_hint,/route_hint: qrier_crypto::tags::RouteHint::from_bytes([0; 16]),/'
    mut sync/command "власність не доходить до політики" 's/own: meta\.own,/own: false,/'
    mut sync/command "лінк не доходить до політики" 's/link: meeting\.link,/link: LinkClass::High,/'
    mut sync/command "лінк із команди не передається" 's/peer_is_contact,\n\s+link,\n\s+\};/peer_is_contact,\n                link: LinkClass::High,\n            };\n            let _ = link;/'
    mut sync/command "пріоритет не від політики" 's/priority: policy\.priority_of\(&item\.bundle, item\.from_contact\),/priority: 3,/'
    mut sync/command "контакт не доходить до пріоритету" 's/policy\.priority_of\(&item\.bundle, item\.from_contact\)/policy.priority_of(\&item.bundle, false)/'
    mut sync/command "копії не записуються" 's/None => store\.set_copies_batch\(&items\)\?,/None => {}/'
    mut sync/command "пакет лише перший" 's/store\.accept_batch\(&incoming, now\)\?/store.accept_batch(\&incoming[..1], now)?/'
    mut sync/command "мітка peer не передається" 's/source,\n\s+\}\)/source: PeerLabel([0; 16]),\n                })/'

    # qrier-sync, зупинка 3: квоти й політика.
    mut sync/quota "варіанти чужого 3" 's/pub const STRANGER_VARIANTS: u32 = 2;/pub const STRANGER_VARIANTS: u32 = 3;/'
    mut sync/quota "варіанти контакту 9" 's/pub const CONTACT_VARIANTS: u32 = 8;/pub const CONTACT_VARIANTS: u32 = 9;/'
    mut sync/quota "тег чужого 51" 's/pub const STRANGER_TAG_BUNDLES: u32 = 50;/pub const STRANGER_TAG_BUNDLES: u32 = 51;/'
    mut sync/quota "тег контакту 501" 's/pub const CONTACT_TAG_BUNDLES: u32 = 500;/pub const CONTACT_TAG_BUNDLES: u32 = 501;/'
    mut sync/quota "Initiation 9" 's/pub const INITIATIONS: u32 = 8;/pub const INITIATIONS: u32 = 9;/'
    mut sync/quota "підтвердження контакту як чужого" 's/ack_bundle_limit: if contact \{\n\s+CONTACT_PROOFS/ack_bundle_limit: if contact {\n                STRANGER_PROOFS/'
    mut sync/quota "підтвердження межа включно" 's/self\.ack_bundles >= self\.ack_bundle_limit/self.ack_bundles > self.ack_bundle_limit/'
    mut sync/quota "межа варіантів включно" 's/if variants >= self\.variants_limit \|\| tags/if variants > self.variants_limit || tags/'
    mut sync/quota "межа тега включно" 's/\|\| tags >= self\.tag_limit \{/|| tags > self.tag_limit {/'
    mut sync/quota "контакт із межами чужого: варіанти" 's/variants_limit: if contact \{\n\s+CONTACT_VARIANTS/variants_limit: if contact {\n                STRANGER_VARIANTS/'
    mut sync/quota "контакт із межами чужого: тег" 's/tag_limit: if contact \{\n\s+CONTACT_TAG_BUNDLES/tag_limit: if contact {\n                STRANGER_TAG_BUNDLES/'
    mut sync/quota "відхилений лічиться" 's/if variants >= self\.variants_limit \|\| tags >= self\.tag_limit \{\n\s+return false;\n\s+\}\n\s+(if let Some\(commit\) = ack_commit \{\n\s+self\.variants\.insert\(\*commit, variants \+ 1\);\n\s+\})/$1\n        if variants >= self.variants_limit || tags >= self.tag_limit {\n            return false;\n        }/'
    mut sync/policy "розсів віддає все" 's/give: left \/ 2,/give: left,/'
    mut sync/policy "розсів лишає все" 's/keep: left - left \/ 2,/keep: left,/'
    mut sync/policy "остання копія кандидат" 's/\(left > 1\)/(left >= 1)/'
    mut sync/policy "пріоритет без заголовка" 's/bundle\.priority\(\)\.min\(MAX_PRIORITY\)/MAX_PRIORITY/'
    # ACK-статистика (ADR-0058).
    mut store/handoff "лічиться будь-який вид" 's/ WHERE id = \?1 AND kind = 0"/ WHERE id = ?1"/'
    mut store/handoff "повтор лічиться вдруге" 's/if inserted > 0 \{/if true {/'
    mut store/handoff "передача не лічиться" 's/bump\(conn, contact, "handed"\)\?;//'
    mut store/handoff "понад межу нічого не закривається" 's/close_oldest\(conn, None, open\.saturating_sub\(limits\.handoff_rows\)\)\?;/let _ = (open, limits);/'
    mut store/handoff "межа рядків на один менша" 's/open\.saturating_sub\(limits\.handoff_rows\)/open.saturating_sub(limits.handoff_rows - 1)/'
    mut store/handoff "закривається найновіше" 's/ORDER BY at, ack_commit, contact_node_id LIMIT/ORDER BY at DESC, ack_commit, contact_node_id LIMIT/'
    mut store/handoff "межа віку в очищенні строга" 's/FROM handoffs WHERE at <= \?1 \\/FROM handoffs WHERE at < ?1 \\/'
    mut store/handoff "закриття не лічиться" 's/bump\(conn, contact, "expired"\)\?;//'
    mut store/handoff "закритий запис лишається" 's/"DELETE FROM handoffs WHERE ack_commit = \?1 AND contact_node_id = \?2",\n\s+params!\[commit, contact\],/"DELETE FROM handoffs WHERE ack_commit = ?1 AND contact_node_id = ?2 AND 0",\n            params![commit, contact],/'
    mut store/handoff "запис живе на годину довше" 's/HANDOFF_RETENTION_SECONDS: u64 = PEER_RETENTION_SECONDS;/HANDOFF_RETENTION_SECONDS: u64 = PEER_RETENTION_SECONDS + 3_600;/'
    mut store/handoff "очищення не бачить залишку" 's/SELECT EXISTS \(SELECT 1 FROM handoffs WHERE at <= \?1\)/SELECT EXISTS (SELECT 1 FROM handoffs WHERE at < ?1)/'
    mut store/handoff "пізній ACK зараховується" 's/if \*at > limit \{\s*"confirmed"\s*\} else \{\s*"expired"\s*\}/"confirmed"/'
    mut store/handoff "межа пізнього ACK нестрога" 's/if \*at > limit \{/if *at >= limit {/'
    mut store/handoff "ACK лишає запис" 's/conn\.execute\(\s*"DELETE FROM handoffs WHERE ack_commit = \?1",\s*\[&commit\.as_bytes\(\)\[\.\.\]\],\s*\)\?;//'
    mut store/handoff "частка файлу 2 %" 's/HANDOFF_PERCENT: u64 = 1;/HANDOFF_PERCENT: u64 = 2;/'
    mut store/handoff "занижено місце на запис" 's/HANDOFF_ROW_BYTES: u64 = 200;/HANDOFF_ROW_BYTES: u64 = 50;/'
    mut store/handoff "лічильники переплутано" 's/handed: read\(handed\)\?,/handed: read(confirmed)?,/'
    mut store/ack "ACK не закриває передачу" 's/handoff::confirm_in\(conn, &commit, now\)\?;//'
    mut store/sweep "очищення не закриває передач" 's/left -= handoff::expire_in\(&tx, now, left\)\?;//'
    mut store/sweep "порція передач без бюджету" 's/handoff::expire_in\(&tx, now, left\)/handoff::expire_in(\&tx, now, i64::MAX)/'
    mut store/sweep "more не бачить передач" 's/\)\? \|\| handoff::any_expired\(&tx, now\)\?;/)?;/'
    mut store/relay "передача не записується" 's/handoff::record_in\(&tx, id, contact, at\)\?;/let _ = (contact, at);/'
    mut store/relay "запис після видалення копії" 's/if let Some\(\(contact, at\)\) = to \{\n\s+handoff::record_in\(&tx, id, contact, at\)\?;\n\s+\}\n(\s+if \*copies == 0 \{.*?\n\s+\}\n)/$1            if let Some((contact, at)) = to {\n                handoff::record_in(\&tx, id, contact, at)?;\n            }\n/s'
    mut store/relay "час запису не округлено" 's/let at = floor_hour\(to_i64\(now, "now"\)\?\);/let at = to_i64(now, "now")?;/'
    mut store/relay "передачі без межі рядків" 's/if to\.is_some\(\) \{\n\s+handoff::trim_in\(&tx, &limits\)\?;\n\s+\}/let _ = limits;/'
    mut sync/session "контакт не передається у запис копій" 's/to: self\.revealed\.as_ref\(\)\.map\(\|revealed\| revealed\.node\),/to: None,/'
    # Знахідка №9: окрема відмова за лімітом перших повідомлень і відсікання тега (ADR-0076).
    mut sync/session "ліміт перших повідомлень як ліміт частоти" 's/self\.refuse\(transfer_id, DeclineReason::InitiationLimit\);/self.refuse(transfer_id, DeclineReason::RateLimit);/'
    mut sync/session "тег не відсікається" 's/self\.outbound\.cut_tags\.insert\(tag\);/let _ = tag;/'
    mut sync/session "відсічений тег передається" 's/if self\.outbound\.cut_tags\.contains\(&tag\) \{/if false {/'
    mut sync/session "тег відсікається за будь-якою відмовою" 's/if reason == DeclineReason::InitiationLimit\n/if true\n/'
    mut sync/wire "причина 5 не розбирається" 's/            5 => Some\(Self::InitiationLimit\),\n//'
    mut sync/command "передача контакту не пише статистику" 's/Some\(contact\) => store\.hand_over_batch\(&items, &contact, now\)\?,/Some(_) => store.set_copies_batch(\&items)?,/'
    # qrier-router: параметри.
    mut router/params "L direct 9" 's/Kind::Direct \| Kind::Ack => Some\(8\)/Kind::Direct | Kind::Ack => Some(9)/'
    mut router/params "L ACK окремо" 's/Kind::Direct \| Kind::Ack => Some\(8\),/Kind::Direct => Some(8),\n        Kind::Ack => Some(4),/'
    mut router/params "L групи 15" 's/Kind::Group => Some\(16\)/Kind::Group => Some(15)/'
    mut router/params "канал дістає копії" 's/Kind::Channel \| Kind::PreKeyBundle \| Kind::Control => None/Kind::Channel => Some(16),\n        Kind::PreKeyBundle | Kind::Control => None/'
    mut router/params "TTL direct 6 діб" 's/Kind::Direct \| Kind::Group => Some\(7 \* DAY\)/Kind::Direct | Kind::Group => Some(6 * DAY)/'
    mut router/params "TTL групи окремо" 's/Kind::Direct \| Kind::Group => Some\(7 \* DAY\),/Kind::Direct => Some(7 * DAY),\n        Kind::Group => Some(3 * DAY),/'
    mut router/params "TTL каналу 7 діб" 's/Kind::Channel => Some\(3 \* DAY\)/Kind::Channel => Some(7 * DAY)/'
    mut router/params "TTL ACK 3 доби" 's/Kind::Ack => Some\(2 \* DAY\)/Kind::Ack => Some(3 * DAY)/'
    mut router/params "TTL картки вигадано" 's/Kind::PreKeyBundle \| Kind::Control => None,\n    \}\n\}\n\n#\[cfg/Kind::PreKeyBundle | Kind::Control => Some(DAY),\n    }\n}\n\n#[cfg/'
    # qrier-router: PRoPHET.
    mut router/prophet "P_encounter 0,6" 's/p_encounter: 0\.5,/p_encounter: 0.6,/'
    mut router/prophet "delta 0,02" 's/delta: 0\.01,/delta: 0.02,/'
    mut router/prophet "beta 0,25" 's/beta: 0\.9,/beta: 0.25,/'
    mut router/prophet "проміжок 15 хв" 's/min_interval: 3_600,/min_interval: 900,/'
    mut router/prophet "оновлення без межі частоти" 's/if since_last\.is_some_and\(\|seconds\| seconds < params\.min_interval\) \{\n\s+return old;\n\s+\}//'
    mut router/prophet "межа частоти нестрога" 's/seconds < params\.min_interval/seconds <= params.min_interval/'
    mut router/prophet "рівняння 1 без delta" 's/\(1\.0 - params\.delta - old\)/(1.0 - old)/'
    mut router/prophet "рівняння 1 без P_encounter" 's/\(1\.0 - params\.delta - old\) \* params\.p_encounter/(1.0 - params.delta - old)/'
    mut router/prophet "транзитивність зменшує" 's/old\.unwrap_or\(0\.0\)\.max\(/old.unwrap_or(0.0).min(/'
    mut router/prophet "транзитивність без beta" 's/p_peer \* p_peer_dest \* params\.beta/p_peer * p_peer_dest/'
    mut router/prophet "транзитивність без оцінки співрозмовника" 's/p_peer \* p_peer_dest \* params\.beta/p_peer_dest * params.beta/'
    mut router/prophet "чужа оцінка понад 1" 's/\(0\.0\.\.=1\.0\)\.contains\(&p\)/(0.0..=2.0).contains(\&p)/'
    mut router/prophet "чужа оцінка 1 відкидається" 's/\(0\.0\.\.=1\.0\)\.contains\(&p\)/(0.0..1.0).contains(\&p)/'
    mut router/prophet "чужа оцінка нижче нуля" 's/\(0\.0\.\.=1\.0\)\.contains\(&p\)/(-1.0..=1.0).contains(\&p)/'
    mut router/prophet "NaN приймається" 's/\(0\.0\.\.=1\.0\)\.contains\(&p\)/(!(p < 0.0 || p > 1.0))/'
    # qrier-router: підказки.
    mut router/hints "підказка не за часом створення" 's/let epoch = Epoch::from_unix\(created_at\);/let epoch = Epoch::from_unix(0);/'
    mut router/hints "будь-яка підказка веде до контакта" 's/\.find\(\|\(_, key\)\| key\.route_hint\(epoch\)\.as_bytes\(\) == hint\.as_bytes\(\)\)/.find(|_| true)/'
    # qrier-router: порядок.
    mut router/order "вузький лінк без класу" 's/LinkClass::Low \{ \.\. \} => u64::from\(size_rank\(size\)\),/LinkClass::Low { .. } => 0,/'
    mut router/order "широкий лінк за класом" 's/LinkClass::High => 0,/LinkClass::High => u64::from(size_rank(size)),/'
    mut router/order "більший залишок раніше" 's/let left = end\.saturating_sub\(now\) \/ HOUR;/let left = TTL_MASK.saturating_sub(end.saturating_sub(now) \/ HOUR);/'
    mut router/order "залишок без межі поля" 's/let ttl = left\.min\(TTL_MASK\);/let ttl = left;/'
    mut router/order "залишок не за годинами" 's/const HOUR: u64 = 3_600;/const HOUR: u64 = 7_200;/'
    mut router/order "залишок від нуля" 's/let end = created_at\.saturating_add\(u64::from\(MAX_TTL_SECONDS\)\);/let end = created_at;/'
    mut router/order "клас зливається із залишком" 's/rank << TTL_BITS \| ttl/rank | ttl/'
    mut router/order "межа 1 KiB" 's/if size <= 1_024 \{/if size < 1_024 {/'
    mut router/order "межа 4 KiB" 's/size <= 4_096/size < 4_096/'
    mut router/order "межа 16 KiB" 's/size <= 16_384/size < 16_384/'
    # qrier-router: лінк.
    mut router/link "широкий не найкращий" 's/LinkClass::High => \(1, u32::MAX\)/LinkClass::High => (0, u32::MAX)/'
    mut router/link "вузький на рівні широкого" 's/LinkClass::Low \{ contact_bytes \} => \(0, contact_bytes\)/LinkClass::Low { contact_bytes } => (1, contact_bytes)/'
    mut router/link "бюджет не важить" 's/\(class, budget, mtu\)/{ let _ = budget; (class, 0, mtu) }/'
    mut router/link "mtu не важить" 's/\(class, budget, mtu\)/{ let _ = mtu; (class, budget, 0) }/'
    mut router/link "потік гірший за кадри" 's/Framing::Stream => u32::MAX,/Framing::Stream => 0,/'
    mut router/link "за рівності останній" 's/rank\(caps\) > rank\(&links\[current\]\)/rank(caps) >= rank(\&links[current])/'
    mut router/link "найгірший" 's/rank\(caps\) > rank\(&links\[current\]\)/rank(caps) < rank(\&links[current])/'
    # qrier-router: очищення.
    mut router/gc "очищення під час зустрічі" 's/if !in_meeting && now/if now/'
    mut router/gc "межа проміжку строга" 's/>= params\.interval/> params.interval/'
    mut router/gc "годинник назад очищає" 's/now\.saturating_sub\(last_sweep\) >=/now.wrapping_sub(last_sweep) >=/'
    mut router/gc "інший бюджет" 's/Some\(params\.budget\)/Some(params.budget + 1)/'
    mut router/gc "типовий проміжок" 's/interval: 3_600,/interval: 7_200,/'
    mut router/gc "типовий бюджет" 's/budget: 256,/budget: 16,/'
    # qrier-router: ACK-статистика.
    mut router/suspicion "судить надто рано" 's/settled >= rule\.min_settled/settled > rule.min_settled/'
    mut router/suspicion "судить без закритих" 's/settled >= rule\.min_settled\s*&& //'
    mut router/suspicion "межа частки нестрога" 's/saturating_mul\(100\) < settled/saturating_mul(100) <= settled/'
    mut router/suspicion "підтверджені не лічаться закритими" 's/stats\.confirmed\.saturating_add\(stats\.expired\)/stats.expired/'
    mut router/suspicion "відкриті лічаться закритими" 's/stats\.confirmed\.saturating_add\(stats\.expired\)/stats.handed/'
    mut router/suspicion "переповнення суми" 's/stats\.confirmed\.saturating_add\(stats\.expired\)/stats.confirmed.wrapping_add(stats.expired)/'
    mut router/suspicion "переповнення частки" 's/saturating_mul\(100\)/wrapping_mul(100)/'
    mut router/suspicion "типова кількість" 's/min_settled: 20,\n\s+min_percent: 10,\n\s+\}\n\s+\}\n\}\n\n\/\/\/ Чи контакт/min_settled: 40,\n            min_percent: 10,\n        }\n    }\n}\n\n\/\/\/ Чи контакт/'
    mut router/suspicion "типова частка" 's/min_settled: 20,\n\s+min_percent: 10,\n\s+\}\n\s+\}\n\}\n\n\/\/\/ Чи контакт/min_settled: 20,\n            min_percent: 50,\n        }\n    }\n}\n\n\/\/\/ Чи контакт/'
    # qrier-router: рішення.
    mut router/decide "спрей віддає більшість" 's/let give = left \/ 2;/let give = left.div_ceil(2);/'
    mut router/decide "спрей лишає все" 's/\(give, left - give\)/(give, left)/'
    mut router/decide "остання копія як спрей" 's/if left > 1 \{/if left >= 1 {/'
    mut router/decide "дві копії як остання" 's/if left > 1 \{/if left > 2 {/'
    mut router/decide "усе в класі контакта" 's/let class = if destination\.is_some\(\) \{/let class = if true {/'
    mut router/decide "усе в решті" 's/let class = if destination\.is_some\(\) \{/let class = if false {/'
    mut router/decide "порядок ігнорує лінк" 's/candidate\.link,\n\s+self\.now,/qrier_sync::LinkClass::High,\n            self.now,/'
    mut router/decide "порядок ігнорує розмір" 's/candidate\.size,\n\s+candidate\.created_at,/1_024,\n            candidate.created_at,/'
    mut router/decide "порядок ігнорує вік" 's/candidate\.created_at,\n\s+candidate\.link,/self.now,\n            candidate.link,/'
    mut router/decide "спрей без порядку" 's/give,\n\s+keep,\n\s+order,/give,\n                keep,\n                order: 0,/'
    mut router/decide "остання копія без порядку" 's/give: 1,\n(\s+)keep,\n(\s+)order,/give: 1,\n$1keep,\n$2order: 0,/'
    mut router/decide "порожній запас іде" 's/\(left == 1 && \(!candidate/((!candidate/'
    mut router/decide "власна остання йде" 's/left == 1 && \(!candidate\.own \|\| keep > 0\)/left == 1/'
    mut router/decide "остання копія чужому" 's/candidate\.peer_is_contact\s*&& !self\.peer_suspect/!self.peer_suspect/'
    mut router/decide "підозра не важить" 's/&& !self\.peer_suspect//'
    mut router/decide "однакова оцінка йде" 's/\.is_some_and\(\|peer\| peer > self/.is_some_and(|peer| peer >= self/'
    mut router/decide "без оцінки співрозмовника йде" 's/\.is_some_and\(\|peer\| peer > self/.is_none_or(|peer| peer > self/'
    mut router/decide "своя відсутня оцінка найвища" 's/self\.own\.get\(destination\)\.unwrap_or\(0\.0\)/self.own.get(destination).unwrap_or(1.0)/'
    mut router/decide "остання копія лишається" 's/            _ => 0,\n/            _ => 1,\n/'
    mut router/decide "лише адресат віддає" 's/Strategy::AddresseeOnly => return None,/Strategy::AddresseeOnly => {}/'
    mut router/decide "epidemic лишає не все" 's/give: 1,\n(\s+)keep: left,/give: 1,\n$1keep: left - 1,/'
    mut router/decide "epidemic як spray" 's/Strategy::Epidemic => \{/Strategy::Epidemic if false => {/; s/Strategy::SprayProphet \| Strategy::SprayWait \| Strategy::SprayProphetKeep => \{\}/_ => {}/'
    mut router/decide "spray-wait віддає останню" 's/Strategy::SprayWait => return None,/Strategy::SprayWait => 0,/'
    mut router/decide "залишок не лишається" 's/Strategy::SprayProphetKeep => 1,/Strategy::SprayProphetKeep => 0,/'
    mut router/decide "залишок без власних" 's/\(!candidate\.own \|\| keep > 0\)/!candidate.own/'
    mut router/decide "типова стратегія інша" 's/strategy: Strategy::SprayProphet,\n/strategy: Strategy::SprayWait,\n/'
    mut router/decide "стратегія не застосовується" 's/self\.strategy = strategy;/let _ = strategy;/'
    mut router/decide "хибна оцінка приймається" 's/filter_map\(\|\(node, p\)\| Some\(\(\*node, peer_estimate\(\*p\)\?\)\)\)/map(|(node, p)| (*node, f64::from(*p)))/'
    mut router/decide "оновлена своя оцінка губиться" 's/self\.own = own;/let _ = own;/'
    mut router/decide "статистика не читається" 's/self\.peer_suspect = rule\.is_some_and\(\|rule\| is_suspect\(stats, rule\)\);/let _ = (stats, rule);/'
    mut router/decide "вимкнене правило все одно діє" 's/rule\.is_some_and\(\|rule\| is_suspect\(stats, rule\)\)/rule.is_none_or(|rule| is_suspect(stats, rule))/'
    mut router/decide "пріоритет службових" 's/Kind::Ack \| Kind::Control \| Kind::PreKeyBundle => 0,/Kind::Ack | Kind::Control | Kind::PreKeyBundle => 1,/'
    mut router/decide "direct контакта як група" 's/Kind::Direct if related => 1,/Kind::Direct if related => 2,/'
    mut router/decide "група контакта як direct" 's/Kind::Group if related => 2,/Kind::Group if related => 1,/'
    mut router/decide "direct завжди контактний" 's/Kind::Direct if related => 1,/Kind::Direct => 1,/'
    mut router/decide "група завжди контактна" 's/Kind::Group if related => 2,/Kind::Group => 2,/'
    mut router/decide "канал не найнижчий" 's/Kind::Direct \| Kind::Group \| Kind::Channel => MAX_PRIORITY,/Kind::Direct | Kind::Group => MAX_PRIORITY,\n            Kind::Channel => 2,/'
    mut router/decide "співрозмовник-контакт не важить" 's/let related = from_contact\n\s+\|\| self/let related = self/'
    mut router/decide "підказка не важить" 's/let related = from_contact\n\s+\|\| self\n\s+\.hints\n\s+\.contact_of\(&bundle\.route_hint\(\), bundle\.created_at\(\)\)\n\s+\.is_some\(\);/let related = from_contact;/'
    mut router/decide "підказка без часу створення" 's/\.contact_of\(&bundle\.route_hint\(\), bundle\.created_at\(\)\)/.contact_of(\&bundle.route_hint(), 0)/'
    mut router/decide "заголовок піднімає пріоритет" 's/local\.max\(bundle\.priority\(\)\.min\(MAX_PRIORITY\)\)/local.min(bundle.priority().min(MAX_PRIORITY))/'
    mut router/decide "заголовок не важить" 's/local\.max\(bundle\.priority\(\)\.min\(MAX_PRIORITY\)\)/local/'
    # qrier-cli: параметри прогону доходять до bundle.
    mut core/node "L власних не з параметра" 's/copies: self\.params\.direct_copies,/copies: 8,/'
    mut core/node "TTL власних не з параметра" 's/ttl: self\.params\.direct_ttl,/ttl: 604_800,/'
    mut core/node "L ACK не з параметра" 's/ack_copies: self\.params\.ack_copies,/ack_copies: 8,/'
    mut core/node "TTL ACK не з параметра" 's/ack_ttl: self\.params\.ack_ttl,/ack_ttl: 172_800,/'
    mut core/node "γ зустрічі типове" 's/let old = self\.store\.prophet\(node, self\.params\.gamma, now\)\?;\n(\s+)let p = on_encounter/let old = self.store.prophet(node, PROPHET_GAMMA_PER_HOUR, now)?;\n$1let p = on_encounter/'
    mut core/node "γ обміну типове" 's/\.prophet_shared\(common, self\.params\.gamma, meeting\.now\)/.prophet_shared(common, PROPHET_GAMMA_PER_HOUR, meeting.now)/'
    # qrier-cli: надсилання.
    mut core/node "сесія без відповіді обирається" 's/\.find\(\|\(_, session\)\| !session\.awaiting_reply\(\)\)/.find(|(_, session)| session.awaiting_reply())/'
    mut core/node "старіша сесія" 's/\.iter\(\)\n\s+\.rev\(\)\n(\s+)\.find/.iter()\n$1.find/'
    mut core/node "тег першого контакту завжди" 's/let dest_tag = if session\.awaiting_reply\(\) \{/let dest_tag = if true {/'
    mut core/node "тег сесії завжди" 's/let dest_tag = if session\.awaiting_reply\(\) \{/let dest_tag = if false {/'
    mut core/node "без підказки" 's/route_hint: spec\.contact_key\.map\(\|keys\| keys\.route\.route_hint\(epoch\)\),/route_hint: None,/'
    mut core/node "пріоритет заголовка найнижчий" 's/priority: 0,\n(\s+)size_class: class,/priority: 3,\n$1size_class: class,/'
    mut core/node "лише найбільший клас" 's/for class in \[SizeClass::K1, SizeClass::K4, SizeClass::K16, SizeClass::K64\]/for class in [SizeClass::K64]/'
    mut core/node "прострочена картка дає ключ" 's/if let Ok\(verified\) = card\.verify\(now\)/if let Ok(verified) = card.clone().verify(0)/'
    mut core/node "підказки не оновлюються щодня" 's/if self\.hints_epoch == Some\(epoch\) \{/if self.hints_epoch.is_some() {/'
    mut core/node "add_contact не скидає підказки" 's/self\.store\.add_contact\(card, now\)\?;\n\s+self\.hints_epoch = None;\n/self.store.add_contact(card, now)?;\n/'
    # qrier-cli: доставка.
    mut core/node "ACK у напрямку себе" 's/session\.send_tag_key\(\)\.dest_tag\(Epoch::from_unix\(spec\.now\)\)/session.recv_tag_key().dest_tag(Epoch::from_unix(spec.now))/'
    mut core/node "lamport з тексту ігнорується" 's/Ok\(Delivered \{\n(\s+)lamport,/Ok(Delivered {\n$1lamport: 1,/'
    mut core/node "sent_at з тексту ігнорується" 's/lamport,\n(\s+)sent_at,\n(\s+)body: Zeroizing/lamport,\n$1sent_at: 0,\n$2body: Zeroizing/'
    mut core/node "форма тексту не перевіряється" 's/message::decode\(inner\)\.ok_or\(NodeError::Malformed\)\?/message::decode(inner).unwrap_or((1, 0, b""))/'
    mut core/node "невідомий текст валить зустріч" 's/\| NodeError::Malformed\n(\s+)\| NodeError::Store\(/| NodeError::Store(/'
    mut core/node "тег сесії навпаки" 's/if session\.recv_tag_key\(\)\.dest_tag\(epoch\) != tag \{/if session.recv_tag_key().dest_tag(epoch) == tag {/'
    mut core/node "тег першого контакту навпаки" 's/\.find\(\|\(_, key\)\| key\.dest_tag\(epoch\) == tag\)/.find(|(_, key)| key.dest_tag(epoch) != tag)/'
    mut core/node "тег за часом зустрічі" 's/let epoch = Epoch::from_unix\(bundle\.created_at\(\)\);/let epoch = Epoch::from_unix(now);/'
    mut core/node "мітка з ключа лінка" 's/PeerLabel\(self\.ephemeral\)/{ let mut label = [0u8; 16]; label.copy_from_slice(\&self.link_key.public()[..16]); PeerLabel(label) }/'
    mut core/node "мітка без ротації" 's/self\.ephemeral = random_label\(rng\);\n//'
    mut core/node "доставлене не в звіті" 's/meeting\.report\.received\.push\(Received \{/drop(Received {/'
    # qrier-cli: зустріч.
    mut core/node "межа бану нестрога" 's/config\.now < \*until/config.now <= *until/'
    mut core/node "бан миттєвий" 's/meeting\.now\.saturating_add\(BAN_SECONDS\)/meeting.now/'
    mut core/node "бан не перевіряється" 's/if self\n(\s+)\.banned_until/if false \&\& self\n$1.banned_until/'
    mut core/node "зустрічі одночасно" 's/if self\.in_meeting \{/if false {/'
    mut core/node "зустріч не завершується" 's/self\.in_meeting = false;\n//'
    mut core/node "зустріч не позначається" 's/self\.in_meeting = true;\n//'
    mut core/node "межа ротації строга" 's/>= LINK_ROTATION_SECONDS/> LINK_ROTATION_SECONDS/'
    mut core/node "ротація без нового ключа" 's/\*self\.link_key = LinkKey::generate\(rng\);\n//'
    mut core/node "залишок очищення чекає проміжку" 's/if !result\.more \{/if true {/'
    mut core/node "очищення під час зустрічі" 's/gc_due\(self\.last_sweep, now, self\.in_meeting,/gc_due(self.last_sweep, now, false,/'
    mut core/node "очищення наприкінці зустрічі пропущено" 's/report\.own_expired = self\.maintain\(now\)\?;/report.own_expired = Vec::new();/'
    mut core/node "байти зустрічі не в звіті" 's/report\.stats = \*session\.stats\(\);\n//'
    mut core/node "доказ ACK не в звіті" 's/meeting\.report\.own_acked\.extend\(own_acked\);/let _ = own_acked;/'
    mut core/node "ACK адресата як повідомлення" 's/if bundle\.kind\(\) == Kind::Ack \{\n(\s+)return match self\.store\.accept_own_ack/if false {\n$1return match self.store.accept_own_ack/'
    mut core/node "доказ ACK-bundle не в звіті" 's/meeting\.report\.own_acked\.extend\(result\.own_acked\);/let _ = result.own_acked;/'
    mut core/node "видалене ACK-bundle не в звіті" 's/meeting\.report\.removed_by_acks \+= result\.removed;\n//'
    mut core/node "стратегія вузла не діє" 's/\n\s+\.with_strategy\(self\.params\.strategy\)//'
    mut core/node "типова стратегія вузла інша" 's/strategy: Strategy::SprayProphet,/strategy: Strategy::SprayWait,/'
    mut core/node "великі не лічаться" 's/=> meeting\.report\.large_deferred \+= count,/=> { let _ = count; }/'
    mut core/node "кінець сесії не в звіті" 's/Event::Closed\(outcome\) => meeting\.report\.outcome = Some\(outcome\),/Event::Closed(_) => {}/'
    mut core/node "співрозмовник не в звіті" 's/meeting\.report\.peer = Some\(node\);\n//'
    # qrier-cli: PRoPHET і статистика.
    mut core/node "межа оновлення за зустріччю строга" 's/seconds >= self\.params\.prophet\.min_interval/seconds > self.params.prophet.min_interval/'
    mut core/node "оцінка за зустріччю не пишеться" 's/(let p = on_encounter\(old, since_last, &self\.params\.prophet\);\n)\s+self\.store\.set_prophet\(node, p, now\)\?;\n/$1/'
    mut core/node "час зустрічі не запам'ятовується" 's/self\.encounters\.insert\(\*node\.as_bytes\(\), now\);\n//'
    mut core/node "статистика контакта не діє" 's/\.set_peer_stats\(&stats, self\.params\.suspicion\.as_ref\(\)\)/.set_peer_stats(\&stats, None)/'
    mut core/node "транзитивне не пишеться" 's/if p > old\.unwrap_or\(0\.0\) \{/if false {/'
    mut core/node "транзитивне від одиниці" 's/on_transitive\(old, p_peer, p_peer_dest/on_transitive(old, 1.0, p_peer_dest/'
    mut core/node "оцінки співрозмовника не діють" 's/meeting\.policy\.set_peer_estimates\(estimates\);\n//'
    mut core/node "власні оцінки не оновлюються" 's/meeting\n\s+\.policy\n\s+\.set_own_estimates\(self\.own_estimates\(now\)/drop(\&meeting.policy);\n        drop(self.own_estimates(now)/'
    mut core/node "підказки порожні" 's/MeetingPolicy::new\(self\.hints\.clone\(\), /MeetingPolicy::new(Hints::default(), /'
    # qrier-cli: текст повідомлення.
    mut core/message "поля тексту переставлено" 's/u64::from_le_bytes\(\*lamport\),\n(\s+)u64::from_le_bytes\(\*sent_at\),/u64::from_le_bytes(*sent_at),\n$1u64::from_le_bytes(*lamport),/'
    mut core/message "lamport у BE" 's/out\.extend_from_slice\(&lamport\.to_le_bytes\(\)\);/out.extend_from_slice(\&lamport.to_be_bytes());/'
    mut core/message "заголовок 8 байтів" 's/let \(sent_at, body\) = rest\.split_first_chunk::<8>\(\)\?;/let (sent_at, body) = (\&[0u8; 8], rest);/'
    mut core/message "версія не перевіряється" 's/if \*version != VERSION \|\| \*kind != KIND_TEXT \{/if *kind != KIND_TEXT {/'
    mut core/message "вид не перевіряється" 's/if \*version != VERSION \|\| \*kind != KIND_TEXT \{/if *version != VERSION {/'
    mut core/message "версія не пишеться" 's/    out\.push\(VERSION\);\n//'
    # qrier-cli: цикл потоку.
    mut core/pipe "кінець потоку не втрата" 's/Io::Closed\n(\s+)\} else \{\n(\s+)Io::Read\(filled\)/Io::Tick\n$1} else {\n$2Io::Read(filled)/'
    mut core/pipe "помилка запису ігнорується" 's/Poll::Ready\(Ok\(0\) \| Err\(_\)\) => return Poll::Ready\(Io::Closed\),/Poll::Ready(Ok(0) | Err(_)) => {}/'
    mut core/pipe "без ходу часу" 's/next_tick = Instant::now\(\) \+ TICK;\n\s+meeting\.on_tick\(elapsed_ms\(started\), rng\)\?;/next_tick = Instant::now() + TICK;/'
    mut core/pipe "закрита сесія чекає потоку без кінця" 's/if at\.elapsed\(\) >= CLOSE_GRACE \{/if false {/'
    mut core/pipe "лінк зник без сесії" 's/meeting\.on_link_lost\(rng\)\?;\n//'
    mut core/pipe "недописаний запис" 's/Io::Wrote\(written\) => offset \+= written,/Io::Wrote(_) => offset = pending.len(),/'
    # qrier-cli: команди.
    mut cli/app "короткий PIN дозволено" 's/if pin\.chars\(\)\.count\(\) < MIN_PIN_LEN \{/if false {/'
    mut cli/app "межа PIN нестрога" 's/if pin\.chars\(\)\.count\(\) < MIN_PIN_LEN \{/if pin.chars().count() <= MIN_PIN_LEN {/'
    mut cli/app "попередження про файл секретів не друкується" 's/        writeln!\(out, "\{INSECURE_WARNING\}"\)\?;\n//'
    mut cli/app "файл секретів без прапорця" 's/    if options\.insecure \{/    if true {/'
    mut cli/app "підказка PIN не друкується" 's/            write!\(prompt, "\{label\}"\)\?;\n//'
    mut cli/app "підказка PIN у вивід команди" 's/            write!\(prompt, "\{label\}"\)\?;/            write!(self.out, "{label}")?;/'
    mut cli/app "строк картки сталий" 's/let expires_at = env\.now \+ options\.days \* SECONDS_PER_DAY;/let expires_at = env.now + 365 * SECONDS_PER_DAY;/'
    mut cli/app "картка перезаписується" 's/\.write\(true\)\n(\s+)\.create_new\(true\)\n(\s+)\.open\(path\)\?;/.write(true)\n$1.create(true)\n$2.truncate(true)\n$2.open(path)?;/'
    mut cli/app "коротка форма завжди" 's/let form = if options\.short \{/let form = if true {/'
    mut cli/app "вхідні не показуються" 's/for entry in entries \{/for entry in entries.into_iter().take(0) {/'
    mut cli/app "шістнадцяткові без нуля попереду" 's/write!\(out, "\{byte:02x\}"\)/write!(out, "{byte:x}")/'
    mut cli/app "цифри node_id переставлено" 's/\(high \* 16 \+ low\) as u8/(low * 16 + high) as u8/'

    # qrier-keystore: запасний файл секретів (ADR-0072; перенесено з cli/app).
    mut keystore/lib "секрети перезаписуються" 's/options\.write\(true\)\.create_new\(true\);/options.write(true).create(true).truncate(true);/'
    mut keystore/lib "секрети доступні всім" 's/options\.mode\(0o600\);/options.mode(0o644);/'
    mut keystore/lib "pepper з другої половини" 's/self\.bytes\[\.\.32\]\.try_into\(\)/self.bytes[32..].try_into()/'
    mut keystore/lib "знищені секрети лишаються у файлі" 's/    fs::remove_file\(path\)\?;\n    Ok\(\(\)\)/    Ok(())/'
    # Linux: Secret Service поверх zbus (ADR-0072, рішення власника 2026-11-10).
    mut keystore/secret_service "сеанс не plain" 's/\.open_session\("plain", /.open_session("dh-ietf1024-sha256-aes128-cbc-pkcs7", /'
    mut keystore/secret_service "замкнені не відмикаються" 's/    if !locked\.is_empty\(\) \{/    if false {/'
    mut keystore/secret_service "відхилений запит прийнято" 's/    if \*args\.dismissed\(\) \{/    if false {/'
    mut keystore/secret_service "запит не виконується" 's/    if prompt\.as_str\(\) == NONE \{/    if true {/'
    mut keystore/secret_service "наявні секрети перезаписуються" 's/    if !items\(connection, &service, id\)\.await\?\.is_empty\(\) \{/    if false {/'
    mut keystore/secret_service "замкнена колекція не відмикається" 's/    if collection\.locked\(\)\.await\.map_err\(bus\)\? \{/    if false {/'
    mut keystore/secret_service "профіль не в атрибутах" 's/HashMap::from\(\[\("application", "qrier"\), \(ATTRIBUTE, id\)\]\)/HashMap::from([("application", "qrier")])/'
    mut keystore/secret_service "знищення не видаляє" 's/        let prompt = item\(connection, &path\)\.await\?\.delete\(\)\.await\.map_err\(bus\)\?;\n        complete\(connection, &prompt\)\.await\?;/        let _ = path;/'

    # qrier-core: файл картки (ADR-0073).
    mut core/card "магія не перевіряється" 's/    if magic != MAGIC \{\n        return Err\(CardFileError::NotACard\);\n    \}\n//'
    mut core/card "версія файла не перевіряється" 's/    if version != VERSION \{\n        return Err\(CardFileError::Version\(version\)\);\n    \}\n//'
    mut core/card "зайві байти приймаються" 's/if len > MAX_CARD_LEN \|\| len != body\.len\(\) \{/if len > MAX_CARD_LEN || len > body.len() {/'
    mut core/card "межа довжини не діє" 's/if len > MAX_CARD_LEN \|\| len != body\.len\(\) \{/if len != body.len() {/'
    mut core/card "версія файла не пишеться" 's/    out\.push\(VERSION\);\n/    out.push(0);\n/'
    # Відбиток node_id із шести слів BIP-39 (ADR-0075).
    mut core/fingerprint "біти з молодшого кінця" 's/let set = bits\[at \/ 8\] >> \(7 - at % 8\) & 1;/let set = bits[at \/ 8] >> (at % 8) \& 1;/'
    mut core/fingerprint "слово з 10 бітів" 's/for bit in 0\.\.BITS_PER_WORD as usize \{\n(\s+let at)/for bit in 0..BITS_PER_WORD as usize - 1 {\n$1/'
    mut core/fingerprint "скорочення з трьох літер" 's/lower\.len\(\) >= 4/lower.len() >= 3/'
    mut core/fingerprint "регістр важить" 's/let lower = text\.to_ascii_lowercase\(\);/let lower = text.to_owned();/'
    mut core/fingerprint "кількість слів не перевіряється" 's/if words\.len\(\) != WORDS \{/if false {/'
    mut core/fingerprint "памʼять останнього не зважає на node_id" 's/&& last == \*node\n(\s+\{\n\s+return Ok\(fingerprint\);)/\&\& true\n$1/'
    mut core/fingerprint "новіший запит не скасовує очікування" 's/if \*WANTED\.lock\(\)\.unwrap_or_else\(PoisonError::into_inner\) != Some\(\*node\) \{/if false {/'
    mut core/fingerprint "to_bits з молодшого кінця" 's/if index >> \(BITS_PER_WORD as usize - 1 - bit\) & 1 == 1 \{/if index >> bit \& 1 == 1 {/'
    mut core/api "власний відбиток чужого вузла" 's/let node = self\.node_id;\n(\s+if let Some\(stored\) = self\.stored_fingerprint\(node\))/let node = NodeId::from_bytes([0; 32]);\n$1/'
    mut core/api "контакт отримує чужий відбиток" 's/let fingerprint = Self::fingerprint\(card\.node_id\(\)\)\.await\?;/let fingerprint = Self::fingerprint(NodeId::from_bytes([0; 32])).await?;/'
    mut core/api "відбиток запиту не записується" 's/if let Some\(fingerprint\) = computed \{/if let Some(fingerprint) = computed.filter(|_| false) {/'

    # qrier-core: профілі normal/duress/nuke (ADR-0072).
    mut core/profile "короткий PIN приймається" 's/if pin\.len\(\) < MIN_PIN_LEN \{/if pin.len() < 1 {/'
    mut core/profile "перервана заміна без особи" 's/            if store\.identity\(\)\?\.is_none\(\) \{\n[^\n]*\n                provision_with_fingerprint\(&mut store, rng\)\?;\n            \}\n//'
    mut core/profile "перервана заміна не доробляється" 's/            match dir\.take_spare\(session\.claim\(\), session\.profile_key\(\), rng\) \{/            match Err::<(), StoreError>(StoreError::NoProfile) {/'
    mut core/profile "заміна без підготовки файла" 's/    dir\.take_spare\(&claim, &key, rng\)\?;\n//'
    mut core/profile "особа нового профілю не створюється під час заміни" 's/    let mut store = dir\.open_store\(&key, Limits::default\(\), 0\)\?;\n    if store\.identity\(\)\?\.is_none\(\) \{\n        provision_with_fingerprint\(&mut store, rng\)\?;\n    \}\n/    let store = dir.open_store(\&key, Limits::default(), 0)?;\n/'
    mut core/profile "свій відбиток не записується" 's/    store\.set_fingerprint\(&node_id, &own\.to_bits\(\)\)\?;/    let _ = own;/'
    mut core/profile "дія не прив.язана до відкритого профілю" 's/open_slot\.is_some_and\(\|slot\| slot != session\.slot\(\)\)/open_slot.is_some_and(|_| false)/'
    mut core/profile "дія з сесії Nuke" 's/if session\.kind\(\) != SlotKind::Profile \|\| open_slot/if open_slot/'
    mut core/profile "ключ першого контакту з keystore" 's/                first_contact_key\(keys\.pepper\(\), session\.profile_key\(\)\),/                TagKey::from_bytes(keys.first_contact()),/'
    mut core/profile "ключ першого контакту без ключа бази" 's/\&\[pepper, profile_key\.as_bytes\(\)\],/\&[pepper],/'
    mut core/profile "PIN стирання без запису файлу" 's/    slots\.set_nuke\(&session, new_pin, &pepper, rng\)\?;\n    dir\.write_slots\(&slots, rng\)\?;/    slots.set_nuke(\&session, new_pin, \&pepper, rng)?;/'
    mut core/profile "заміна без короткого PIN" 's/    check_pin\(new_pin\)\?;\n    let mut dir = ProfileDir::open/    let mut dir = ProfileDir::open/' 
    mut core/profile "nuke не знищує секрети" 's/            secrets\.destroy\(\)\?;\n            dir\.wipe\(\)\?;/            dir.wipe()?;/'
    mut core/profile "мертвий запис видає себе" 's/        Err\(StoreError::NoProfile\) => Err\(CoreError::WrongPin\),/        Err(StoreError::NoProfile) => Err(CoreError::Store(StoreError::NoProfile)),/'
    mut core/profile "wipe лишає секрети" 's/    secrets\.destroy\(\)\?;\n    let dir = ProfileDir::open\(path, rng\)\?;/    let dir = ProfileDir::open(path, rng)?;/'

    # qrier-core: цикл і API (рішення власника 2026-11-10).
    mut core/run "раніше при повідомленні не діє" 's/                            peers\.hurry\(\);\n                            warn_if_full/                            let _ = \&peers;\n                            warn_if_full/'
    mut core/run "форма завжди повна" 's/Ok\(if marks\.heard \{/Ok(if false {/'
    mut core/run "форма завжди коротка" 's/Ok\(if marks\.heard \{/Ok(if true {/'
    mut core/run "взаємно знову дає коротку форму" 's/Ok\(if marks\.heard \{/Ok(if marks.mutual || marks.heard {/'
    mut core/run "доставка не позначається" 's/    node\.store_mut\(\)\.mark_delivered\(&report\.own_acked, now\)\?;\n//'
    mut core/run "позначка heard не ставиться" 's/            marks\.heard = true;\n            node\.store_mut\(\)\.set_contact_marks\(&from, marks\)\?;/            let _ = marks;/'
    mut core/run "позначка mutual не ставиться" 's/marks\.mutual \|= mutual;/let _ = mutual;/'
    mut core/run "співрозмовник лише за ephemeral_id" 's/if peers\.seen\(\(index, ephemeral\), addr, holds\)/if peers.seen((0, ephemeral), addr, holds)/'
    # qrier-core: запити від незнайомих (ADR-0085).
    mut core/node "запиту можна надіслати" 's/        if self\.store\.is_request\(peer\)\? \{\n            return Err\(NodeError::PendingRequest\);/        if false {\n            return Err(NodeError::PendingRequest);/'
    mut core/run "будь-хто відкривається як запит" 's/    if node\.store\(\)\.is_request\(with\)\? \{\n        Ok\(\(\)\)/    if true {\n        Ok(())/'
    mut core/run "контакти без прийнятих запитів" 's/    ids\.extend\(node\.store\(\)\.accepted\(\)\?\);\n//'
    mut core/run "відбиток запиту не того вузла" 's/fingerprint: stored_fingerprint\(node, &request\.node_id\)\?,/fingerprint: stored_fingerprint(node, \&NodeId::from_bytes([0; 32]))?,/'
    mut core/run "відбиток записується для будь-кого" 's/if \*id != node\.node_id\(\) && !store\.is_contact\(id\)\? && !store\.is_request\(id\)\? \{/if false {/'
    mut core/run "контакт без відбитка" 's/node\.store_mut\(\)\n\s+\.set_fingerprint\(&id, &fingerprint\.to_bits\(\)\)\?;/let _ = \&fingerprint;/'
    mut core/run "контакти без збереженого відбитка" 's/fingerprint: stored_fingerprint\(node, &node_id\)\?,/fingerprint: None,/'
    mut core/node "відмова запиту обриває зустріч" 's/\n\s+\| StoreError::Refused\(_\),//'
    mut core/node "нерозкрите перше повідомлення не памʼятається" 's/(let Ok\(first\) = FirstMessage::open\(bundle\.payload\(\), &key\) else \{)\n\s+self\.store\.remember_refused\(bundle, now\)\?;/$1/'
    mut core/node "відкинуте перше повідомлення не памʼятається" 's/None => \{\n(\s+)self\.store\.remember_refused\(bundle, now\)\?;/None => {\n$1let _ = now;/'
    mut core/node "приймається не запит" 's/(pub fn accept_request\(&mut self, peer: &NodeId, now: u64\) -> Result<\(\), NodeError> \{\n)        if !self\.store\.is_request\(peer\)\? \{\n            return Err\(NodeError::NoRequest\);\n        \}\n/$1/'
    mut core/node "відхиляється не запит" 's/(pub fn decline_request\(&mut self, peer: &NodeId, now: u64\) -> Result<\(\), NodeError> \{\n)        if !self\.store\.is_request\(peer\)\? \{\n            return Err\(NodeError::NoRequest\);\n        \}\n/$1/'
    # Життєвий цикл профілю переїхав із qrier-desktop (гілка core-session); перші п'ять — колишні desktop/app.
    mut core/session "відмова дії з PIN відповідає інакше" 's/                _ => SessionError::WrongPin,/                other => SessionError::Other(other.to_string()),/'
    mut core/session "позиція відкритого профілю не передається" 's/                Some\(open_slot\),/                { let _ = open_slot; None },/'
    mut core/session "позиція відкритого профілю не зберігається" 's/        let slot = opened\.slot;/        let slot = 0u8; let _ = opened.slot;/'
    mut core/session "вид дії навпаки" 's/                SlotKind::Profile => profile::replace_other,\n                SlotKind::Nuke => profile::set_nuke,/                SlotKind::Profile => profile::set_nuke,\n                SlotKind::Nuke => profile::replace_other,/' 
    mut core/session "запасний файл не розпізнається" 's/    if config\.insecure_secrets_path\(\)\.exists\(\) \{\n        return Ok/    if false {\n        return Ok/'
    mut core/session "ознака mDNS не читається" 's/\.map\(\|heard\| heard\.load\(Ordering::Relaxed\)\)/.map(|_| false)/'
    mut core/session "залишок секретів не прибирається" 's/            let _ = qrier_keystore::insecure_file\(&config\.insecure_secrets_path\(\)\)\.destroy\(\);\n//'
    mut core/session "знищення без профілю блокує" 's/(pub async fn nuke\(&self\) -> Result<\(\), SessionError> \{\n        let mut inner = self\.inner\.lock\(\)\.await;\n        let Inner::Unlocked\(open\) = core::mem::replace\(&mut \*inner, Inner::Locked\) else \{\n            )\*inner = self\.idle\(\);/$1*inner = Inner::Locked;/'
    mut core/session "блокування без профілю блокує" 's/(pub async fn lock\(&self\) -> Result<\(\), SessionError> \{\n        let mut inner = self\.inner\.lock\(\)\.await;\n        let Inner::Unlocked\(open\) = core::mem::replace\(&mut \*inner, Inner::Locked\) else \{\n            )\*inner = self\.idle\(\);/$1*inner = Inner::Locked;/'
    mut core/session "інтерфейс не дізнається про відкриття" 's/        \(self\.hooks\.on_open\)\(\);\n//'
    mut core/session "події ядра не пересилаються" 's/                on_event\(&event\);/                let _ = \&event;/'
    mut core/session "кінець циклу не повідомляється" 's/            on_stopped\(\);\n//'
    mut core/session "ознака mDNS не зберігається" 's/        \*self\.heard\.lock\(\)\.unwrap_or_else\(PoisonError::into_inner\) = heard;\n/        let _ = heard;\n/'
    mut core/session "без згоди — запасний файл" 's/let secrets: Box<dyn SecretStore> = if insecure_file \{/let secrets: Box<dyn SecretStore> = if true {/'
    mut core/session "розблокування відкритого" 's/        if !matches!\(\*inner, Inner::Locked\) \{/        if false {/'
    mut core/session "створення поверх профілю" 's/        if !matches!\(\*inner, Inner::NoProfile\) \{/        if false {/'
    mut core/session "стан без запасного файла" 's/                        return KeystoreState::Ready\(Kind::InsecureFile\);\n//'
    mut core/session "keystore ОС не розпізнається у стані" 's/                        Ok\(store\) => KeystoreState::Ready\(store\.kind\(\)\),/                        Ok(_) => KeystoreState::Ready(Kind::Dpapi),/'
    mut core/session "механізм відкритого профілю губиться" 's/            keystore: kind,\n            forward,/            keystore: Kind::Dpapi,\n            forward,/'
    # Місток Android (гілка ffi, ADR-0090): аллокатор, межа секретів, події й журнал без даних, Keystore.
    mut ffi/alloc "аллокатор не затирає" 's/    unsafe \{ wipe\(ptr, len\) \};\n//'
    mut ffi/alloc "затирання порожнє" 's/\.zeroize\(\);/;/'
    mut ffi/convert "PIN не UTF-8 приймається" 's/            error\.into_bytes\(\)\.zeroize\(\);\n            Err\(QrierError::WrongPin\)/            error.into_bytes().zeroize();\n            Ok(Zeroizing::new(String::new()))/'
    mut ffi/convert "доставлено як строк минув" 's/SentState::Delivered => SentStatus::Delivered,/SentState::Delivered => SentStatus::Expired,/'
    mut ffi/events "повідомлення без події" 's/CoreEvent::MessageReceived \{ \.\. \} => Some\(NodeEvent::MessageReceived\),/CoreEvent::MessageReceived { .. } => None,/'
    mut ffi/events "доставлено як у кур.єрів" 's/            status: SentStatus::Delivered,/            status: SentStatus::WithCouriers,/'
    mut ffi/diagnostics "кільце без межі" 's/        if ring\.len\(\) == RING \{\n            ring\.pop_front\(\);\n        \}\n//'
    mut ffi/diagnostics "очищення кільця порожнє" 's/(        self\.ring\n            \.lock\(\)\n            \.unwrap_or_else\(PoisonError::into_inner\)\n)            \.clear\(\);/${1}            .len();/'
    mut ffi/diagnostics "ефемерна мітка в записі збою з.єднання" 's/            format!\("транспорт \{transport_id\}, \{\}", reason_word\(\*reason\)\),/            format!("транспорт {transport_id}, {} {:?}", reason_word(*reason), event),/'
    mut ffi/diagnostics "ефемерна мітка сусіда в журналі" 's/(DiagnosticKind::PeerSeen,\n\s+)format!\("транспорт \{transport_id\}, сусід \{\}", neighbours\.number\(ephemeral\)\),/${1}format!("транспорт {transport_id}, сусід {} {ephemeral:?}", neighbours.number(ephemeral)),/'
    mut ffi/diagnostics "знищення лишає файл журналу" 's/        #\[cfg\(feature = "debug-diagnostics"\)\]\n        let _ = self\.file\.set_enabled\(false\);\n//'
    mut ffi/diagnostics "вимкнення журналу створює файл" 's/            if enabled \{/            if true {/'
    mut ffi/diagnostics "файл журналу без межі" 's/if \*lines >= 2 \* RING \{/if false {/'
    mut ffi/diagnostics "перезапуск не читає журнал" 's/let ring = Mutex::new\(file\.read\(\)\.into_iter\(\)\.collect\(\)\);/let ring = Mutex::new(VecDeque::new());/'
    mut ffi/vault "недоступний Keystore приймається" 's/if vault\.level\(\) == VaultLevel::Unavailable \{/if false {/'
    mut ffi/vault "ключ Keystore не створюється" 's/        self\.vault\.create_key\(\)\.map_err\(keystore_error\)\?;\n//'
    mut ffi/vault "файл загорнутих секретів лишається" 's/match fs::remove_file\(&self\.path\) \{/match Ok::<(), io::Error>(()) {/'
    mut ffi/vault "ключ Keystore не знищується" 's/self\.vault\.destroy_key\(\)\.map_err\(keystore_error\)/Ok(())/'
    mut ffi/node "блокування лишає кільце" 's/                shared\.journal\.clear\(\);\n//'
    mut ffi/node "блокування лишає картки" 's/                shared\.forget_cards\(\);\n//'
    mut ffi/node "знищення лишає журнал" 's/                shared\.journal\.wipe\(\);\n//'
    mut ffi/node "невдача команди іншим видом" 's/kind: DiagnosticKind::Failed,/kind: DiagnosticKind::Stopped,/'
    mut ffi/node "відкриття не в журналі" 's/kind: DiagnosticKind::Opened,/kind: DiagnosticKind::Locked,/'
    mut ffi/node "рівень Keystore не з Kotlin" 's/KeystoreState::Ready\(Kind::AndroidKeystore\) => self\.vault_info\(\)\.await,/KeystoreState::Ready(Kind::AndroidKeystore) => VaultInfo {\n                level: VaultLevel::Tee,\n                note: None,\n            },/'
    mut ffi/node "строк картки будь-який" 's/if !CARD_DAYS\.contains\(&days\) \{/if false {/'
    mut ffi/node "відбиток картки не той" 's/fingerprint: words\(&Core::fingerprint\(node\)\.await\?\),/fingerprint: words(\&Core::fingerprint(qrier_core::NodeId::from_bytes([0; 32])).await?),/'
    mut ffi/node "відбиток запиту порожній" 's/Ok\(words_of\(\n\s+shared\.core\(\)\.await\?\.core\.request_fingerprint\(node\)\.await\?,\n\s+\)\)/{ let _ = (\&shared, node); Ok(Vec::new()) }/'
    mut ffi/node "порожній текст надсилається" 's/if text\.trim\(\)\.is_empty\(\) \|\| text\.len\(\) > MAX_TEXT_BYTES \{/if text.len() > MAX_TEXT_BYTES {/'
    mut ffi/node "пасивний режим навпаки" 's/let presence = if passive \{/let presence = if !passive {/'
    mut ffi/node "вузли поруч без події" 's/                event_sink\.on_event\(NodeEvent::NearbyChanged\);\n//'
    mut ffi/node "зупинка без події" 's/            stop_sink\.on_event\(NodeEvent::Stopped\);\n//'
    mut ffi/node "подія ядра не пересилається" 's/            if let Some\(event\) = event_of\(event\) \{/            if let Some(event) = None::<NodeEvent> {/'
    mut ffi/nearby "роль переставлено" 's/initiator: \*role == SyncRole::Initiator,/initiator: *role == SyncRole::Responder,/'
    mut ffi/nearby "межа нещодавніх не діє" 's/        if self\.recent\.len\(\) > RECENT \{\n            self\.recent\.remove\(0\);\n        \}\n//'
    # Wi-Fi за воротами (гілка android-lan, ADR-0097).
    mut ffi/lan "ворота не будують транспорт" 's/        self\.inner = Some\(inner\);\n        self\.log\("запущено"\);/        drop(inner);\n        self.log("запущено");/'
    mut ffi/lan "мітка не відновлюється після перебудови" 's/        if let Some\(identity\) = self\.identity\n/        if let Some(identity) = None::<Ephemeral>\n/'
    mut ffi/lan "зачинені ворота будують" 's/        if !self\.gate\.is_open\(\) \{/        if false {/'
    mut ffi/lan "зниклі не оголошуються" 's/            self\.gone\.extend\(core::mem::take\(&mut self\.seen\)\);\n//'
    mut ffi/lan "ознака не скидається зі знищенням" 's/(self\.gone\.extend\(core::mem::take\(&mut self\.seen\)\);)\n            self\.heard\.store\(false, Ordering::SeqCst\);/$1/'
    mut ffi/lan "помилка транспорту зупиняє вузол" 's/                Waited::Event\(Err\(error\)\) => self\.fail\(&error\),/                Waited::Event(Err(error)) => return Err(error),/'
    mut ffi/lan "помилка мітки зупиняє вузол" 's/            self\.fail\(&error\);\n        \}\n        Ok\(\(\)\)\n    \}\n\n    fn set_presence/            return Err(error);\n        }\n        Ok(())\n    }\n\n    fn set_presence/'
    mut ffi/lan "текст помилки mDNS у журналі" 's/TransportError::Discovery\(_\) => "mDNS"\.to_owned\(\),/TransportError::Discovery(text) => text.clone(),/'
    mut ffi/lan "перебудова лише раз" 's/if self\.built != Some\(generation\) \{/if self.built.is_none() {/'
    mut ffi/lan "нове покоління не будить" 's/        self\.changed\.notify_waiters\(\);\n//'
    mut ffi/lan "режим не запам.ятовується" 's/        self\.presence = presence;\n//'
    mut ffi/lan "з.єднання без транспорту іншою помилкою" 's/            None => Err\(TransportError::Unreachable\),/            None => Err(TransportError::Closed),/'
    mut ffi/node "ворота не чують Kotlin" 's/        self\.shared\.gate\.set\(ready\);/        let _ = ready;/'
    mut ffi/node "подія платформи іншим видом" 's/kind: DiagnosticKind::Platform,/kind: DiagnosticKind::Wifi,/'
    mut ffi/node "ознака «чули» не доходить до сесії" 's/        lan\.set_heard\(heard\);\n//'
    mut ffi/diagnostics "дві події платформи одним текстом" 's/Self::WifiLost => "Wi-Fi немає",/Self::WifiLost => "Wi-Fi є",/'
    mut ffi/diagnostics "вид wifi у файлі іншою назвою" 's/Self::Wifi => "wifi",/Self::Wifi => "platform",/'
    mut lan/lib "чужа ознака «чули» не ставиться" 's/        self\.heard = heard;/        let _ = heard;/'
    mut core/node "відхиленому надсилається сплячою сесією" 's/        if self\.store\.is_declined\(peer\)\? \{\n            return Err\(NodeError::NoContact\);\n        \}\n//'

    # qrier-cli: цикл LAN і сигнал рукостискання (ADR-0069).
    mut core/run "кличе раніше за проміжок" 's/at\.elapsed\(\) >= wait/at.elapsed() >= Duration::ZERO/'
    mut core/run "кличе всіх знайдених" 's/                Self::by_rule\(own, key, presence\)\n/                true\n/'
    mut core/run "кадровий лінк веде потоковий цикл" 's/if info\.framing != Framing::Stream \{\n        return None;\n    \}//'
    mut core/run "ролі переставлено" 's/qrier_transport::Role::Dialer => qrier_sync::Role::Initiator,/qrier_transport::Role::Dialer => qrier_sync::Role::Responder,/'
    mut core/pipe "сигнал рукостискання не подається" 's/            on_handshake\(\);/            let _ = \&mut on_handshake;/'
    mut core/pipe "сигнал до кінця рукостискання" 's/!matches!\(meeting\.stage\(\), Stage::Handshake \| Stage::Closed\)/!matches!(meeting.stage(), Stage::Closed)/'
    mut core/pipe "transport_id не доходить до Noise" 's/transport_id: config\.transport_id,/transport_id: 0,/'

    # qrier-transport: хто кличе першим, сигнал рукостискання.
    mut transport/lib "пасивний не кличе" 's/Presence::Passive => true,/Presence::Passive => false,/'
    mut transport/lib "кличе більший" 's/Presence::Announce => own < peer,/Presence::Announce => own > peer,/'
    mut transport/lib "кличе й рівний" 's/Presence::Announce => own < peer,/Presence::Announce => own <= peer,/'
    mut transport/lib "сигнал нічого не робить" 's/            on_done\(\);/            let _ = on_done;/'

    # qrier-transport-lan: анонс, адреси, межі незавершених з'єднань, пасивний режим (ADR-0069).
    mut lan/announce "тип служби _udp" 's/pub const SERVICE_TYPE: &str = "_qrier\._tcp\.local\.";/pub const SERVICE_TYPE: \&str = "_qrier._udp.local.";/'
    mut lan/announce "довжина імені не перевіряється" 's/    if bytes\.len\(\) != 2 \* EPHEMERAL_LEN \{\n        return None;\n    \}\n//'
    mut lan/announce "великі літери в імені" 's/(b\x27a\x27\.\.=b\x27f\x27 => Some\(byte - b\x27a\x27 \+ 10\),)/$1\n        b\x27A\x27..=b\x27F\x27 => Some(byte - b\x27A\x27 + 10),/'
    mut lan/announce "версія будь-яка" 's/value == Some\(VERSION\)/value.is_some()/'
    mut lan/announce "ім.я хоста без .local" 's/format!\("\{\}\.local\.", instance_name\(ephemeral\)\)/instance_name(ephemeral)/'
    mut lan/addr "IPv6 першим" 's/        SocketAddr::V4\(_\) => 0,\n        SocketAddr::V6\(v6\) if is_link_local_v6\(v6\.ip\(\)\) => 3,\n        SocketAddr::V6\(_\) => 1,/        SocketAddr::V4(_) => 1,\n        SocketAddr::V6(v6) if is_link_local_v6(v6.ip()) => 3,\n        SocketAddr::V6(_) => 0,/'
    mut lan/addr "нульовий порт приймається" 's/if socket\.port\(\) == 0 \|\| out\.len\(\) == MAX_ADDRS \{/if out.len() == MAX_ADDRS {/'
    mut lan/addr "межа адрес не перевіряється" 's/if socket\.port\(\) == 0 \|\| out\.len\(\) == MAX_ADDRS \{/if socket.port() == 0 {/'
    mut lan/addr "адреса чужого транспорту" 's/    if addr\.transport_id\(\) != TRANSPORT_ID \{\n        return Err\(TransportError::BadAddr\);\n    \}\n//'
    mut lan/addr "групова адреса придатна" 's/v4\.is_broadcast\(\) \|\| v4\.is_multicast\(\)/v4.is_broadcast()/'
    mut lan/addr "scope_id IPv6 губиться" 's/SocketAddrV6::new\(ip, port, 0, scope\)/SocketAddrV6::new(ip, port, 0, 0)/'
    mut lan/link "ліміт нестрогий" 's/\(taken < limit\)\.then_some/(taken <= limit).then_some/'
    mut lan/link "звільнення двічі" 's/let first = !self\.released\.swap\(true, Ordering::SeqCst\);/let first = { self.released.store(true, Ordering::SeqCst); true };/'
    mut lan/link "сторож не закриває сокет" 's/                let _ = watch\.shutdown\(Shutdown::Both\);/                let _ = \&watch;/'
    mut lan/link "сигнал не звільняє місце" 's/                    slot\.release\(\);/                    let _ = \&slot;/'
    mut lan/link "вихідний лінк — слухач" 's/            role: Role::Dialer,/            role: Role::Listener,/'
    mut lan/admit "частота без межі" 's/if times\.len\(\) > limits\.per_addr_per_window \{/if false \&\& times.len() > limits.per_addr_per_window {/'
    mut lan/admit "частота нестрога" 's/times\.len\(\) > limits\.per_addr_per_window/times.len() >= limits.per_addr_per_window/'
    mut lan/admit "відхилені не лічаться" 's/        times\.push_back\(now\);\n        if times\.len\(\) > limits\.per_addr_per_window \{\n            return Err\(Refusal::Rate\);\n        \}/        if times.len() + 1 > limits.per_addr_per_window {\n            return Err(Refusal::Rate);\n        }\n        times.push_back(now);/'
    mut lan/admit "вікно не забуває" 's/\.is_some_and\(\|first\| now\.duration_since\(\*first\) >= RATE_WINDOW\)/.is_some_and(|first| now.duration_since(*first) >= RATE_WINDOW \&\& false)/'
    mut lan/admit "кілька лінків з адреси" 's/>= limits\.per_addr_open \{/>= limits.per_addr_open + 1 {/'
    mut lan/admit "загальний ліміт не діє" 's/if state\.open >= limits\.open \{/if false \&\& state.open >= limits.open {/'
    mut lan/admit "місце адреси не звільняється" 's/            \*count = count\.saturating_sub\(1\);/            let _ = \&count;/'
    mut lan/admit "загальне місце не звільняється" 's/        state\.open = state\.open\.saturating_sub\(1\);//'
    mut lan/admit "адреси без межі" 's/if !state\.recent\.contains_key\(&addr\) && state\.recent\.len\(\) >= MAX_TRACKED_ADDRS \{/if false {/'
    mut lan/lib "межа адреси не передається" 's/per_addr_open: self\.limits\.per_addr_open,/per_addr_open: usize::MAX,/'
    mut lan/lib "загальна межа не передається" 's/            open: self\.limits\.open,/            open: usize::MAX,/'
    mut lan/lib "частота не передається" 's/per_addr_per_window: self\.limits\.per_addr_per_minute,/per_addr_per_window: usize::MAX,/'
    mut lan/lib "пасивний слухає" 's/        if self\.presence == Presence::Passive \{\n            return Ok\(\(\)\);\n        \}\n//'
    mut lan/lib "ліміт незавершених не діє" 's/let slot = self\.pending\.try_take\(self\.limits\.pending\)\?;/let slot = self.pending.try_take(usize::MAX)?;/'
    mut lan/lib "власний анонс повідомляється" 's/if Some\(ephemeral\) == self\.ephemeral\n\s+\|\| /if /'
    mut lan/lib "інша версія повідомляється" 's/\n\s+\|\| !version_matches\(service\.get_property_val_str\(VERSION_KEY\)\)//'
    mut lan/lib "ротація лишає старий порт" 's/        self\.withdraw\(\);\n        let Some\(ephemeral\) = self\.ephemeral else \{/        let Some(ephemeral) = self.ephemeral else {/'
    # Гілка lan-fixes (ADR-0083): адреси, слухачі, поспіх, одночасний виклик.
    # Час файлів (ADR-0077, ревізія 2026-11-19, знахідка №16) і події «поза підмережею» (ADR-0088, ревізія 2).
    mut core/session "каталог даних не заморожується" 's/        let _ = qrier_store::freeze\(&self\.dir, time\);\n//'
    mut core/session "секрети не заморожуються" 's/            if path\.is_file\(\) \{\n                let _ = qrier_store::freeze\(&path, time\);\n            \}/            let _ = \&path;/'
    mut core/session "каталог профілю не заморожується" 's/        let _ = qrier_store::refreeze_dir\(&self\.profile\(\)\);\n//'
    mut core/session "невдале розблокування лишає слід" 's/            \/\/ І після відмови: невдала спроба теж не має лишати слідів у мітках каталогу\.\n            config\.freeze_data_dir\(\);\n//'
    mut core/session "зміна PIN не заморожує" 's/            config\.freeze_data_dir\(\);\n            done\.map_err/            done.map_err/'
    mut core/session "зміна PIN видає зайнятий" 's/                \/\/ Зайнятий PIN тощо — не має відрізнятися від неправильного \(питання власнику, ADR-0101\)\.\n                _ => SessionError::WrongPin,/                _ => SessionError::Other("зайнятий".into()),/'
    mut prekey "картка підписується в іншому домені" 's/identity\.sign\(SigDomain::PreKeyBundle, &signed, rng\)/identity.sign(SigDomain::GroupOp, \&signed, rng)/'
    mut prekey "route_hint з ключа першого контакту" 's/TagKey::from_bytes\(&self\.0\.route_hint_key\)/TagKey::from_bytes(\&self.0.first_contact_tag_key)/'
    mut prekey "витіснення не прибирає pre-key з пулу" 's/        self\.one_time\.remove\(&id\)\.is_some\(\)/        self.one_time.contains_key(\&id)/'
    mut store/cards "номер картки повторюється" 's/\[next\.checked_add\(1\)\.ok_or\(StoreError::Corrupt\)\?\]/[next]/'
    mut store/cards "витісняється найновіша" 's/for \(idx, prekey_id\) in &open\[\.\.excess\]/for (idx, prekey_id) in \&open[open.len() - excess..]/'
    mut store/cards "витіснена картка лишає pre-key" 's/            pool\.discard_one_time\(prekey_of\(prekey_id\)\?\);\n            tx\.execute/            let _ = prekey_id;\n            tx.execute/'
    mut store/cards "погашену картку перепризначено" 's/ WHERE idx = \?1 AND peer IS NULL"/ WHERE idx = ?1"/'
    mut store/cards "прострочені картки впізнаються" 's/WHERE expires_at > \?1 ORDER BY idx/WHERE ?1 IS NOT NULL ORDER BY idx/'
    mut store/cards "прострочена лишає pre-key" 's/            for prekey_id in &unbound \{\n                pool\.discard_one_time\(prekey_of\(prekey_id\)\?\);/            for prekey_id in \&unbound {\n                let _ = prekey_id;/'
    mut sync/session "картки не займають місця у фільтрі" 's/let extra = self\.first_contact\.len\(\)\.saturating_sub\(1\);/let extra = 0;/'
    mut sync/session "впізнається лише перша картка" 's/\.any\(\|key\| key\.dest_tag\(epoch\)\.as_bytes\(\) == tag\)/.take(1).any(|key| key.dest_tag(epoch).as_bytes() == tag)/'
    mut core/node "усі картки з одним ключем" 's/&\[self\.card_secret\.as_bytes\(\), &index\.to_le_bytes\(\)\],/\&[self.card_secret.as_bytes(), \&0u64.to_le_bytes()],/'
    mut core/node "картка не знімається після переходу" 's/retire_card_of_session\(\s*delivery\.sid,/retire_card_of_session(-1,/'
    mut core/node "знята картка гасне одразу" 's/now\.saturating_add\(CARD_GRACE_SECONDS\)/now/'
    mut core/node "картка не гаситься" 's/Some\(delivery\) => self\.store\.bind_card\(index, &delivery\.peer, delivery\.sid\)\?,/Some(_) => {}/'
    mut core/node "прострочені картки не прибираються" 's/        self\.store\.sweep_cards\(now\)\?;\n//'
    mut core/node "зустріч без ключів карток" 's/self\.open_card_keys\(config\.now\)\?,/Vec::new(),/'
    mut core/run "додавання без позначки звірки" 's/                marks\.verified = true;\n                marks\.mutual \|= mutual;/                marks.mutual |= mutual;/'
    mut desktop/ui/state "додати без звірки" 's/Some\(preview\) if !preview\.card\.expired && preview\.verified =>/Some(preview) if !preview.card.expired =>/'
    mut core/crash "паніка закінчується abort" 's/            std::process::exit\(PANIC_EXIT_CODE\);/            std::process::abort();/'
    mut core/crash "дамп дозволено" 's/libc::PR_SET_DUMPABLE, 0 as libc::c_ulong/libc::PR_SET_DUMPABLE, 1 as libc::c_ulong/'
    mut core/crash "межа core dump лишається" 's/let core = unsafe \{ libc::setrlimit\(libc::RLIMIT_CORE, &raw const limit\) \} == 0;/let core = true;/'
    mut core/crash "заборона дампа не ставиться" 's/        os::no_dumps\(\)\n/        true\n/'
    mut desktop/hygiene/mod "копіювання повз наш буфер" 's/        write\(self\.inner, contents, Instant::now\(\)\);/        self.inner.write(kind, contents);/'
    mut desktop/hygiene/mod "буфер прибирається до строку" 's/    if now < entry\.due \{/    if false \&\& now < entry.due {/'
    mut desktop/hygiene/mod "прибирання не знімається" 's/    \*slot = None;\n/    let _ = \&slot;\n/'
    mut desktop/hygiene/mod "будь-який текст — наш" 's/    digest\(text\) == token/    let _ = (text, token);\n    true/'
    mut desktop/hygiene/mod "вікно захищене завжди" 's/pub const PROTECT_WINDOW: bool = cfg!\(all\(windows, not\(debug_assertions\)\)\);/pub const PROTECT_WINDOW: bool = true;/'
    mut store/times "повторне заморожування пропускає файли" 's/        if entry\.file_type\(\)\?\.is_file\(\) \{/        if false \&\& entry.file_type()?.is_file() {/'
    mut store/times "доступ не заморожується" 's/let times = FileTimes::new\(\)\.set_modified\(time\)\.set_accessed\(time\);/let times = FileTimes::new().set_modified(time);/'
    mut core/run "поза підмережею лишається в переліку" 's/        self\.yielded\.remove\(&key\);\n        self\.returned\.remove\(&key\);\n        self\.seen\.remove\(&key\);\n        self\.outside\.insert\(key\)/        self.yielded.remove(\&key);\n        self.outside.insert(key)/'
    mut core/run "поза підмережею повідомляється щоразу" 's/        self\.outside\.insert\(key\)\n    \}/        self.outside.insert(key);\n        true\n    }/'
    mut core/run "зниклий поза підмережею не прибирається" 's/        self\.seen\.remove\(key\)\.is_some\(\) \|\| was_outside/        let _ = was_outside;\n        self.seen.remove(key).is_some()/'
    mut core/run "причина: тайм-аут як відмова" 's/            TransportError::TimedOut => Self::TimedOut,/            TransportError::TimedOut => Self::Refused,/'
    mut core/run "причина: правило як інша" 's/            TransportError::OutsideSubnet => Self::OutsideSubnet,\n//'
    mut desktop/strings "раз для 11" 's/        \(1, rem\) if rem != 11 => "раз",/        (1, _) => "раз",/'
    mut desktop/strings "рази для 12–14" 's/        \(2\.\.=4, rem\) if !\(12\.\.=14\)\.contains\(&rem\) => "рази",/        (2..=4, _) => "рази",/'
    mut desktop/nearby "поза підмережею без позначки" 's/            \.outside = outside;/            .since += 0;/'
    mut desktop/ui/state "зміна PIN без перевірки повтору" 's/        if new != repeat \{\n            self\.main\.error = Some\(strings::NEW_PINS_DIFFER\.to_owned\(\)\);\n            return Vec::new\(\);\n        \}\n        self\.main\.changing_pin = true;/        self.main.changing_pin = true;/'
    mut desktop/ui/state "додатковий PIN посеред зміни" 's/if self\.main\.adding_pin \|\| self\.main\.changing_pin \{\n            return Vec::new\(\);\n        \}\n        let normal/if self.main.adding_pin {\n            return Vec::new();\n        }\n        let normal/'
    mut desktop/nearby "причина не запам.ятовується" 's/                self\.last_failure = Some\(\*reason\);/                let _ = reason;/'
    mut ffi/nearby "поза підмережею без позначки" 's/            \.outside = outside;/            .since += 0;/'
    mut ffi/nearby "причина не запам.ятовується" 's/                self\.last_failure = Some\(\(\*reason\)\.into\(\)\);/                let _ = reason;/'
    mut ffi/node "суфікс інтерфейсу не відкидається" 's/            let text = local\.address\.split\(.%.\)\.next\(\)\.unwrap_or_default\(\);/            let text = local.address.as_str();/'
    mut ffi/node "Own як заміна другого профілю" 's/            PinKind::Own => None,/            PinKind::Own => Some(SlotKind::Profile),/'
    # Правило «лише своя підмережа» й один крок (ADR-0088, ревізія 2; гілка lan-on-link).
    mut lan/subnet "мережа: маска IPv4 ширша" 's/let mask = u32::MAX << \(32 - u32::from\(self\.prefix\)\);/let mask = u32::MAX << (32 - u32::from(self.prefix) + 1);/'
    mut lan/subnet "мережа: маска IPv6 вужча" 's/let mask = u128::MAX << \(128 - u32::from\(self\.prefix\)\);/let mask = u128::MAX << (128 - u32::from(self.prefix)).saturating_sub(1);/'
    mut lan/subnet "мережа: родини не розрізняються" 's/            _ => false,\n        \}\n    \}\n\}/            _ => true,\n        }\n    }\n}/'
    mut lan/subnet "мережа: нульовий префікс дозволено" 's/\(prefix > 0\n/(prefix >= 0\n/'
    mut lan/subnet "мережа: задовгий префікс дозволено" 's/            && prefix <= max\n//'
    mut lan/subnet "мережа: петлева дозволена" 's/            && !addr\.is_loopback\(\)\n//'
    mut lan/subnet "мережа: IPv4 в IPv6 не зводиться" 's/        let addr = addr\.to_canonical\(\);\n        let max/        let max/'
    mut lan/subnet "правило: петлеві дозволено" 's/    if ip\.is_loopback\(\) \{\n        return if loopback \{/    if false {\n        return if loopback {/'
    mut lan/subnet "правило: тестовий дозвіл не діє" 's/        return if loopback \{\n            Verdict::Allowed/        return if false {\n            Verdict::Allowed/'
    mut lan/subnet "правило: без link-local IPv4" 's/        \(IpAddr::V4\(v4\), _\) if v4\.is_link_local\(\) => Verdict::Allowed,\n//'
    mut lan/subnet "правило: fe80 без scope дозволено" 's/            if socket\.scope_id\(\) == 0 \{/            if false {/'
    mut lan/subnet "правило: без fe80" 's/            \} else \{\n                Verdict::Allowed\n            \}/            } else {\n                Verdict::Outside\n            }/'
    mut lan/subnet "правило: своя підмережа відкидається" 's/        _ if networks\.iter\(\)\.any\(\|net\| net\.contains\(ip\)\) => Verdict::Allowed,\n//'
    mut lan/subnet "правило: будь-яка адреса" 's/        _ => Verdict::Outside,\n    \}\n\}/        _ => Verdict::Allowed,\n    }\n}/'
    mut lan/subnet "правило: групова придатна" 's/v4\.is_broadcast\(\) \|\| v4\.is_multicast\(\)\),/v4.is_broadcast()),/'
    mut lan/subnet "правило: IPv4 в IPv6 не зводиться" 's/    let ip = addr\.ip\(\)\.to_canonical\(\);\n    let usable/    let ip = addr.ip();\n    let usable/'
    mut lan/subnet "інтерфейси: петлеві беруться" 's/\.filter\(\|interface\| !interface\.loopback && /.filter(|interface| /'
    mut lan/subnet "інтерфейси: point-to-point беруться" 's/!interface\.point_to_point && //'
    mut lan/subnet "інтерфейси: вимкнені беруться" 's/ && !interface\.down \{/ {/'
    mut lan/subnet "інтерфейси: повтори лишаються" 's/\n\s+list\.dedup\(\);//'
    mut lan/subnet "спільні: повтори лишаються" 's/        list\.sort\(\);\n        list\.dedup\(\);\n        \*self/        *self/'
    mut lan/subnet "спільні: зміна не діє" 's/        \*self\.networks\.lock\(\)\.unwrap_or_else\(PoisonError::into_inner\) = list;/        let _ = list;/'
    mut lan/hops "межа: IPv4 не ставиться" 's/    \} else \{\n        socket\.set_ttl_v4\(HOPS\)\?;\n    \}/    }/'
    mut lan/hops "межа: IPv6 не ставиться" 's/        socket\.set_unicast_hops_v6\(HOPS\)\?;\n//'
    mut lan/hops "межа: IPv4 на подвійному стеку не ставиться" 's/        if let Err\(error\) = socket\.set_ttl_v4\(HOPS\)\n            && !socket\.only_v6\(\)\.unwrap_or\(false\)\n        \{\n            return Err\(error\);\n        \}\n//'
    mut lan/hops "межа: два кроки" 's/pub const HOPS: u32 = 1;/pub const HOPS: u32 = 2;/'
    mut lan/lib "слухач без межі" 's/            hops::limit\(&listener, listener\.local_addr\(\)\?\.is_ipv6\(\)\)\?;\n//'
    mut lan/lib "вихідний без межі" 's/    hops::limit\(&tcp, socket\.is_ipv6\(\)\)\?;\n//'
    mut lan/lib "вхідні з-поза підмережі" 's/        if judge\(&from, &self\.networks\.rules\(\), self\.loopback\) != Verdict::Allowed \{\n            return None;\n        \}\n//'
    mut lan/lib "анонс: адреси з-поза підмережі беруться" 's/(\.filter\(\|socket\| match judge\(socket, &rules, self\.loopback\) \{\n\s+)Verdict::Allowed => true,/$1Verdict::Allowed | Verdict::Outside => true,/'
    mut lan/lib "анонс: поза підмережею мовчки" 's/            return outside\.then_some\(TransportEvent::PeerOutside \{ ephemeral \}\);/            return None;/'
    mut lan/lib "зʼєднання з-поза підмережі" 's/(\.filter\(\|socket\| match judge\(socket, &rules, loopback\) \{\n\s+)Verdict::Allowed => true,/$1Verdict::Allowed | Verdict::Outside => true,/'
    mut lan/lib "причина: правило як «немає адреси»" 's/                    TransportError::OutsideSubnet\n/                    TransportError::NoAddress\n/'
    mut lan/lib "причина: тайм-аут як відмова" 's/            Err\(if timed_out == rounds \{/            Err(if false {/'
    mut lan/lib "петлеві з анонсу беруться" 's/                \.filter\(\|ip\| !ip\.to_ip_addr\(\)\.to_canonical\(\)\.is_loopback\(\)\)\n//'
    mut lan/addr "link-local IPv4 раніше за глобальні IPv6" 's/SocketAddr::V4\(v4\) if v4\.ip\(\)\.is_link_local\(\) => 2,/SocketAddr::V4(v4) if v4.ip().is_link_local() => 1,/'
    mut lan/addr "link-local IPv6 раніше" 's/SocketAddr::V6\(v6\) if is_link_local_v6\(v6\.ip\(\)\) => 3,/SocketAddr::V6(v6) if is_link_local_v6(v6.ip()) => 1,/'
    mut lan/addr "link-local за ширшою маскою" 's/ip\.segments\(\)\[0\] & 0xffc0 == 0xfe80/ip.segments()[0] \& 0xff00 == 0xfe00/'
    mut lan/addr "link-local без scope пробується" 's/!is_link_local_v6\(v6\.ip\(\)\) \|\| v6\.scope_id\(\) != 0/true/'
    mut lan/addr "межа без черги рангів" 's/            if count < MAX_ADDRS && taken\[index\] < group\.len\(\) \{/            while count < MAX_ADDRS \&\& taken[index] < group.len() {/'
    mut lan/addr "повтори не відкидаються" 's/        if !group\.contains\(addr\) \{\n            group\.push\(\*addr\);\n        \}/        group.push(*addr);/'
    mut lan/lib "подвійний стек — лише IPv4" 's/                if dual_stack\(&v6, port\)\? \{\n                    return Ok\(vec!\[v6\]\);\n                \}/                let _ = (\&v6, dual_stack);\n                return Ok(vec![std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?]);/'
    mut lan/lib "адреса джерела не зводиться до IPv4" 's/            \.map_or\(addr, \|v4\| SocketAddr::from\(\(v4, v6\.port\(\)\)\)\),/            .map_or(addr, |_| addr),/'
    mut lan/lib "мертва адреса бере весь бюджет" 's/let share = left \/ u32::try_from\(rounds - index\)\.unwrap_or\(u32::MAX\);/let share = left;/'
    mut lan/lib "ліміт частоти 6" 's/pub const PER_ADDR_PER_MINUTE: usize = 12;/pub const PER_ADDR_PER_MINUTE: usize = 6;/'
    # Лише локальні адреси (рішення власника 2026-11-15, ADR-0088).
    mut core/run "поспіх не кличе всупереч правилу" 's/                    \|\| \(self\.urgent\.contains\(\*key\) && !self\.yielded\.contains\(\*key\)\)/                    || false/'
    mut core/run "поступка не діє" 's/\(self\.urgent\.contains\(\*key\) && !self\.yielded\.contains\(\*key\)\)/self.urgent.contains(*key)/'
    mut core/run "поспіх не позначає знайдених" 's/        self\.urgent\.extend\(self\.seen\.keys\(\)\.copied\(\)\);\n//'
    mut core/run "завершена зустріч не знімає поспіху" 's/        if completed \{\n            self\.urgent\.remove\(&key\);/        if false {\n            self.urgent.remove(\&key);/'
    mut core/run "зниклий лишається в поспіху" 's/    fn gone\(&mut self, key: &Key\) -> bool \{\n        self\.urgent\.remove\(key\);/    fn gone(\&mut self, key: \&Key) -> bool {/'
    mut core/run "Low як High" 's/        if self\.low\.contains\(&index\) \{/        if false {/'
    mut core/run "поспішний чекає повний проміжок" 's/                let wait = if self\.urgent\.contains\(\*key\) \|\| self\.returned\.contains\(\*key\) \{/                let wait = if self.returned.contains(*key) {/'
    mut core/run "новий ACK не поспішає" 's/    if met\.received \{\n        peers\.hurry/    if false {\n        peers.hurry/'
    mut core/run "будь-який підсумок — завершена зустріч" 's/        completed: report\.outcome == Some\(Outcome::Completed\),/        completed: report.outcome.is_some(),/'
    mut core/run "невдалий виклик не поступається" 's/                        if !met\.completed \{\n                            peers\.yielded\.insert\(key\);\n                        \}/                        let _ = \&met;/'
    mut core/run "власний лінк не обривається" 's/                        abort\.store\(true, Ordering::Relaxed\);/                        let _ = \&abort;/'
    mut core/pipe "обрив ззовні не діє" 's/        if link_open && abort\.load\(Ordering::Relaxed\) \{/        if false \&\& abort.load(Ordering::Relaxed) {/'

    # Гілка ui (docs/plan-ui.md): мітки, налаштування, заповнення, поступ, стан власних повідомлень.
    mut store/settings "мітка без обрізання" 's/let label = label\.trim\(\);/let label = label;/'
    mut store/settings "довга мітка приймається" 's/if label\.chars\(\)\.count\(\) > LABEL_MAX_CHARS \|\| /if /'
    mut store/settings "керування напрямком у мітці" 's/\|\| matches!\(c, /|| false \&\& matches!(c, /'
    mut store/settings "порожня мітка не знімає" 's/"DELETE FROM contact_labels WHERE node_id = \?1"/"DELETE FROM contact_labels WHERE node_id = ?1 AND 0"/'
    mut store/settings "мітка не перезаписується" 's/ON CONFLICT \(node_id\) DO UPDATE SET label = excluded\.label/ON CONFLICT (node_id) DO NOTHING/'
    mut store/settings "пасивний режим не перезаписується" 's/ON CONFLICT \(id\) DO UPDATE SET passive = excluded\.passive/ON CONFLICT (id) DO NOTHING/'
    mut store/settings "пасивний за замовчуванням" 's/            == Some\(1\)\)/            != Some(0))/'
    mut store/settings "відсоток понад 100" 's/u8::try_from\(percent\.min\(100\)\)\.unwrap_or\(100\)/u8::try_from(percent).unwrap_or(100)/'
    mut store/settings "недоставлені разом із доставленими" 's/WHERE bundle_id = \?1 AND delivered_at IS NULL/WHERE bundle_id = ?1/'
    mut store/inbox "запис за іншим номером" 's/FROM inbox WHERE mid = \?1",/FROM inbox WHERE mid != ?1",/'
    mut store/profile "поступ не повідомляється" 's/        written\(count\);\n//'
    mut store/profile "профіль за каталогом" 's/        path\.join\(SLOTS_NAME\)\.is_file\(\)\n    \}/        path.is_dir()\n    }/'
    mut store/times "відсутній другий файл не пропускається" 's/\.filter\(\|path\| path\.exists\(\)\)/.filter(|_path| true)/'
    mut store/fingerprints "відбиток не замінюється" 's/ON CONFLICT \(node_id\) DO UPDATE SET bits = excluded\.bits/ON CONFLICT (node_id) DO NOTHING/'
    mut store/requests "відхилення лишає відбиток" 's/\n\s+tx\.execute\("DELETE FROM fingerprints WHERE node_id = \?1", \[key\]\)\?;//'

    mut core/run "у кур.єрів за будь-якої кількості" 's/Some\(copies\) if copies < node\.params\(\)\.direct_copies => SentState::WithCouriers,/Some(copies) if copies < 1 => SentState::WithCouriers,/'
    mut core/run "TTL лише за очищенням" 's/        \.is_none_or\(\|expires_at\| now >= expires_at\)/        .is_none()/'
    mut core/run "доставлене не позначається в статусі" 's/    if entry\.delivered_at\.is_some\(\) \{/    if false {/'
    mut core/run "немає попередження про заповнення" 's/        if percent >= STORAGE_WARNING_PERCENT \{/        if false {/'
    mut core/run "режим присутності не зберігається" 's/\.set_passive\(next == Presence::Passive\)/.set_passive(false)/'
    mut core/run "контакти без мітки" 's/            label: node\.store\(\)\.contact_label\(&node_id\)\?,/            label: None,/'
    mut core/run "немає події у кур.єрів" 's/    if !handed\.is_empty\(\) \{/    if false {/'
    mut core/run "подія без лічильника" 's/\.map_or\(\(0, 0\), \|entry\| \(entry\.lamport, entry\.sent_at\)\)/.map_or((0, 0), |_| (0, 0))/'
    mut core/run "стан без розміру профілю" 's/        profile_bytes: node\.store\(\)\.file_len\(\),/        profile_bytes: 0,/'
    mut core/node "передача власних не лічиться" 's/                            meeting\.report\.own_handed\.push\(id\);/                            let _ = id;/'
    mut core/node "збережений режим ігнорується" 's/Ok\(if self\.store\.passive\(\)\? \{/Ok(if false {/'
    # Гілка core-zeroize (частина В): затирання на місці замість виймання за значенням. Буфер вектора з
    # вийнятими копіями ключів бачить лише аллокатор-свідок у тестах qrier-core (tests/zeroize.rs).
    mut core/node "ключі тегів у deliver виймаються з вектора" 's/let recv_tags = self\.store\.recv_tag_keys\(LOCAL_LIMIT\)\?;\n(\s+)for tags in &recv_tags \{/for tags in self.store.recv_tag_keys(LOCAL_LIMIT)? {/'
    mut core/node "сесії в deliver виймаються з вектора" 's/let sessions = self\.store\.sessions_with\(&tags\.peer\)\?;\n(\s+)for \(sid, session\) in &sessions \{(.*?)\*sid,/for (sid, session) in self.store.sessions_with(\&tags.peer)? {$2sid,/s'
    mut sync/command@core "ключі тегів у load_local виймаються з вектора" 's/for session in &tags \{/for session in tags {/'
    mut core/api "блокування не закриває сховище" 's/        node\.into_store\(\)\.close\(now\)\.map_err\(ApiError::Store\)\?;/        drop(node);/'
    mut core/api "знищення не стирає" 's/        wipe\(path, secrets, rng\)\.map_err\(ApiError::Profile\)/        let _ = (path, secrets, rng);\n        Ok(())/'
    mut core/profile "поступ не передається" 's/    let dir = create_dir\(path, size, &slots, session\.profile_key\(\), rng, progress\)\?;/    let _ = \&progress;\n    let dir = create_dir(path, size, \&slots, session.profile_key(), rng, \&mut |_, _| {})?;/'
    mut core/profile "профіль є завжди" 's/    ProfileDir::is_created\(path\)\n/    { let _ = path; true }\n/'
    mut core/profile "зміна PIN не пише файл слотів" 's/    slots\.change_pin\(&mut session, new_pin, &pepper, rng\)\?;\n    dir\.write_slots\(&slots, rng\)\?;/    slots.change_pin(\&mut session, new_pin, \&pepper, rng)?;/'
    mut core/profile "зміна PIN приймає короткий" 's/    check_pin\(new_pin\)\?;\n    let dir = ProfileDir::open\(path, rng\)\.map_err\(\|_\| CoreError::WrongPin\)\?;\n    let \(mut slots, mut session, pepper\)/    let dir = ProfileDir::open(path, rng).map_err(|_| CoreError::WrongPin)?;\n    let (mut slots, mut session, pepper)/'
    mut core/profile "зміна PIN не прив.язана до відкритого профілю" 's/let \(mut slots, mut session, pepper\) = acting\(&dir, secrets, open_slot, current_pin\)\?;/let (mut slots, mut session, pepper) = acting(\&dir, secrets, None, current_pin)?;/'

    # Команди десктопа: стан, PIN, картки, текст, проєкція «вузлів поруч».
    mut desktop/app "строк картки будь-який" 's/        if !CARD_DAYS\.contains\(&days\) \{/        if false {/'
    mut desktop/app "текст без межі" 's/text\.trim\(\)\.is_empty\(\) \|\| text\.len\(\) > MAX_TEXT_BYTES/text.trim().is_empty()/'
    mut desktop/app "порожній текст надсилається" 's/text\.trim\(\)\.is_empty\(\) \|\| text\.len\(\) > MAX_TEXT_BYTES/text.len() > MAX_TEXT_BYTES/'
    mut desktop/app "мітка не перевіряється до додавання" 's/        qrier_core::normalize_label\(&label\)\.map_err\(\|_\| Failure::Label\)\?;\n//'
    mut desktop/app "відбиток запиту порожній" 's/Ok\(words_of\(open\.core\.request_fingerprint\(node\)\.await\?\)\)/{ let _ = (\&open, node); Ok(Vec::new()) }/'
    mut desktop/nearby "межа нещодавніх не діє" 's/        if self\.recent\.len\(\) > RECENT \{/        if false {/'
    mut desktop/nearby "роль переставлено" 's/initiator: \*role == qrier_core::run::SyncRole::Initiator,/initiator: *role != qrier_core::run::SyncRole::Initiator,/'
    mut desktop/nearby "збої з.єднання не лічаться" 's/self\.connect_failures = self\.connect_failures\.saturating_add\(1\);/let _ = self.connect_failures;/'
    mut desktop/nearby "зниклий не переходить до нещодавніх" 's/                    self\.remember\(meeting\);\n                \}\n                true/                    let _ = meeting;\n                }\n                true/'
    mut desktop/app "файл картки без межі" 's/    if bytes\.len\(\) > card::MAX_CARD_LEN \{/    if false {/'

    # Інтерфейс на iced (ADR-0084): чистий update і форматування.
    mut desktop/ui/state "PIN-и не порівнюються" 's/        if pin != repeat \{/        if false {/'
    mut desktop/ui/state "короткий PIN приймається" 's/        if pin\.0\.len\(\) < min \{/        if false {/'
    mut desktop/ui/state "згода на файл не потрібна" 's/        if needs_file && !self\.create\.consent \{/        if false {/'
    mut desktop/ui/state "запасний файл без потреби" 's/            insecure: needs_file && self\.create\.consent,/            insecure: self.create.consent,/'
    mut desktop/ui/state "розблокування двічі" 's/                if self\.unlock\.busy \{\n                    return Vec::new\(\);/                if false {\n                    return Vec::new();/'
    mut desktop/ui/state "простій у секундах" 's/idle >= Duration::from_secs\(u64::from\(self\.autolock\) \* 60\)/idle >= Duration::from_secs(u64::from(self.autolock))/'
    mut desktop/ui/state "вимкнене автоблокування діє" 's/            && self\.autolock > 0\n//'
    mut desktop/ui/state "дія не скидає відлік" 's/                self\.now = now;\n                self\.last_activity = now;/                self.now = now;/'
    mut desktop/ui/state "блокування повторюється" 's/        if self\.locking \{\n            return Vec::new\(\);/        if false {\n            return Vec::new();/'
    mut desktop/ui/state "утримання коротше" 's/now\.saturating_duration_since\(started\) >= HOLD\)/now.saturating_duration_since(started) >= HOLD \/ 2)/'
    mut desktop/ui/state "знищення двічі" 's/            && !self\.hold_fired\n        \{/        {/'
    mut desktop/ui/state "відпускання не скидає" 's/                if !self\.hold_fired \{\n                    self\.hold = None;\n/                if !self.hold_fired {\n/'
    mut desktop/ui/state "фокус не в тому полі" 's/Effect::Focus\(if info_phase == dto::Phase::NoProfile \{/Effect::Focus(if info_phase != dto::Phase::NoProfile {/'
    mut desktop/ui/state "відлік від застарілого часу" 's/                    self\.hold_pending = true;/                    self.hold = Some(self.now);/'
    mut desktop/ui/state "підказка без очікування" 's/>= DISCOVERY_GRACE\)/>= Duration::ZERO)/'
    mut desktop/ui/state "підказка в пасивному режимі" 's/            && self\.passive\(\) == Some\(false\)/            \&\& self.passive() != Some(true)/'
    mut desktop/ui/state "закрита підказка вертається" 's/            && !self\.firewall_dismissed;/;/'
    mut desktop/ui/state "межа байтів не діє" 's/            && draft\.len\(\) <= self\.max_text_bytes\(\)/            \&\& true/'
    mut desktop/ui/state "порожній текст надсилається з інтерфейсу" 's/            && !draft\.trim\(\)\.is_empty\(\)\n//'
    mut desktop/ui/state "статус повертається назад" 's/\*current = format::later_status\(\*current, status\);/*current = status;/'
    mut desktop/ui/state "чужа розмова на екрані" 's/                    if self\.main\.selected\.as_ref\(\) == Some\(&node\) \{\n                        self\.main\.history = history;/                    if true {\n                        self.main.history = history;/'
    mut desktop/ui/state "прострочену картку додано" 's/Some\(preview\) if !preview\.card\.expired && preview\.verified => \{/Some(preview) if preview.verified => {/'
    mut desktop/ui/state "відбиток запиту не просять" 's/request\.node_id == node && request\.fingerprint\.is_empty\(\)/request.node_id == node \&\& false/'
    mut desktop/ui/state "порожня відповідь затирає відбиток" 's/if !words\.is_empty\(\)\n(\s+&& let Some\(request\))/if true\n$1/'
    mut desktop/ui/state "зупинка вузла не блокує" 's/                self\.banner = Some\(message\);\n                self\.lock\(\)/                self.banner = Some(message);\n                Vec::new()/'
    mut desktop/ui/state "відкриття двічі читає все" 's/        if was_unlocked \{\n            return Vec::new\(\);/        if false {\n            return Vec::new();/'
    mut desktop/ui/state "блокування лишає вікно" 's/            self\.main = Main::default\(\);\n//'
    mut desktop/ui/state "новий PIN без повтору" 's/        if new != repeat \{\n            self\.main\.error = Some\(strings::NEW_PINS_DIFFER\.to_owned\(\)\);\n            return Vec::new\(\);\n        \}\n        self\.main\.adding_pin = true;/        if false {\n            return Vec::new();\n        }\n        self.main.adding_pin = true;/'
    mut desktop/ui/state "помилка стану не перечитує стан" 's/let state = failure\.code == "state";/let state = false;/'
    mut desktop/ui/format "статуси навпаки" 's/if rank\(next\) > rank\(current\)/if rank(next) < rank(current)/'
    mut desktop/ui/format "строк минув вище за доставлено" 's/        SentStatus::Expired => 2,/        SentStatus::Expired => 4,/'
    mut desktop/ui/format "рік без поправки на січень і лютий" 's/let year = yoe \+ era \* 400 \+ if month <= 2 \{ 1 \} else \{ 0 \};/let year = yoe + era * 400;/'
    mut desktop/ui/format "ініціали малими" 's/\.flat_map\(char::to_uppercase\)/.flat_map(char::to_lowercase)/'
    mut desktop/ui/format "назва без мітки" 's/        \.clone\(\)\n        \.unwrap_or_else\(\|\| fingerprint_name/        .clone()\n        .filter(|_| false)\n        .unwrap_or_else(|| fingerprint_name/'
    mut desktop/ui/format "зсув поясу не враховується" 's/    i64::try_from\(unix\)\.unwrap_or\(i64::MAX \/ 2\) \+ i64::from\(offset\)/    i64::try_from(unix).unwrap_or(i64::MAX \/ 2)/'
    mut desktop/ui/format "секунди дня від.ємні до 1970" 's/    let seconds = local\.rem_euclid\(86_400\);\n    format!\(\n        "\{day:02\}/    let seconds = local % 86_400;\n    format!(\n        "{day:02}/'
    mut desktop/ui/format "короткий час не для сьогодні" 's/if local\.div_euclid\(86_400\) == local_seconds\(now, now_offset\)/if local.div_euclid(86_400) != local_seconds(now, now_offset)/'
    mut desktop/ui/state "кроки підказки не розгортаються" 's/self\.firewall_details = !self\.firewall_details;/self.firewall_details = false;/'
    mut desktop/ui/state "кроки підказки лишаються після блокування" 's/            self\.firewall_details = false;\n//'
    # qrier-desktop: запити від незнайомих (ADR-0085).
    mut desktop/ui/state "запиту можна відповісти" 's/        self\.main\.pane == Pane::Chat\n            && self\.selected_contact\(\)\.is_some\(\)/        self.main.selected.is_some()/'
    mut desktop/ui/state "запит видно поза своєю панеллю" 's/        if self\.main\.pane != Pane::Request \{\n            return None;/        if false {\n            return None;/'
    mut desktop/ui/state "прийняття двічі" 's/Some\(request\) if !self\.main\.deciding => \{/Some(request) => {/'
    mut desktop/ui/state "відхилення без підтвердження" 's/Some\(request\) if self\.main\.declining && !self\.main\.deciding => \{/Some(request) if !self.main.deciding => {/'
    mut desktop/ui/state "підтвердження не відкривається" 's/                    self\.main\.declining = true;\n//'
    mut desktop/ui/state "скасування не закриває підтвердження" 's/            Message::CancelDecline => \{\n                self\.main\.declining = false;/            Message::CancelDecline => {\n                let _ = self.main.declining;/'
    mut desktop/ui/state "після прийняття не відкривається розмова" 's/(let mut effects = vec!\[Effect::LoadContacts, Effect::LoadRequests\];\n)                        effects\.extend\(self\.select\(node\)\);\n/$1/'
    mut desktop/ui/state "відхилений лишається відкритим" 's/                        if self\.main\.selected\.as_ref\(\) == Some\(&node\) \{\n                            self\.main\.selected = None;/                        if false {\n                            self.main.selected = None;/'
    mut desktop/ui/state "після відхилення список не перечитується" 's/                        vec!\[Effect::LoadRequests\]\n/                        Vec::new()\n/'
    mut desktop/ui/state "помилка лишає кнопки заблокованими" 's/(Message::RequestDeclined\(node, result\) => \{\n)                self\.main\.deciding = false;\n/$1/'
    mut desktop/ui/state "зниклий запит лишається відкритим" 's/if self\.main\.pane == Pane::Request && self\.selected_request\(\)\.is_none\(\) \{/if false {/'
    mut desktop/ui/state "нове повідомлення не перечитує запитів" 's/(                \/\/ Від незнайомого[^\n]*\n)                let mut effects = vec!\[Effect::LoadContacts, Effect::LoadRequests\];/$1                let mut effects = vec![Effect::LoadContacts];/'
    mut desktop/ui/state "повідомлення запиту читається як розмова" 's/effects\.push\(if self\.main\.pane == Pane::Request \{/effects.push(if false {/'
    mut desktop/ui/state "картка не перечитує запитів" 's/(\/\/ Картка робить запит[^\n]*\n)                    let mut effects = vec!\[Effect::LoadContacts, Effect::LoadRequests\];/$1                    let mut effects = vec![Effect::LoadContacts];/'
    mut desktop/ui/state "запити не читаються після відкриття" 's/            Effect::LoadRequests,\n            Effect::LoadMine,/            Effect::LoadMine,/'
    mut desktop/ui/state "інша панель лишає підтвердження" 's/                self\.main\.declining = false;\n                self\.main\.deleting = false;\n(                if pane != Pane::Chat \{)/$1/'
    mut desktop/ui/state "запит відкриває розмову" 's/        self\.main\.pane = Pane::Request;\n/        self.main.pane = Pane::Chat;\n/'
    mut desktop/strings "множина повідомлень без 11–14" 's/\(1, 11\) \| \(2\.\.=4, 12\.\.=14\) \| \(0 \| 5\.\.=9, _\) => "повідомлень",/(0 | 5..=9, _) => "повідомлень",/'
    mut desktop/ui/state "після відхилення — до розмов, а не до переліку" 's/                            self\.main\.pane = Pane::Requests;\n                        \}\n                        vec!\[Effect::LoadRequests\]/                            self.main.pane = Pane::Chat;\n                        }\n                        vec![Effect::LoadRequests]/'
    mut desktop/ui/state "зниклий запит — до розмов, а не до переліку" 's/                        self\.main\.pane = Pane::Requests;\n                        self\.main\.declining = false;/                        self.main.pane = Pane::Chat;\n                        self.main.declining = false;/'
    mut desktop/ui/state "порожній перелік лишається відкритим" 's/if self\.main\.pane == Pane::Requests && self\.main\.requests\.is_empty\(\) \{/if false {/'
    mut desktop/ui/state "перелік не перечитує запитів" 's/                    Pane::Requests => vec!\[Effect::LoadRequests\],/                    Pane::Requests => Vec::new(),/'
    mut cli/app "inbox показує запити" 's/        if !node\.store\(\)\.is_request\(&entry\.peer\)\? \{\n            entries\.push\(entry\);\n        \}/        let _ = node.store().is_request(\&entry.peer)?;\n        entries.push(entry);/'
    mut cli/app "accept відхиляє" 's/        Decision::Accept => node\.accept_request\(&peer, env\.now\),/        Decision::Accept => node.decline_request(\&peer, env.now),/'
    mut cli/app "requests без повідомлень" 's/            if let qrier_store::InboxItem::Message\(entry\) = item \{/            if let (true, qrier_store::InboxItem::Message(entry)) = (false, item) {/'
    mut desktop/app "подія у кур.єрів як доставлено" 's/            bundle_ids: ids\(bundle_ids\),\n            status: dto::SentStatus::WithCouriers,/            bundle_ids: ids(bundle_ids),\n            status: dto::SentStatus::Delivered,/'
    mut desktop/app "подія строк минув не пересилається" 's/        CoreEvent::Expired \{ bundle_ids \} => sink\(dto::Event::StatusChanged \{/        CoreEvent::Expired { bundle_ids } if false => sink(dto::Event::StatusChanged {/'
    mut desktop/app "подія інтерфейсу без лічильника" 's/            lamport: \*lamport,\n        \}\),/            lamport: 0,\n        }),/'
    mut lan/lib "власний анонс не ставить ознаку" 's/                self\.heard\.store\(true, Ordering::Relaxed\);\n//'
    # Знахідка №25 (гілка fix-card-reuse): оновлення картки, повтор, дублікати, сповіщення, підказка, видалення.
    mut core/node "сесія без відповіді — будь-якої картки" 's/\.find\(\|\(_, session\)\| session\.pending_prekey_id\(\) == Some\(current\)\)/.find(|(_, session)| session.pending_prekey_id().is_some() || current == current)/'
    mut core/node "повтор не надсилається" 's/        self\.resend_undelivered\(peer, sid, all, now, rng\)\?;\n//'
    # Ревізія 1 ADR-0104 (2026-11-27): повтор у сесії, яку обрано для надсилання, зокрема в сесії співрозмовника.
    mut core/node "застаріла — будь-яка без відповіді" 's/(\.filter\(\|\(_, session\)\| \{\n\s+session\n\s+\.pending_prekey_id\(\)\n\s+)\.is_some_and\(\|prekey\| prekey != current\)/${1}.is_some()/'
    mut core/node "повтор лише за трьох сесій" 's/if sessions\.len\(\) < 2 \{/if sessions.len() < 3 {/'
    mut core/node "повтор лише в новій сесії" 's/        self\.resend_undelivered\(peer, sid, all, now, rng\)\?;/        if all {\n            self.resend_undelivered(peer, sid, all, now, rng)?;\n        }/'
    mut core/node "повтор із часом повтору" 's/&message::encode\(lamport, sent_at, body\),/\&message::encode(lamport, now.max(sent_at), body),/'
    mut core/node "сповіщення про картку не лічиться" 's/report\.spent_cards_tried \+= 1;/report.spent_cards_tried += 0;/'
    mut core/node "сповіщення без перевірки сховища" 's/if self\.store\.note_card_reuse\(index\)\? \{/if { let _ = self.store.note_card_reuse(index)?; true } {/'
    mut core/node "стара сесія — і сесія нової картки" 's/\.is_some_and\(\|prekey\| prekey != current\);/.is_some_and(|prekey| prekey == prekey || prekey != current);/'
    mut core/node "стара сесія знімається одразу" 's/let cutoff = now\.saturating_sub\(STALE_SESSION_SECONDS\);/let cutoff = now;/'
    mut core/node "вікно старої сесії без годинника" 's/\(2 \* RECOGNITION_TTL_DAYS \+ CLOCK_SKEW_DAYS\) \* 86_400/(2 * RECOGNITION_TTL_DAYS) * 86_400/'
    mut core/node "підказка без перевірки відповіді" 's/\.any\(\|\(_, session\)\| !session\.awaiting_reply\(\)\)/.any(|(_, session)| !session.awaiting_reply() \&\& false)/'
    mut core/node "підказка й після ACK" 's/if outbox\.iter\(\)\.any\(\|entry\| entry\.delivered_at\.is_some\(\)\) \{/if outbox.iter().any(|entry| entry.delivered_at.is_some() \&\& false) {/'
    mut core/node "підказка одразу" 's/now\.saturating_sub\(\*sent_at\) >= NO_REPLY_HINT_SECONDS/now.saturating_sub(*sent_at) >= 0/'
    mut core/node "поріг підказки 3 доби" 's/pub const NO_REPLY_HINT_SECONDS: u64 = 4 \* 86_400;/pub const NO_REPLY_HINT_SECONDS: u64 = 3 * 86_400;/'
    mut core/node "видалення не скидає підказки" 's/self\.contact_keys\.remove\(peer\.as_bytes\(\)\);\n\s+self\.hints_epoch = None;/self.contact_keys.remove(peer.as_bytes());/'
    mut core/node "видалення неіснуючого без помилки" 's/if !self\.store\.delete_contact\(peer\)\? \{/if { let _ = self.store.delete_contact(peer)?; false } {/'
    mut core/run "повтор сповіщається" 's/        if received\.delivery\.duplicate \{\n            continue;\n        \}\n//'
    mut core/run "подія картки не надсилається" 's/    if report\.spent_cards_tried > 0 \{/    if report.spent_cards_tried > 0 \&\& false {/'
    mut core/run "підказка не в розмові" 's/items\.push\(HistoryItem::NoReply \{ since \}\);/let _ = since;/'
    mut core/run "строк за часом запису" 's/        \.expires_at\(&entry\.bundle_id\)\?\n        \.is_none_or\(\|expires_at\| now >= expires_at\)/        .expires_at(\&entry.bundle_id)?\n        .is_none_or(|_| now >= entry.sent_at.saturating_add(u64::from(node.params().direct_ttl)))/'
    mut store/session "дублікат не впізнається" 's/"SELECT mid FROM inbox WHERE peer = \?1 AND lamport = \?2 AND body = \?3 LIMIT 1"/"SELECT mid FROM inbox WHERE peer = ?1 AND lamport = ?2 AND body = ?3 LIMIT 0"/'
    mut store/session "дублікат лише за лічильником" 's/WHERE peer = \?1 AND lamport = \?2 AND body = \?3 LIMIT 1/WHERE peer = ?1 AND lamport = ?2 AND length(body) >= 0 AND length(?3) >= 0 LIMIT 1/'
    mut store/session "повтор не переносить bundle_id" 's/"UPDATE outbox SET bundle_id = \?1, sid = \?2 WHERE oid = \?3"/"UPDATE outbox SET bundle_id = bundle_id, sid = ?2 WHERE oid = ?3 AND ?1 IS NOT NULL"/'
    mut store/session@core "повтор лишає стару сесію запису" 's/"UPDATE outbox SET bundle_id = \?1, sid = \?2 WHERE oid = \?3"/"UPDATE outbox SET bundle_id = ?1, sid = sid WHERE oid = ?3 AND ?2 IS NOT NULL"/'
    mut store/history@core "запис історії без сесії" 's/body, sid\) VALUES \(\?1, \?2, \?3, \?4, \?5, \?6\)/body, sid) VALUES (?1, ?2, ?3, ?4, ?5, NULL + ?6)/'
    mut store/session "повтор не пам.ятає старого bundle" 's/"INSERT INTO outbox_resent \(bundle_id, oid\) VALUES \(\?1, \?2\) ON CONFLICT \(bundle_id\) DO NOTHING"/"SELECT ?1, ?2"/'
    mut store/session "повтор зі зміною лічильника" 's/let outgoing = seal\(&mut session, lamport, sent_at, &body\)\?;/let outgoing = seal(\&mut session, lamport + 1, sent_at, \&body)?;/'
    mut store/session "повтор доставленого" 's/WHERE bundle_id = \?1 AND delivered_at IS NULL",\n                \[&bundle_id\[\.\.\]\],/WHERE bundle_id = ?1",\n                [\&bundle_id[..]],/'
    mut store/session "повтор у чужій сесії" 's/if session\.peer\(\)\.as_bytes\(\)\[\.\.\] != peer\[\.\.\] \{/if false {/'
    mut store/session@core "видалення лишає сесії" 's/tx\.execute\("DELETE FROM sessions WHERE peer = \?1", \[key\]\)\?;\n        tx\.execute\("DELETE FROM inbox WHERE peer = \?1", \[key\]\)\?;/tx.execute("DELETE FROM inbox WHERE peer = ?1", [key])?;/'
    mut store/session@core "видалення лишає розмову" 's/        tx\.execute\("DELETE FROM inbox WHERE peer = \?1", \[key\]\)\?;\n        tx\.execute\("DELETE FROM inbox_gaps WHERE peer = \?1", \[key\]\)\?;\n        tx\.execute\("DELETE FROM conversations/        tx.execute("DELETE FROM inbox_gaps WHERE peer = ?1", [key])?;\n        tx.execute("DELETE FROM conversations/'
    mut store/session@core "видалення лишає свою історію" 's/        tx\.execute\("DELETE FROM outbox WHERE peer = \?1", \[key\]\)\?;\n        tx\.execute\(\n            "DELETE FROM own_cards/        tx.execute(\n            "DELETE FROM own_cards/'
    mut store/session@core "видалення роздає свої bundle" 's/"DELETE FROM bundles WHERE origin = 1 AND id IN/"DELETE FROM bundles WHERE origin = 2 AND id IN/'
    mut store/session@core "видалення лишає картку" 's/let card = tx\.execute\("DELETE FROM contacts WHERE node_id = \?1", \[key\]\)\?;/let card = usize::from(tx.query_row("SELECT count(*) > 0 FROM contacts WHERE node_id = ?1", [key], |row| row.get::<_, bool>(0))?);/'
    mut store/session@core "видалення неіснуючого вдається" 's/if card \+ accepted == 0 \{\n            return Ok\(false\);/if card + accepted == usize::MAX {\n            return Ok(false);/'
    mut store/session@core "видалення лишає картки його сесій" 's/            "DELETE FROM own_cards WHERE sid IN \(SELECT sid FROM sessions WHERE peer = \?1\)",/            "SELECT ?1",/'
    mut store/history "ACK старого bundle не позначає повтор" 's/AND oid = \(SELECT oid FROM outbox_resent WHERE bundle_id = \?2\)/AND oid = (SELECT oid FROM outbox_resent WHERE bundle_id = ?2 AND 0)/'
    mut store/history@core "повтор і доставлених" 's/WHERE peer = \?1 AND delivered_at IS NULL ORDER BY lamport, oid/WHERE peer = ?1 ORDER BY lamport, oid/'
    mut store/cards@core "сповіщення щоразу" 's/WHERE idx = \?1 AND peer IS NOT NULL AND reuse_noticed = 0/WHERE idx = ?1 AND peer IS NOT NULL/'
    mut store/cards@core "сповіщення й за непогашеною" 's/WHERE idx = \?1 AND peer IS NOT NULL AND reuse_noticed = 0/WHERE idx = ?1 AND reuse_noticed = 0/'
    mut store/relay@core "строк bundle — завжди в майбутньому" 's/"SELECT expires_at FROM bundles WHERE id = \?1"/"SELECT expires_at + 1000000000 FROM bundles WHERE id = ?1"/'
    mut session@core "pre-key очікування не видно" 's/let pending = self\.pending\.as_ref\(\)\?;/let pending = self.pending.as_ref().filter(|_| false)?;/'
    mut prekey@core "id pre-key картки сталий" 's/    pub const fn prekey_id\(&self\) -> PreKeyId \{\n        self\.prekey\.id\(\)/    pub const fn prekey_id(\&self) -> PreKeyId {\n        PreKeyId::from_bytes([0; 8])/'
    mut desktop/ui/state "видалення без пояснення" 's/                    Some\(contact\) if self\.main\.deleting => \{/                    Some(contact) => {/'
    mut desktop/ui/state "видалення не закриває розмову" 's/                    Ok\(\(\)\) => \{\n                        if self\.main\.selected\.as_ref\(\) == Some\(&node\) \{\n                            self\.main\.selected = None;\n                            self\.main\.history\.clear\(\);\n                        \}\n                        vec!\[Effect::LoadContacts, Effect::LoadRequests\]/                    Ok(()) => {\n                        let _ = \&node;\n                        vec![Effect::LoadContacts, Effect::LoadRequests]/'
    mut desktop/ui/state "інша розмова не закриває пояснення" 's/        self\.main\.declining = false;\n        self\.main\.deleting = false;\n        self\.main\.editing_label = None;/        self.main.declining = false;\n        self.main.editing_label = None;/'
    mut desktop/ui/state "подія картки без рядка" 's/self\.banner = Some\(strings::SPENT_CARD_TRIED\.to_owned\(\)\);/let _ = strings::SPENT_CARD_TRIED;/'
    mut desktop/app "подія картки не пересилається" 's/        CoreEvent::SpentCardTried \{ \.\. \} => sink\(dto::Event::SpentCardTried\),\n//'
    mut ffi/events "подія картки не доходить до Kotlin" 's/        CoreEvent::SpentCardTried \{ \.\. \} => Some\(NodeEvent::SpentCardTried\),\n//'
    mut cli/app "delete-contact відхиляє запит" 's/        Decision::Delete => node\.delete_contact\(&peer\),/        Decision::Delete => node.decline_request(\&peer, env.now),/'
    # Знахідка №26 (гілка fix-peer-return, ADR-0106): сусід, що повернувся, повтор анонсу, причина очікування, журнал.
    mut core/run "повернення — через remeet" 's/let wait = if self\.urgent\.contains\(\*key\) \|\| self\.returned\.contains\(\*key\) \{/let wait = if self.urgent.contains(*key) {/'
    mut core/run "повернення не позначається" 's/            self\.returned\.insert\(key\);\n//'
    mut core/run "тримач не кличе сам" 's/            if holds \{\n                self\.urgent\.insert\(key\);\n            \}\n//'
    mut core/run "завершена лишає повернення" 's/            self\.yielded\.remove\(&key\);\n            self\.returned\.remove\(&key\);\n/            self.yielded.remove(\&key);\n/'
    mut core/run "зниклий лишається поверненим" 's/        self\.yielded\.remove\(key\);\n        self\.returned\.remove\(key\);\n/        self.yielded.remove(key);\n/'
    mut core/run "причина очікування не надсилається" 's/for key in core::mem::take\(&mut peers\.fresh\) \{/for key in core::mem::take(\&mut BTreeSet::<Key>::new()) {/'
    mut core/run "поступка як правило" 's/            return Some\(if self\.yielded\.contains\(key\) \{\n                PeerWait::Yielded/            return Some(if self.yielded.contains(key) {\n                PeerWait::ByRule/'
    mut core/run "очікування без проміжку повернення" 's/let interval = if self\.urgent\.contains\(key\) \|\| self\.returned\.contains\(key\) \{/let interval = if false {/'
    mut store/relay@core "завжди є що передати" 's/"SELECT EXISTS \(SELECT 1 FROM bundles\)"/"SELECT 1"/'
    mut lan/lib "новий сусід без повтору анонсу" 's/        if fresh \{\n            self\.reannounce\(\);\n        \}\n//'
    mut lan/lib "повтор анонсу без межі" 's/        if at\.elapsed\(\) < REANNOUNCE_MIN \{\n            return;\n        \}\n//'
    mut lan/lib "повтор і пасивного" 's/        let Some\(\(info, at\)\) = &mut self\.announced else \{\n            return;\n        \};/        let Some((info, at)) = \&mut self.announced else {\n            self.reannounced += 1;\n            return;\n        };/'
    mut ffi/diagnostics "сусід без номера" 's/\*map\.entry\(\*ephemeral\)\.or_insert\(next\)/next/'
    mut ffi/diagnostics "номери не скидаються" 's/        self\.neighbours\.clear\(\);\n//'
}

# Окрема копія коду і окремий target на кожен робочий процес. Час файлів крейтів оновлюється: tar
# відновлює старий час, і cargo вважав би свіжим бінарний файл останньої мутації з постійного тому.
# Залежності лишаються в томі й не перезбираються.
prepare_tree() {
    WORKER="$1"
    WORK="/tmp/mutation-$WORKER"
    rm -rf "$WORK"
    mkdir -p "$WORK/tree"
    (cd "$ROOT" && tar --exclude=./target --exclude=./.git --exclude=./fuzz --exclude=./dist -cf - .) | (cd "$WORK/tree" && tar xf -)
    cd "$WORK/tree" || exit 1
    find crates -type f -exec touch {} +
    export CARGO_TARGET_DIR="$TARGET_ROOT/$WORKER"
    TEST_TMP="$MUTATION_TMP/$WORKER"
    INDEX=0
    PICK=0
}

# Контрольний прогін без мутацій, у тих самих умовах. Тест, близький до таймауту, дав би хибне
# виявлення на завантаженій машині, тому межа вдвічі нижча за таймаут.
control() {
    prepare_tree 0
    local crate results failed slowest seconds tight start
    for crate in $CRATES; do
        note "control start $crate"
        start=$SECONDS
        if ! build_tests "$crate"; then
            note "control failed: $crate не збирається"
            echo "$BUILD_LOG" | tail -20 >&2
            return 1
        fi
        note "control $crate збірка=$((SECONDS - start))s"
        results="$(run_tests "$crate")"
        if [ -z "$results" ]; then
            note "control failed: $crate не має тестів"
            return 1
        fi
        failed="$(echo "$results" | awk '$1 != 0')"
        slowest="$(echo "$results" | sort -k2,2n | tail -1)"
        seconds="$(echo "$slowest" | cut -d' ' -f2)"
        note "control $crate тестів=$(echo "$results" | wc -l) разом=$((SECONDS - start))s найповільніший=${seconds}s $(echo "$slowest" | cut -d' ' -f3)"
        if [ -n "$failed" ]; then
            note "control failed: $(echo "$failed" | tr '\n' ';')"
            return 1
        fi
        tight="$(echo "$results" | awk '$2 * 2 > $4 { print $3 " " $2 "s із " $4 "s" }')"
        if [ -n "$tight" ]; then
            note "control failed: тест близький до таймауту, підніміть межу: $(echo "$tight" | tr '\n' ';')"
            return 1
        fi
    done
}

worker() {
    prepare_tree "$1"
    MINE=0
    # Прогрів: новий том збирає OpenSSL і SQLCipher, цей час не належить першій мутації процесу.
    local crate start=$SECONDS
    if [ ! -e "$DISK_STOP" ] && disk_ok "прогрів процесу $WORKER"; then
        for crate in $CRATES; do
            build_tests "$crate" || note "прогрів worker=$WORKER: $crate не зібрався"
        done
        WARM_KIB="$(du -sk "$CARGO_TARGET_DIR" 2> /dev/null | cut -f1)"
    fi
    note "прогрів worker=$WORKER $((SECONDS - start))s target=$((${WARM_KIB:-0} / 1024))МіБ"
    mutations
}

# Продовження прогону (рішення власника 2026-11-26): MUTATION_RESUME — файл результату попереднього
# прогону, повний або dist/mutation-partial.txt перерваного. Ключ — «модуль|назва» (у списку унікальний).
# - Той самий commit: переносяться всі кінцеві стани (caught, kat-only, survived, nocompile, notapplied);
#   виконуються stopped і ті, яких у файлі немає.
# - Інший commit — лише з явним MUTATION_RESUME_COMMIT, що збігається з commit файлу, і лише якщо від
#   нього в crates/ рядки тільки додано (нові тести не скасовують виявлення). Тоді переноситься лише
#   caught, а мутації, рядок яких у цьому списку змінився між commit, виконуються знову.
# Незакомічені зміни в crates/ продовження не допускають.
declare -A KEEP=()
RESUME_NOTE=""
load_resume() {
    local from="$1" old_commit line module state name count tests keep_states key added
    local -A relisted=()
    if [ ! -f "$from" ]; then
        echo "MUTATION_RESUME: файлу $from немає" >&2
        return 1
    fi
    old_commit="$(sed -n 's/^# commit=\([0-9a-f]*\).*/\1/p' "$from" | head -1)"
    if [ -z "$old_commit" ]; then
        echo "MUTATION_RESUME: у $from немає рядка «# commit=»" >&2
        return 1
    fi
    if [ "$DIRTY" -ne 0 ]; then
        echo "MUTATION_RESUME: у crates/ є незакомічені зміни ($DIRTY файлів), продовження не допускається" >&2
        return 1
    fi
    keep_states='^(caught|kat-only|survived|nocompile|notapplied)$'
    if [ "$old_commit" != "$COMMIT" ]; then
        if [ -z "${MUTATION_RESUME_COMMIT:-}" ] || [ "${#MUTATION_RESUME_COMMIT}" -lt 7 ] || [[ "$old_commit" != "$MUTATION_RESUME_COMMIT"* ]]; then
            echo "MUTATION_RESUME: файл зроблено на $old_commit, а зараз $COMMIT; щоб усе ж продовжити, задайте MUTATION_RESUME_COMMIT=${old_commit:0:7}" >&2
            return 1
        fi
        if ! git -c safe.directory='*' cat-file -e "$old_commit^{commit}" 2> /dev/null; then
            echo "MUTATION_RESUME: commit $old_commit не знайдено в репозиторії" >&2
            return 1
        fi
        local removed
        removed="$(git -c safe.directory='*' diff --numstat "$old_commit" HEAD -- crates | awk '$2 != 0 { print $3 }')"
        if [ -n "$removed" ]; then
            echo "MUTATION_RESUME: від $old_commit у crates/ змінено або видалено рядки, перенесені результати недійсні: $(echo "$removed" | tr '\n' ' ')" >&2
            return 1
        fi
        added="$(git -c safe.directory='*' diff --numstat "$old_commit" HEAD -- crates | awk '{ printf "%s +%s; ", $3, $1 }')"
        keep_states='^caught$'
        while IFS= read -r key; do
            relisted["$key"]=1
        done < <(git -c safe.directory='*' diff "$old_commit" HEAD -- docs/research/mutation/run.sh \
            | sed -n 's/^[-+]    mut \([^ ]*\) "\([^"]*\)".*/\1|\2/p' | sed 's/@[^|]*|/|/')
    fi
    local kept=0
    while IFS= read -r line; do
        [[ "$line" == \#* ]] && continue
        IFS='|' read -r _ module state name count tests <<< "$line"
        [ -n "$name" ] || continue
        key="$module|$name"
        if [[ "$state" =~ $keep_states ]] && [ -z "${relisted["$key"]+x}" ]; then
            KEEP["$key"]="$state|$count|$tests"
            kept=$((kept + 1))
        fi
    done < "$from"
    RESUME_NOTE="продовження з $from (commit=$old_commit): перенесено $kept, стани ${keep_states}, у списку змінено ${#relisted[@]}${added:+, у crates/ додано: $added}"
}

header() {
    echo "# мутаційна перевірка"
    echo "# commit=$COMMIT змінених файлів у crates=$DIRTY rustc=$(rustc --version) таймаут тесту=${TEST_TIMEOUT}s"
    if [ -n "$RESUME_NOTE" ]; then
        echo "# $RESUME_NOTE"
    fi
    echo "# індекс|модуль|стан|мутація|кількість тестів|тести"
}

if [ -n "${MUTATION_RESUME:-}" ]; then
    load_resume "$MUTATION_RESUME" || exit 1
fi
if [ -n "${MUTATION_SINCE:-}" ]; then
    load_since "$MUTATION_SINCE" || exit 1
fi

PLAN=1
INDEX=0
SELECTED="$(mutations)"
PLAN=0
KEPT_LINES="$(echo "$SELECTED" | sed -n 's/^keep|//p')"
SELECTED="$(echo "$SELECTED" | sed -n 's/^run|//p')"
TOTAL="$(echo "$SELECTED" | grep -c .)"
KEPT="$(echo "$KEPT_LINES" | grep -c .)"
CRATES="$(echo "$SELECTED" | sort -u)"
if [ "$TOTAL" -eq 0 ] && [ "$KEPT" -eq 0 ]; then
    # Гілка без зміненого коду Rust і без нових мутацій: швидкому рівню нічого мутувати, це не помилка.
    if [ -n "${MUTATION_SINCE:-}" ]; then
        echo "MUTATION_SINCE=$MUTATION_SINCE: нових і змінених мутацій немає"
        exit 0
    fi
    echo "MUTATION_ONLY не вибрав жодної мутації" >&2
    exit 1
fi
# MUTATION_PLAN_ONLY=1: лише показати, скільки мутацій буде виконано й перенесено, нічого не збираючи.
if [ -n "${MUTATION_PLAN_ONLY:-}" ]; then
    echo "виконати: $TOTAL, перенести: $KEPT${RESUME_NOTE:+ ($RESUME_NOTE)}"
    echo "$SELECTED" | grep . | sort | uniq -c
    exit 0
fi
: > "$PROGRESS"
STARTED=$(date -u +%Y%m%dT%H%M%SZ)
note "begin всього=$TOTAL перенесено=$KEPT commit=$COMMIT змінених=$DIRTY workers=$WORKERS jobs=$JOBS таймаут_тесту=${TEST_TIMEOUT}s target=$TARGET_ROOT результат=$OUT${MUTATION_SINCE:+ since=$MUTATION_SINCE}"
if [ -n "$RESUME_NOTE" ]; then
    note "$RESUME_NOTE"
fi
# Неповний файл результату: заголовок і перенесені рядки зараз, решта — щойно мутацію завершено.
{
    header
    if [ "$KEPT" -gt 0 ]; then
        echo "$KEPT_LINES"
    fi
} > "$PARTIAL"
# Найбільша зайнята пам'ять каталогу тестів: сталий розмір файлів помножено на кількість тестів.
mkdir -p "$MUTATION_TMP"
# Найменша MemAvailable ВМ за прогін — для оцінки запасу пам'яті (каталоги збірки на tmpfs).
(
    peak=0
    low=""
    while sleep 2; do
        used="$(df -m --output=used "$MUTATION_TMP" | tail -1 | tr -d ' ')"
        if [ "$used" -gt "$peak" ]; then
            peak="$used"
            echo "$peak" > /tmp/mutation-peak
        fi
        if [ "$TARGET_FSTYPE" = tmpfs ]; then
            target_used="$(df -m --output=used "$TARGET_ROOT" | tail -1 | tr -d ' ')"
            if [ "$target_used" -gt "$(cat /tmp/mutation-target-peak 2> /dev/null || echo 0)" ]; then
                echo "$target_used" > /tmp/mutation-target-peak
            fi
        fi
        avail="$(awk '/^MemAvailable:/ { print int($2 / 1024) }' /proc/meminfo)"
        if [ -z "$low" ] || [ "$avail" -lt "$low" ]; then
            low="$avail"
            echo "$low" > /tmp/mutation-memlow
        fi
    done
) > /dev/null 2>&1 &
SAMPLER=$!
trap 'kill "$SAMPLER" 2> /dev/null' EXIT
rm -f "$DISK_STOP"
if [ "$TOTAL" -gt 0 ]; then
    if ! disk_ok "мутаційний прогін, мутацій: $TOTAL"; then
        exit 1
    fi
    if ! (control); then
        echo "Контрольний прогін не пройшов, див. $PROGRESS" >&2
        exit 1
    fi
fi

{
    header
    {
        if [ "$KEPT" -gt 0 ]; then
            echo "$KEPT_LINES"
        fi
        if [ "$TOTAL" -gt 0 ]; then
            for id in $(seq 0 $((WORKERS - 1))); do
                worker "$id" &
            done
        fi
    } | sort -t'|' -k1,1n
} > "$OUT"
note "finished найбільше_в_пам'яті=$(cat /tmp/mutation-peak 2> /dev/null)МіБ найбільше_каталогів_збірки_tmpfs=$(cat /tmp/mutation-target-peak 2> /dev/null || echo 0)МіБ найменше_MemAvailable=$(cat /tmp/mutation-memlow 2> /dev/null)МіБ"
STOPPED=0
if [ -e "$DISK_STOP" ]; then
    STOPPED=1
    echo "# ЗУПИНЕНО: $(stop_reason) (tools/disk-guard.sh, MUTATION_MEM_MIN_GIB); рядки stopped не виконувались; продовження: just mutation-resume $OUT" >> "$OUT"
    note "ЗУПИНЕНО: $(stop_reason); результат неповний, продовження: just mutation-resume $OUT"
fi

# Кожен прогін лишає свої файли, навіть проміжний (mutation-testing.md, «Збереження прогонів»).
# Прогін із клону задає MUTATION_ARCHIVE у каталог, що переживе контейнер.
ARCHIVE="${MUTATION_ARCHIVE:-$ROOT/docs/research/data}"
RUN_NAME="${MUTATION_RUN_NAME:-all}"
mkdir -p "$ARCHIVE"
# Ім'я містить commit і час початку, тому новий прогін нічого не перезаписує (правило власника).
PREFIX="$ARCHIVE/mutation-$RUN_NAME-${COMMIT:0:7}"
RUN=1
while compgen -G "$PREFIX-run$RUN.txt" > /dev/null || compgen -G "$PREFIX-*-run$RUN.txt" > /dev/null; do
    RUN=$((RUN + 1))
done
cp "$OUT" "$PREFIX-$STARTED-run$RUN.txt"
cp "$PROGRESS" "$PREFIX-$STARTED-run$RUN-progress.txt"
echo "Збережено: $PREFIX-$STARTED-run$RUN.txt"

echo "Результат: $OUT"
grep -v '^#' "$OUT" | cut -d'|' -f2,3 | sort | uniq -c
if [ "$STOPPED" -eq 1 ]; then
    echo "ЗУПИНЕНО: $(stop_reason) (поріг tools/disk-guard.sh або MUTATION_MEM_MIN_GIB); прогін неповний, див. $PROGRESS. Звільніть місце чи пам'ять і продовжіть: just mutation-resume $OUT" >&2
    exit 2
fi
