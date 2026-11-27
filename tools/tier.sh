#!/usr/bin/env bash
# Рівні перевірок (рішення власника 2026-11-27, AGENTS.md §8, «Рівні перевірок»): just tier-fast | tier-full | tier-release.
# Запуск на хості (Windows — з Git Bash через just, Linux — з bash): рецепти, яким потрібен контейнер, ідуть через
# docker compose, а test-windows — на Windows-хості. Кожен крок має свій журнал і час; підсумок — у кінці й у файлі
# dist/tier/<рівень>-<commit>-<час>.txt. Перший червоний крок зупиняє рівень (TIER_KEEP_GOING=1 — іти далі).
#
#   швидкий  — just check; мутації нового й зміненого коду (MUTATION_SINCE); test-windows, якщо зачеплено ядро, сховище,
#              keystore, транспорт чи десктоп; ffi-test і android-check, якщо зачеплено місток чи Android.
#   повний   — just ci, ffi-test, android-check, test-windows, S1 (побайтово з базовою; у фоні, паралельно з рештою),
#              мутації нового й зміненого коду, фаззинг лише цілей змінених крейтів по TIER_FUZZ_SECONDS (600).
#   випускний — повний, а замість вибраних — повні мутації й фаззинг усіх цілей по 3600 с; build-repro, android-apk-repro.
#              Лише на слово власника «проганяй довге» (рішення 2026-11-27): TIER_LONG=1.
# Зміни рахуються від TIER_BASE (типово merge-base з master, тобто від останнього злиття в master), разом із
# незакоміченими.
set -uo pipefail

level="${1:?рівень: fast, full або release}"
case "$level" in
    fast | full | release) ;;
    *)
        echo "невідомий рівень: $level (fast, full, release)" >&2
        exit 2
        ;;
esac
if [ "$level" = release ] && [ "${TIER_LONG:-}" != 1 ]; then
    echo "випускний рівень (повні мутації, годинний фаззинг) — лише на слово власника «проганяй довге»: TIER_LONG=1 just tier-release" >&2
    exit 2
fi

cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
commit="$(git rev-parse --short HEAD)"
branch="$(git rev-parse --abbrev-ref HEAD)"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
dir="dist/tier/$level-$commit-$stamp"
mkdir -p "$dir"
summary="$dir.txt"
base="${TIER_BASE:-$(git merge-base HEAD master)}"
keep_going="${TIER_KEEP_GOING:-0}"
windows=0
case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) windows=1 ;;
esac

rows=()
failed=0
# Крок, який цей хост виконати не може (test-windows на Linux): рівень не зелений, але решта кроків іде.
incomplete=0
total_start=$SECONDS
background_pid=""

dc() {
    docker compose "$@"
}

fmt_time() {
    printf '%d:%02d:%02d' $(($1 / 3600)) $(($1 % 3600 / 60)) $(($1 % 60))
}

print_summary() {
    {
        echo "# рівень $level, гілка $branch, commit $commit, від $stamp${base:+, зміни від ${base:0:7}}"
        printf '%-22s %-12s %9s  %s\n' "крок" "стан" "час" "журнал або причина"
        for row in "${rows[@]}"; do
            IFS='|' read -r name state secs note <<< "$row"
            printf '%-22s %-12s %9s  %s\n' "$name" "$state" "$(fmt_time "$secs")" "$note"
        done
        echo "разом: $(fmt_time $((SECONDS - total_start)))"
    } | tee "$summary"
    echo "підсумок: $summary"
}
trap print_summary EXIT

# step <назва> <команда…>: виконує крок, пише журнал і рядок підсумку. Червоний крок зупиняє рівень.
step() {
    local name="$1" log="$dir/$1.log" start=$SECONDS code=0
    shift
    if [ "$failed" -ne 0 ] && [ "$keep_going" != 1 ]; then
        rows+=("$name|не почато|0|після червоного кроку")
        return 0
    fi
    echo "== $(date -u +%T) $name: $*"
    "$@" > "$log" 2>&1 || code=$?
    record "$name" "$code" $((SECONDS - start)) "$log"
}

record() {
    local name="$1" code="$2" secs="$3" log="$4"
    if [ "$code" -eq 0 ]; then
        rows+=("$name|зелений|$secs|$log")
    else
        rows+=("$name|червоний|$secs|код $code, $log")
        failed=1
        tail -20 "$log"
    fi
}

# background <назва> <команда…>: крок у фоні, паралельно з рештою (один на рівень); join_background чекає на нього.
background() {
    local name="$1"
    shift
    background_name="$name"
    background_start=$SECONDS
    echo "== $(date -u +%T) $name (у фоні): $*"
    (
        start=$SECONDS
        "$@" > "$dir/$name.log" 2>&1
        echo $? > "$dir/$name.code"
        # Власний час кроку, а не до кінця рівня.
        echo $((SECONDS - start)) > "$dir/$name.secs"
    ) &
    background_pid=$!
}

join_background() {
    [ -n "$background_pid" ] || return 0
    wait "$background_pid"
    record "$background_name" "$(cat "$dir/$background_name.code" 2> /dev/null || echo 1)"         "$(cat "$dir/$background_name.secs" 2> /dev/null || echo $((SECONDS - background_start)))" "$dir/$background_name.log"
    background_pid=""
}

skip() {
    rows+=("$1|пропущено|0|$2")
}

# Змінені файли від base, разом із робочим деревом.
changed="$( (git diff --name-only "$base"; git ls-files --others --exclude-standard) | sort -u)"
touches() {
    echo "$changed" | grep -Eq "$1"
}
platform_re='^(crates/qrier-(core|store|keystore|transport|transport-lan|desktop)/|Cargo\.(toml|lock)$)'
bridge_re='^(crates/qrier-ffi(-bindgen)?/|android/bindings-test/)'
android_re='^(android/|crates/qrier-ffi/)'

# Цілі фаззингу змінених крейтів: префікс назви цілі — крейт (bundle_ → qrier-bundle тощо), плюс змінені самі цілі.
fuzz_targets() {
    local target prefix crate
    for target in $(ls fuzz/fuzz_targets | sed -n 's/\.rs$//p'); do
        prefix="${target%%_*}"
        case "$prefix" in
            bundle) crate=qrier-bundle ;;
            core) crate=qrier-core ;;
            crypto) crate=qrier-crypto ;;
            lan) crate=qrier-transport-lan ;;
            sync) crate=qrier-sync ;;
            *) crate="" ;;
        esac
        if { [ -n "$crate" ] && touches "^crates/$crate/"; } || touches "^fuzz/fuzz_targets/$target\.rs$"; then
            echo "$target"
        fi
    done
}

disk() {
    bash tools/disk-report.sh
}

check() {
    dc run --rm -T dev just check
}

mutation_since() {
    dc run --rm -T -e MUTATION_SINCE="$base" -e MUTATION_RUN_NAME="tier-$branch" dev just mutation "dist/mutation-tier-$level.txt"
}

mutation_full() {
    dc run --rm -T dev just mutation dist/mutation-tier-full.txt
}

test_windows() {
    just test-windows
}

ffi_test() {
    just ffi-test
}

android_check() {
    just android-check
}

ci() {
    dc run --rm -T ci just ci
}

s1() {
    # Симулятор кладе прогін у <каталог>/<назва сценарію>/run-<commit>-<час>.
    local out=dist/sim run
    # Окремий каталог збірки: інакше збірка симулятора чекала б на блокування тому cargo-target, поки йде ci.
    dc run --rm -T -e CARGO_TARGET_DIR=/cargo-target/tier-s1 dev just sim tests/sim/scenarios/s1-100x7.toml "$out" || return 1
    run="$(ls -td "$out"/s1-100x7/run-"$commit"*/ 2> /dev/null | head -1)"
    if [ -z "$run" ]; then
        echo "немає каталогу прогону S1 для $commit у $out/s1-100x7" >&2
        return 1
    fi
    echo "прогін: $run"
    dc run --rm -T dev just s1-check "${run%/}"
}

# Цілі по одній на ядро, до 12 одночасно: повний рівень бере їх небагато, і всі вкладаються в один проміжок.
fuzz_some() {
    local count jobs
    count="$(echo $2 | wc -w)"
    jobs=$((count > 0 && count < 12 ? count : 12))
    dc run --rm -T dev just fuzz-all "$1" "$jobs" "$2"
}

case "$level" in
    fast)
        step disk disk
        step check check
        if touches '^(crates/|docs/research/mutation/run\.sh$)'; then
            step mutation-new mutation_since
        else
            skip mutation-new "немає змін у crates/ і в списку мутацій"
        fi
        if touches "$platform_re"; then
            if [ "$windows" -eq 1 ]; then
                step test-windows test_windows
            else
                skip test-windows "зачеплено платформні крейти, але хост не Windows: запустіть на Windows-хості"
                incomplete=1
            fi
        else
            skip test-windows "ядро, сховище, keystore, транспорт і десктоп не зачеплено"
        fi
        if touches "$bridge_re" || touches "$android_re"; then
            step ffi-test ffi_test
            step android-check android_check
        else
            skip ffi-test "місток і Android не зачеплено"
            skip android-check "місток і Android не зачеплено"
        fi
        # Винятки, що йдуть повним рівнем одразу, не чекаючи пачки (AGENTS.md §8).
        if touches '^(crates/qrier-(crypto|bundle|sync)/|crates/qrier-store/src/schema|crates/qrier-transport(-lan)?/|android/app/src/main/.*/(NetworkGate|NodeService)\.kt$)'; then
            rows+=("виняток|повний одразу|0|зачеплено криптографію, формат на дроті, схему сховища чи правила мережі")
        fi
        ;;
    full | release)
        step disk disk
        # S1 однопотоковий і йде ~50 хв: у фоні, поки решта займає інші ядра.
        if [ "$failed" -eq 0 ]; then
            background s1 s1
        fi
        step ci ci
        step ffi-test ffi_test
        step android-check android_check
        if [ "$windows" -eq 1 ]; then
            step test-windows test_windows
        else
            skip test-windows "хост не Windows: запустіть на Windows-хості"
            incomplete=1
        fi
        if [ "$level" = full ]; then
            if touches '^(crates/|docs/research/mutation/run\.sh$)'; then
                step mutation-new mutation_since
            else
                skip mutation-new "немає змін у crates/ і в списку мутацій"
            fi
            targets="$(fuzz_targets | tr '\n' ' ')"
            if [ -n "${targets// /}" ]; then
                step fuzz-changed fuzz_some "${TIER_FUZZ_SECONDS:-600}" "$targets"
            else
                skip fuzz-changed "цілей змінених крейтів немає"
            fi
        else
            step disk-2 disk
            step mutation-full mutation_full
            step fuzz-all fuzz_some "${TIER_FUZZ_SECONDS:-3600}" ""
        fi
        join_background
        if [ "$level" = release ]; then
            step build-repro just build-repro
            step android-apk-repro just android-apk-repro
        fi
        ;;
esac

if [ "$failed" -ne 0 ] || [ "$incomplete" -ne 0 ]; then
    exit 1
fi
