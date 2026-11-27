#!/usr/bin/env bash
# Рівні перевірок (рішення власника 2026-11-27, AGENTS.md §8, «Рівні перевірок»): just tier-fast | tier-full | tier-release.
# Запуск на хості (Windows — з Git Bash через just, Linux — з bash): рецепти, яким потрібен контейнер, ідуть через
# docker compose, а test-windows — на Windows-хості. Кожен крок має свій журнал і час; підсумок — у кінці й у файлі
# dist/tier/<рівень>-<commit>-<час>.txt. Перший червоний крок зупиняє рівень (TIER_KEEP_GOING=1 — іти далі).
#
#   швидкий  — just check; мутації нового й зміненого коду (MUTATION_SINCE); test-windows, якщо зачеплено ядро, сховище,
#              keystore, транспорт чи десктоп; ffi-test і android-check, якщо зачеплено місток чи Android. Зміни
#              рахуються від TIER_BASE (типово merge-base з master), разом із незакоміченими.
#   повний   — just ci, ffi-test, android-check, test-windows, S1 (побайтово з базовою), повні мутації, фаззинг усіх
#              цілей по TIER_FUZZ_SECONDS (600).
#   випускний — повний із фаззингом по 3600 с, build-repro, android-apk-repro.
set -uo pipefail

level="${1:?рівень: fast, full або release}"
case "$level" in
    fast | full | release) ;;
    *)
        echo "невідомий рівень: $level (fast, full, release)" >&2
        exit 2
        ;;
esac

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

dc() {
    docker compose "$@"
}

fmt_time() {
    printf '%d:%02d:%02d' $(($1 / 3600)) $(($1 % 3600 / 60)) $(($1 % 60))
}

print_summary() {
    {
        echo "# рівень $level, гілка $branch, commit $commit, від $stamp${base:+, зміни від ${base:0:7}}"
        printf '%-22s %-10s %9s  %s\n' "крок" "стан" "час" "журнал або причина"
        for row in "${rows[@]}"; do
            IFS='|' read -r name state secs note <<< "$row"
            printf '%-22s %-10s %9s  %s\n' "$name" "$state" "$(fmt_time "$secs")" "$note"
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
    if [ "$code" -eq 0 ]; then
        rows+=("$name|зелений|$((SECONDS - start))|$log")
    else
        rows+=("$name|червоний|$((SECONDS - start))|код $code, $log")
        failed=1
        tail -20 "$log"
    fi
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

disk() {
    bash tools/disk-report.sh
}

check() {
    dc run --rm -T dev just check
}

mutation_since() {
    dc run --rm -T -e MUTATION_SINCE="$base" -e MUTATION_RUN_NAME="tier-$branch" dev just mutation dist/mutation-tier-fast.txt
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
    local out=dist/sim/s1-100x7 run
    dc run --rm -T dev just sim tests/sim/scenarios/s1-100x7.toml "$out" || return 1
    run="$(ls -td "$out"/run-"$commit"*/ 2> /dev/null | head -1)"
    if [ -z "$run" ]; then
        echo "немає каталогу прогону S1 для $commit у $out" >&2
        return 1
    fi
    echo "прогін: $run"
    dc run --rm -T dev just s1-check "${run%/}"
}

fuzz_all() {
    dc run --rm -T dev just fuzz-all "$1"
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
        fuzz_seconds="${TIER_FUZZ_SECONDS:-600}"
        if [ "$level" = release ]; then
            fuzz_seconds="${TIER_FUZZ_SECONDS:-3600}"
        fi
        step disk disk
        step ci ci
        step ffi-test ffi_test
        step android-check android_check
        if [ "$windows" -eq 1 ]; then
            step test-windows test_windows
        else
            skip test-windows "хост не Windows: запустіть на Windows-хості"
            incomplete=1
        fi
        step s1 s1
        step disk-2 disk
        step mutation-full mutation_full
        step fuzz-all fuzz_all "$fuzz_seconds"
        if [ "$level" = release ]; then
            step build-repro just build-repro
            step android-apk-repro just android-apk-repro
        fi
        ;;
esac

if [ "$failed" -ne 0 ] || [ "$incomplete" -ne 0 ]; then
    exit 1
fi
