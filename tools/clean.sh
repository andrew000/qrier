#!/usr/bin/env bash
# Прибирає з теки репозиторію все, що можна відтворити: збірки, журнали, результати прогонів, — щоб теку можна було
# спокійно архівувати. Запуск на хості: just clean; just clean dry — лише показати, що буде видалено.
#
# Видаляється лише за явним переліком нижче, а не «все ігнороване»: серед ігнорованого бувають бази вузла (*.db) і
# налаштування машини (.env). Шлях, у якому є хоч один відстежуваний файл, не видаляється ніколи. Що ігнороване
# лишилось, скрипт показує в кінці.
#
# Лишається навмисно:
# - dist/sim-raw* — архіви сирих даних симулятора: у git їх немає (docs/research/data/sim/README.md);
# - dist/diag-* — журнали діагностики з пристроїв власника; dist/resume-note.md — нотатка про стан роботи;
# - fuzz/artifacts з файлами — знайдені падіння; .env і .idea — налаштування машини;
# - робочі дерева git із незакоміченим.
# Томів, образів і контейнерів Docker скрипт не чіпає (just mutation-clean, just android-clean, just docker-prune).
set -uo pipefail
shopt -s nullglob dotglob

mode="${1:-}"
case "$mode" in
    "" | dry) ;;
    *)
        echo "невідомий режим: $mode (без аргументу — видалити, dry — лише показати)" >&2
        exit 2
        ;;
esac

cd "$(dirname "$0")/.." || exit 1
if [ ! -f justfile ] || [ ! -d .git ]; then
    echo "це не корінь репозиторію: $PWD" >&2
    exit 1
fi
# Робочі дерева git записано шляхами хоста: з контейнера вони здаються зниклими.
if [ -f /.dockerenv ]; then
    echo "just clean запускається на хості, а не в контейнері" >&2
    exit 1
fi
# Контейнер Qrier, що працює, пише в dist/ і android/: прибирати під ним не можна.
running="$(docker ps -q --filter label=com.docker.compose.project=qrier 2> /dev/null || true)"
if [ -n "$running" ] && [ "$mode" != dry ]; then
    echo "працює контейнер Qrier (docker ps): дочекайтеся кінця прогону або зупиніть його" >&2
    exit 1
fi

failed=0

files_in() {
    find "$1" -type f 2> /dev/null | wc -l
}

# remove <шлях>: видаляє шлях, якщо він є й у ньому немає відстежуваних файлів.
remove() {
    local path="$1"
    [ -e "$path" ] || [ -L "$path" ] || return 0
    if [ -n "$(git ls-files -- "$path" | head -1)" ]; then
        echo "ПРОПУЩЕНО $path: там є відстежувані файли" >&2
        failed=1
        return 0
    fi
    printf '%8s файлів %7s  %s\n' "$(files_in "$path")" "$(du -sh "$path" 2> /dev/null | cut -f1)" "$path"
    [ "$mode" != dry ] || return 0
    if ! rm -rf -- "$path"; then
        echo "НЕ ВИДАЛЕНО $path: файл, мабуть, зайнятий іншою програмою" >&2
        failed=1
    fi
}

echo "було файлів у теці: $(files_in .)"
if [ "$mode" = dry ]; then
    echo "лише показ, нічого не видаляється:"
fi

# Збірки Rust, vendor, фаззинг
remove target
remove vendor
remove fuzz/target
remove fuzz/coverage

# Збірки Android і JVM-тестів прив'язок
for dir in android android/app android/bindings-test android/lint-rules; do
    remove "$dir/build"
    remove "$dir/.gradle"
    remove "$dir/.kotlin"
done

# Дослідницькі проби: завантажені джерела й збірки (повертає fetch.sh)
for path in spikes/*/target spikes/sqlcipher-ltc/{src,out,out-msvc,ltc/qrier-store,ltc/Cargo.lock,openssl/Cargo.lock} spikes/sqlcipher-ltc/*.log; do
    remove "$path"
done

while IFS= read -r path; do
    remove "$path"
done < <(find . \( -path ./.git -o -path ./.claude -o -path ./target -o -path ./dist \) -prune -o -type d -name __pycache__ -print)

# dist/: усе, крім невідтворюваного
loose=()
for path in dist/*; do
    case "$path" in
        dist/sim-raw* | dist/diag-* | dist/resume-note.md) ;;
        *)
            if [ -d "$path" ] && [ ! -L "$path" ]; then
                remove "$path"
            else
                loose+=("$path")
            fi
            ;;
    esac
done
# Окремі файли dist/ (журнали, звіти) — одним рядком: їх сотні.
if [ "${#loose[@]}" -gt 0 ]; then
    if [ -n "$(git ls-files -- dist | head -1)" ]; then
        echo "ПРОПУЩЕНО файли dist/: там є відстежувані" >&2
        failed=1
    else
        printf '%8s файлів %7s  %s\n' "${#loose[@]}" "$(du -ch "${loose[@]}" | tail -1 | cut -f1)" "dist/ (журнали й звіти)"
        if [ "$mode" != dry ] && ! rm -f -- "${loose[@]}"; then
            failed=1
        fi
    fi
fi

# Робочі дерева сесій у .claude/worktrees: гілка й коміти лишаються в git. Без --force git відмовляє, якщо в дереві є
# незакомічене або його заблоковано, — тоді воно лишається.
for path in .claude/worktrees/*/; do
    path="${path%/}"
    if [ ! -e "$path/.git" ]; then
        continue
    fi
    printf '%8s файлів %7s  %s (робоче дерево git)\n' "$(files_in "$path")" "$(du -sh "$path" | cut -f1)" "$path"
    if [ -n "$(git -C "$path" status --porcelain --ignored)" ]; then
        echo "ЛИШЕНО $path: у ньому є незакомічені або ігноровані файли" >&2
        continue
    fi
    if [ "$mode" != dry ] && ! git worktree remove "$path"; then
        echo "ЛИШЕНО $path: git відмовив" >&2
        failed=1
    fi
done

if [ "$mode" != dry ]; then
    for dir in fuzz/artifacts .claude dist; do
        [ ! -d "$dir" ] || find "$dir" -depth -type d -empty -delete
    done
    # Тисячі окремих об'єктів git — в один пакунок; недосяжні об'єкти не видаляються.
    git gc --quiet --no-prune || failed=1
fi

if [ "$mode" = dry ]; then
    echo "видалити: just clean"
else
    echo "стало файлів у теці: $(files_in .), $(du -sh . 2> /dev/null | cut -f1); з них у git — $(git ls-files | wc -l)"
    echo "ігноровані файли, що лишились (так і має бути):"
    git status --short --ignored | sed -n 's/^!! /  /p'
    if [ -e target ]; then
        echo "УВАГА: target/ з'явився знову — у нього пише cargo чи IDE (RustRover). Закрийте їх і повторіть just clean." >&2
        failed=1
    fi
fi
exit "$failed"
