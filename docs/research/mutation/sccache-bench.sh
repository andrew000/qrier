#!/usr/bin/env bash
# Вимірює користь sccache для мутаційної перевірки. Одна мутація в один процес і чотири мутації в чотири.
# Запуск у контейнері: docker compose run --rm -T dev bash docs/research/mutation/sccache-bench.sh
# УВАГА: очищує томи mutation-target і sccache. Результат: docs/research/data/mutation-sccache.txt
set -u

OUT="${1:-docs/research/data/mutation-sccache.txt}"
PROGRESS=dist/sccache-progress.txt
RESULT=/tmp/sccache-mutation.txt
export MUTATION_PROGRESS="$PROGRESS"
ONE='^store/inbox\|дірка не створюється$'
FOUR='^store/sweep\|(дірки не очищаються|сесії без руху не обробляються|more не бачить дірок|more не бачить сесій)$'

scenario() {
    local name="$1" workers="$2" only="$3" wrapper="$4" clean_target="$5" clean_cache="$6" start
    [ "$clean_target" = yes ] && rm -rf /mutation-target/*
    if [ "$clean_cache" = yes ]; then
        sccache --stop-server > /dev/null 2>&1
        rm -rf /sccache/*
    fi
    rm -f "$RESULT"
    start=$SECONDS
    if [ "$wrapper" = yes ]; then
        sccache --zero-stats > /dev/null
        MUTATION_WORKERS="$workers" MUTATION_ONLY="$only" bash docs/research/mutation/run.sh "$RESULT" > /dev/null 2>&1
    else
        env -u RUSTC_WRAPPER MUTATION_WORKERS="$workers" MUTATION_ONLY="$only" bash docs/research/mutation/run.sh "$RESULT" > /dev/null 2>&1
    fi
    local total=$((SECONDS - start)) control builds states hits=- misses=-
    control="$(sed -n 's/.*control qrier-store збірка=\([0-9]*\)s.*/\1/p' "$PROGRESS")"
    builds="$(sed -n 's/.*збірка \([0-9]*\)s, найдовший.*/\1/p' "$PROGRESS" | tr '\n' ' ' | sed 's/ $//')"
    states="контрольний прогін не пройшов: $(sed -n 's/.*control failed: //p' "$PROGRESS" | cut -c1-300)"
    if [ -f "$RESULT" ]; then
        states="$(grep -v '^#' "$RESULT" | cut -d'|' -f3 | sort | uniq -c | awk '{ print $2 "=" $1 }' | tr '\n' ' ' | sed 's/ $//')"
    fi
    if [ "$wrapper" = yes ]; then
        hits="$(sccache --show-stats | sed -n 's/^Cache hits  *\([0-9]*\)$/\1/p' | head -1)"
        misses="$(sccache --show-stats | sed -n 's/^Cache misses  *\([0-9]*\)$/\1/p' | head -1)"
    fi
    echo "$name|$control|$builds|$total|$hits|$misses|$states"
}

# Один і той самий код, змінюється лише шлях CARGO_TARGET_DIR: a, b, потім знову a.
path_probe() {
    local path
    for path in a b a; do
        rm -rf "/mutation-target/$path"
        sccache --zero-stats > /dev/null
        CARGO_TARGET_DIR="/mutation-target/$path" cargo test -p qrier-store --locked --no-run > /dev/null 2>&1
        echo "# шлях target=$path влучання=$(sccache --show-stats | sed -n 's/^Cache hits  *\([0-9]*\)$/\1/p' | head -1) промахи=$(sccache --show-stats | sed -n 's/^Cache misses  *\([0-9]*\)$/\1/p' | head -1)"
    done
    rm -rf /mutation-target/a /mutation-target/b
}

{
    echo "# sccache і мутаційна перевірка, MUTATION_JOBS=3"
    echo "# commit=$(git -c safe.directory='*' rev-parse HEAD) rustc=$(rustc --version) $(sccache --version)"
    echo "# сценарій|збірка контрольного прогону, с|збірка кожної мутації, с|усього, с|влучання|промахи|стан"
    scenario "1 процес, без sccache, порожній target" 1 "$ONE" no yes no
    scenario "1 процес, без sccache, наповнений target" 1 "$ONE" no no no
    scenario "1 процес, sccache порожній, порожній target" 1 "$ONE" yes yes yes
    scenario "1 процес, sccache наповнений, порожній target" 1 "$ONE" yes yes no
    scenario "1 процес, sccache наповнений, наповнений target" 1 "$ONE" yes no no
    scenario "4 процеси, без sccache, порожній target" 4 "$FOUR" no yes no
    # Кеш містить лише шлях процесу 0: його наповнив сценарій «1 процес».
    scenario "4 процеси, sccache наповнений лише для процесу 0, порожній target" 4 "$FOUR" yes yes no
    # Попередній сценарій наповнив кеш для всіх чотирьох шляхів.
    scenario "4 процеси, sccache наповнений для всіх шляхів, порожній target" 4 "$FOUR" yes yes no
    path_probe
    du -sh /sccache /mutation-target | sed 's/^/# розмір /'
} > "$OUT"
cat "$OUT"
