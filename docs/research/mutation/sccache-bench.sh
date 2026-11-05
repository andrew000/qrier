#!/usr/bin/env bash
# Вимірює користь sccache для мутаційної перевірки: одна мутація, один робочий процес, п'ять сценаріїв.
# Запуск у контейнері: docker compose run --rm -T dev bash docs/research/mutation/sccache-bench.sh
# УВАГА: очищує томи mutation-target і sccache. Результат: docs/research/data/mutation-sccache.txt
set -u

OUT="${1:-docs/research/data/mutation-sccache.txt}"
PROGRESS=dist/sccache-progress.txt
RESULT=/tmp/sccache-mutation.txt
export MUTATION_WORKERS=1
export MUTATION_PROGRESS="$PROGRESS"
export MUTATION_ONLY='^store/inbox\|дірка не створюється$'

scenario() {
    local name="$1" wrapper="$2" clean_target="$3" clean_cache="$4" start
    [ "$clean_target" = yes ] && rm -rf /mutation-target/*
    if [ "$clean_cache" = yes ]; then
        sccache --stop-server > /dev/null 2>&1
        rm -rf /sccache/*
    fi
    start=$SECONDS
    if [ "$wrapper" = yes ]; then
        sccache --zero-stats > /dev/null
        bash docs/research/mutation/run.sh "$RESULT" > /dev/null
    else
        env -u RUSTC_WRAPPER bash docs/research/mutation/run.sh "$RESULT" > /dev/null
    fi
    local total=$((SECONDS - start)) control mutant state hits misses
    control="$(sed -n 's/.*control qrier-store збірка=\([0-9]*\)s.*/\1/p' "$PROGRESS")"
    mutant="$(sed -n 's/.*збірка \([0-9]*\)s, найдовший.*/\1/p' "$PROGRESS")"
    state="$(grep -v '^#' "$RESULT" | cut -d'|' -f3)"
    hits=-
    misses=-
    if [ "$wrapper" = yes ]; then
        hits="$(sccache --show-stats | sed -n 's/^Cache hits  *\([0-9]*\)$/\1/p' | head -1)"
        misses="$(sccache --show-stats | sed -n 's/^Cache misses  *\([0-9]*\)$/\1/p' | head -1)"
    fi
    echo "$name|$control|$mutant|$total|$hits|$misses|$state"
}

{
    echo "# sccache і мутаційна перевірка: одна мутація ($MUTATION_ONLY), MUTATION_WORKERS=1"
    echo "# commit=$(git -c safe.directory='*' rev-parse HEAD) rustc=$(rustc --version) $(sccache --version)"
    echo "# сценарій|збірка контрольного прогону, с|збірка мутації, с|усього, с|влучання|промахи|стан"
    scenario "без sccache, порожній target" no yes no
    scenario "без sccache, наповнений target" no no no
    scenario "sccache порожній, порожній target" yes yes yes
    scenario "sccache наповнений, порожній target" yes yes no
    scenario "sccache наповнений, наповнений target" yes no no
    du -sh /sccache /mutation-target | sed 's/^/# розмір /'
} > "$OUT"
cat "$OUT"
