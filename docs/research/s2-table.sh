#!/usr/bin/env bash
# Зведення прогонів S2 для V3 (simulation.md, зупинка С-Б): медіани за зернами з `criterion.md` кожного
# прогону. Аргументи — каталоги прогонів, по одному на стратегію; назва стратегії береться з рядка
# заголовка `scenario=`.
#
#   bash docs/research/s2-table.sh docs/research/data/sim/s2-20x7-*/run-*
set -euo pipefail
printf 'стратегія\tдоставка, %%\tзатримка p50, год\tp95, год\t≥ 3 кур'"'"'єрів, %%\tкопій на доставку\tпари без зустрічі: доставлено / усього\t16 KiB: розпочато / обірвано\tcommit\n'
for dir in "$@"; do
    awk -F'|' '
    function median(a, n,    i, j, t) {
        for (i = 2; i <= n; i++) for (j = i; j > 1 && a[j - 1] > a[j]; j--) { t = a[j]; a[j] = a[j - 1]; a[j - 1] = t }
        return n % 2 ? a[(n + 1) / 2] : (a[n / 2] + a[n / 2 + 1]) / 2
    }
    NR == 1 {
        match($0, /scenario=[^ ]+/); name = substr($0, RSTART + 9, RLENGTH - 9); sub(/^s2-20x7-/, "", name)
        match($0, /commit=[0-9a-f]+/); commit = substr($0, RSTART + 7, 7)
    }
    $2 ~ /^ *[0-9]+ *$/ {
        n++
        pct[n] = $6 + 0; p50[n] = $8 + 0; p95[n] = $9 + 0; three[n] = $10 + 0; copies[n] = $11 + 0
        split($7, never, "/"); nd += never[1]; nt += never[2]
        split($12, k16, "/"); ks += k16[1]; kb += k16[2]
    }
    END {
        printf "%s\t%.1f\t%.2f\t%.2f\t%.1f\t%.2f\t%d / %d\t%d / %d\t%s\n", name, median(pct, n), median(p50, n),
            median(p95, n), median(three, n), median(copies, n), nd, nt, ks, kb, commit
    }' "$dir/criterion.md"
done
