#!/usr/bin/env bash
# Частка зразків perf, у стеку яких є функція: розклад вартості зустрічі (simulation.md, зупинка С-Б).
# Зразок лічиться один раз, хоч би скільки разів функція траплялася в його стеку, тому частки
# вкладених функцій не додаються до частки зовнішньої.
#
# Запуск у сервісі profile після `just sim-profile` (perf.data лежить у томі profile-target):
#   docker compose run --rm profile bash docs/research/perf-stacks.sh /profile-target/perf.data
set -euo pipefail
data="${1:-/profile-target/perf.data}"
perf script -i "$data" -F ip,sym 2>/dev/null | awk '
function count(pattern) { if (stack ~ pattern) hits[pattern]++ }
/^$/ {
    if (depth) {
        total++
        count("Sim>::meet")
        count("check_invariants")
        count("command::execute")
        count("ack::apply_in")
        if (stack ~ /ack::apply_in/) {
            in_apply++
            if (stack ~ /sqlite3Prepare/) apply_prepare++
            if (stack ~ / mlock/) apply_mlock++
            if (stack ~ / munlock/) apply_munlock++
            if (stack ~ /trim_tombstones/) apply_trim++
        }
        count(" mlock")
        count(" munlock")
        count("sqlite3Prepare")
        count("scan_tags")
        count("for_each_tag")
        count("for_each_relay")
        count("for_each_seen_newest")
        count("acked_proofs")
        count("Store>::accept")
        count("Store>::deliver")
        count("qrier_crypto")
    }
    stack = ""; depth = 0; next
}
{ stack = stack " " $0; depth++ }
END {
    printf "# зразків: %d\n# функція у стеку\tчастка зразків, %%\n", total
    n = split("Sim>::meet|check_invariants|command::execute|ack::apply_in| mlock| munlock|sqlite3Prepare|scan_tags|for_each_tag|for_each_relay|for_each_seen_newest|acked_proofs|Store>::accept|Store>::deliver|qrier_crypto", names, "|")
    for (i = 1; i <= n; i++) printf "%s\t%.1f\n", names[i], 100 * hits[names[i]] / total
    printf "# усередині ack::apply_in\n"
    printf "apply_in і sqlite3Prepare\t%.1f\n", 100 * apply_prepare / total
    printf "apply_in і mlock\t%.1f\n", 100 * apply_mlock / total
    printf "apply_in і munlock\t%.1f\n", 100 * apply_munlock / total
    printf "apply_in і trim_tombstones\t%.1f\n", 100 * apply_trim / total
}'
