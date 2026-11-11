#!/usr/bin/env bash
# Час доставки в LAN (рішення власника 2026-11-11, ADR-0083): `remeet` типовий (900 с), а «доставлено» у
# відправника має з'явитися не пізніше ніж за 60 с після надсилання — в обидва боки й коли обидва
# надсилають одночасно. Час — із /lan/<ім'я>.times, які пише node.sh.
set -euo pipefail
cli=/cargo-target/debug/qrier-cli
cd /lan
limit=60
fail=0
for side in alice bob; do
    grep -q '^offline: ' "$side.log" || { echo "$side працював без перевірки офлайну" >&2; fail=1; }
    mapfile -t sent < <(awk '$1 == "sent" { print $2 }' "$side.times")
    mapfile -t delivered < <(awk '$1 == "delivered" { print $2 }' "$side.times")
    [ "${#sent[@]}" -eq 2 ] || { echo "$side надіслав ${#sent[@]}, а мав 2" >&2; fail=1; }
    for i in "${!sent[@]}"; do
        if [ -z "${delivered[$i]:-}" ]; then
            echo "$side: повідомлення $((i + 1)) не доставлено до кінця прогону" >&2
            fail=1
            continue
        fi
        took=$((delivered[i] - sent[i]))
        echo "$side: повідомлення $((i + 1)) — «доставлено» за $took с"
        [ "$took" -le "$limit" ] || { echo "$side: довше за $limit с" >&2; fail=1; }
    done
done
for pair in "111111 alice first from bob" "111111 alice together from bob" \
    "222222 bob first from alice" "222222 bob together from alice"; do
    read -r pin who text <<< "$pair"
    echo "$pin" | "$cli" inbox "$who" "$who.secrets" --insecure-secrets-file | grep -q "$text" \
        || { echo "немає «$text» у вхідних $who" >&2; fail=1; }
done
[ "$fail" -eq 0 ] && echo "lan-test timing: ok"
exit "$fail"
