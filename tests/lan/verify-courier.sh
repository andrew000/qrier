#!/usr/bin/env bash
# Перевірка сценарію з кур'єром (just lan-test): alice і bob у різних мережах і не бачать одне одного,
# carol у обох. Повідомлення alice доходить до bob через carol, а ACK повертається до alice.
set -euo pipefail
cli=/cargo-target/debug/qrier-cli
cd /lan
fail=0
sum() { awk -v f="$2" '$1 == "meeting" { for (i = 1; i < NF; i++) if ($i == f) s += $(i + 1) } END { print s + 0 }' "$1"; }
for side in alice bob carol; do
    grep -q '^offline: ' "$side.log" || { echo "$side працював без перевірки офлайну" >&2; fail=1; }
    echo "$side: seen $(grep -c '^seen ' "$side.log" || true), meetings $(grep -c '^meeting ' "$side.log" || true), received $(sum "$side.log" received), acked $(sum "$side.log" acked)"
done
# alice і bob бачать лише кур'єра: різних знайдених `ephemeral_id` у кожного — не більше, ніж ротацій
# кур'єра за прогін (одна за 15 хв, тест коротший).
for side in alice bob; do
    peers=$(grep '^seen ' "$side.log" | awk '{print $2}' | sort -u | wc -l)
    [ "$peers" -eq 1 ] || { echo "$side бачив $peers вузлів, а мав лише кур'єра" >&2; fail=1; }
done
[ "$(sum bob.log received)" -ge 1 ] || { echo "bob нічого не отримав" >&2; fail=1; }
[ "$(sum alice.log acked)" -ge 1 ] || { echo "ACK не повернувся до alice" >&2; fail=1; }
echo 222222 | "$cli" inbox bob bob.secrets --insecure-secrets-file | grep -q "hello bob from alice" \
    || { echo "немає повідомлення у вхідних bob" >&2; fail=1; }
[ "$fail" -eq 0 ] && echo "lan-test courier: ok"
exit "$fail"
