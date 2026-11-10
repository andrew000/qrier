#!/usr/bin/env bash
# Перевірка двоконтейнерного тесту: кожен отримав повідомлення іншого, і ACK повернувся обом.
set -euo pipefail
cli=/cargo-target/debug/qrier-cli
cd /lan
sum() { awk -v f="$2" '$1 == "meeting" { for (i = 1; i < NF; i++) if ($i == f) s += $(i + 1) } END { print s + 0 }' "$1"; }
fail=0
for side in alice bob; do
    grep -q '^offline: ' "$side.log" || { echo "$side працював без перевірки офлайну" >&2; fail=1; }
    received=$(sum "$side.log" received)
    acked=$(sum "$side.log" acked)
    echo "$side: meetings $(grep -c '^meeting ' "$side.log" || true), received $received, acked $acked"
    [ "$received" -ge 1 ] || { echo "$side нічого не отримав" >&2; fail=1; }
    [ "$acked" -ge 1 ] || { echo "$side не отримав ACK" >&2; fail=1; }
done
echo 111111 | "$cli" inbox alice alice.secrets --insecure-secrets-file | grep -q "hello alice from bob" \
    || { echo "немає повідомлення у вхідних alice" >&2; fail=1; }
echo 222222 | "$cli" inbox bob bob.secrets --insecure-secrets-file | grep -q "hello bob from alice" \
    || { echo "немає повідомлення у вхідних bob" >&2; fail=1; }
[ "$fail" -eq 0 ] && echo "lan-test: ok"
exit "$fail"
