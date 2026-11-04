#!/usr/bin/env bash
# Прогін усіх crypto-цілей, результати якого наведено в docs/pr-qrier-crypto.md.
# Запуск у контейнері з кореня репозиторію:
#   docker compose run --rm -T dev bash docs/research/fuzz/run.sh > docs/research/data/fuzz-qrier-crypto.txt
#
# Цілі виконуються паралельно. Корпус у fuzz/corpus не зберігається в репозиторії й продовжується
# між запусками, тому кількість виконань залежить від попередніх прогонів.
set -u

logs="$(mktemp -d)"

run() {
    local target=$1 seconds=$2 code runs files bytes
    just fuzz "$target" "$seconds" > "$logs/$target.log" 2>&1
    code=$?
    runs="$(grep -E '^Done ' "$logs/$target.log" | tail -1 | awk '{print $2}')"
    files="$(find "fuzz/corpus/$target" -type f | wc -l)"
    bytes="$(du -sb "fuzz/corpus/$target" | cut -f1)"
    echo "$target|$seconds|$code|$runs|$files|$bytes"
    if [ "$code" -ne 0 ]; then
        tail -30 "$logs/$target.log" >&2
    fi
}

echo "# commit=$(git -c safe.directory='*' rev-parse HEAD) rustc=$(rustc +nightly-2026-11-01 --version)"
echo "# ціль|секунд|код виходу|виконань|файлів у корпусі|байтів у корпусі"

for target in crypto_kem_parse crypto_identity_parse crypto_prekey_parse crypto_session_state \
    crypto_ratchet_model crypto_sender_key crypto_noise_read; do
    run "$target" 600 &
done
for target in crypto_slot_file crypto_ratchet_decrypt; do
    run "$target" 3600 &
done
wait
