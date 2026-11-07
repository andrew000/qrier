#!/usr/bin/env bash
# Прогін fuzz-цілей крейта, результати якого наведено в docs/pr-qrier-<крейт>.md.
# Запуск у контейнері з кореня репозиторію:
#   docker compose run --rm -T dev bash docs/research/fuzz/run.sh crypto > docs/research/data/fuzz-qrier-crypto.txt
#   docker compose run --rm -T dev bash docs/research/fuzz/run.sh bundle > docs/research/data/fuzz-qrier-bundle.txt
#   docker compose run --rm -T dev bash docs/research/fuzz/run.sh sync > docs/research/data/fuzz-qrier-sync.txt
#
# Цілі виконуються паралельно й продовжують корпус із fuzz/corpus. Мінімізована версія корпусу
# зберігається в репозиторії (just fuzz-cmin <ціль>).
set -u

crate="${1:?крейт: crypto, bundle або sync}"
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

case "$crate" in
crypto)
    for target in crypto_kem_parse crypto_identity_parse crypto_prekey_parse crypto_session_state \
        crypto_ratchet_model crypto_sender_key crypto_noise_read; do
        run "$target" 600 &
    done
    for target in crypto_slot_file crypto_ratchet_decrypt; do
        run "$target" 3600 &
    done
    ;;
bundle)
    # Година для bundle_parse є критерієм здачі етапу 0; решта цілей іде поруч той самий час.
    for target in bundle_parse bundle_envelope bundle_chunk bundle_frame; do
        run "$target" 3600 &
    done
    ;;
sync)
    # Година для sync_session є вимогою власника; решта цілей іде поруч той самий час.
    for target in sync_session sync_filter sync_wire; do
        run "$target" 3600 &
    done
    ;;
sync_session)
    # Лише ця ціль: повтор після посилення, решта цілей не змінилася.
    run sync_session 3600 &
    ;;
*)
    echo "невідомий крейт: $crate" >&2
    exit 2
    ;;
esac
wait
