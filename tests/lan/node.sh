#!/usr/bin/env bash
# Один вузол тесту: спершу відрізає контейнер від зовнішнього світу (offline.sh), за LAN_LINK_LOCAL лишає
# лише link-local адреси (linklocal.sh), потім `qrier-cli run` над профілем із тому /lan. У стандартний ввід
# — PIN і команди з /lan/<ім'я>.sends, якщо є: рядок `sleep N` чекає N секунд, інші йдуть у вузол, а момент
# кожного надсилання й кожного «delivered» пишеться в /lan/<ім'я>.times (секунди Unix). Звіт — у
# /lan/<ім'я>.log. Аргументи: ім'я профілю, PIN, далі прапорці `qrier-cli run`.
set -euo pipefail
name=$1 pin=$2
shift 2
bash /workspace/tests/lan/offline.sh | tee "/lan/$name.log"
if [ -n "${LAN_LINK_LOCAL:-}" ]; then
    bash /workspace/tests/lan/linklocal.sh "$LAN_LINK_LOCAL" | tee -a "/lan/$name.log"
fi
times="/lan/$name.times"
: > "$times"
feed() {
    echo "$pin"
    [ -f "/lan/$name.sends" ] || return 0
    while IFS= read -r line; do
        case "$line" in
            "sleep "*) sleep "${line#sleep }" ;;
            *)
                echo "sent $(date +%s)" >> "$times"
                echo "$line"
                ;;
        esac
    done < "/lan/$name.sends"
}
feed | /cargo-target/debug/qrier-cli run "/lan/$name" "/lan/$name.secrets" --insecure-secrets-file \
    --seconds "${LAN_SECONDS:-30}" --remeet "${LAN_REMEET:-6}" "$@" |
    while IFS= read -r line; do
        case "$line" in delivered*) echo "delivered $(date +%s)" >> "$times" ;; esac
        echo "$line"
    done | tee -a "/lan/$name.log"
