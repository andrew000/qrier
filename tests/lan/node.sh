#!/usr/bin/env bash
# Один вузол двоконтейнерного тесту: спершу відрізає контейнер від зовнішнього світу (offline.sh), потім
# `qrier-cli lan` над профілем із тому /lan; звіт — у /lan/<ім'я>.log.
# Аргументи: ім'я профілю, PIN, далі прапорці `qrier-cli lan` (наприклад, --passive).
set -euo pipefail
name=$1 pin=$2
shift 2
bash /workspace/tests/lan/offline.sh | tee "/lan/$name.log"
echo "$pin" | /cargo-target/debug/qrier-cli lan "/lan/$name" "/lan/$name.secrets" \
    --seconds "${LAN_SECONDS:-30}" --remeet 6 "$@" | tee -a "/lan/$name.log"
