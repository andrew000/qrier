#!/usr/bin/env bash
# Один вузол тесту: спершу відрізає контейнер від зовнішнього світу (offline.sh), потім `qrier-cli run`
# над профілем із тому /lan. У стандартний ввід — PIN і команди з /lan/<ім'я>.sends, якщо є (надсилання під
# час роботи). Звіт — у /lan/<ім'я>.log. Аргументи: ім'я профілю, PIN, далі прапорці `qrier-cli run`.
set -euo pipefail
name=$1 pin=$2
shift 2
bash /workspace/tests/lan/offline.sh | tee "/lan/$name.log"
{ echo "$pin"; [ ! -f "/lan/$name.sends" ] || cat "/lan/$name.sends"; } |
    /cargo-target/debug/qrier-cli run "/lan/$name" "/lan/$name.secrets" --insecure-secrets-file \
        --seconds "${LAN_SECONDS:-30}" --remeet "${LAN_REMEET:-6}" "$@" | tee -a "/lan/$name.log"
