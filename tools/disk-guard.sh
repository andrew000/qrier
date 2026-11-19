#!/usr/bin/env bash
# Запобіжник місця на диску даних Docker (рішення власника 2026-11-10). Docker Desktop на WSL2 не має
# межі диска: віртуальний диск росте до 1 ТБ, доки не скінчиться місце на диску хоста, і тоді рушій
# Docker падає посеред прогону. Тож перед важким рецептом і всередині довгих прогонів перевіряється
# вільне місце саме на диску хоста, де лежить диск Docker.
#
# Усередині контейнера `df /` показує віртуальний диск Docker, а не диск хоста. Тому сервіси compose
# монтують каталог із цього диска хоста лише для читання в /host-disk; шлях задає QRIER_DISK_PROBE
# (локальний .env, docs/overview.md). На хості (Git Bash, `just disk`) той самий каталог перевіряється
# напряму: justfile читає .env. Без змінної перевіряється лише диск робочого каталогу, і про це
# друкується попередження.
#
# Використання: disk-guard.sh <що зараз починається>. Код 0 — місця досить, 1 — менше за поріг.
# Поріг — 30 ГіБ; QRIER_MIN_FREE_GIB його змінює (для тестів запобіжника).
set -euo pipefail

what="${1:-прогін}"
min_gib="${QRIER_MIN_FREE_GIB:-30}"

if [ -n "${QRIER_DISK_PROBE:-}" ] && [ -d /host-disk ]; then
    probe=/host-disk
    where="диску даних Docker ($QRIER_DISK_PROBE)"
elif [ -n "${QRIER_DISK_PROBE:-}" ] && [ -d "$QRIER_DISK_PROBE" ]; then
    # Хост (`just disk` у Git Bash з Windows): каталог видно напряму, монтування не потрібне.
    probe="$QRIER_DISK_PROBE"
    where="диску даних Docker ($QRIER_DISK_PROBE)"
else
    probe="${QRIER_DISK_FALLBACK:-/workspace}"
    # На хості /workspace немає: тоді — каталог, з якого запущено перевірку (корінь репозиторію в just).
    if [ ! -d "$probe" ]; then probe="$PWD"; fi
    where="диску робочого каталогу ($probe)"
    echo "УВАГА: QRIER_DISK_PROBE не задано — перевіряю лише диск робочого каталогу ($probe), а не диск, де Docker тримає свій віртуальний диск (docs/overview.md, «Місце на диску»)" >&2
fi

free_kib="$(df -Pk "$probe" | awk 'NR == 2 { print $4 }')"
free_gib=$((free_kib / 1024 / 1024))
if [ "$free_gib" -lt "$min_gib" ]; then
    echo "ЗУПИНКА ($what): на $where вільно $free_gib ГіБ, менше за поріг $min_gib ГіБ." >&2
    echo "Docker на WSL2 не має межі диска і падає, коли місце скінчиться. Звільніть місце (наприклад, just mutation-clean видаляє том мутаційних збірок) і запустіть знову." >&2
    exit 1
fi
echo "місце: на $where вільно $free_gib ГіБ (поріг $min_gib ГіБ), $what"
