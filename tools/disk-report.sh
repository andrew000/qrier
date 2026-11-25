#!/usr/bin/env bash
# `just disk` (рішення власника 2026-11-25): вільне місце на диску хоста, де Docker тримає свій віртуальний диск, і
# скільки займають дані Docker — сам віртуальний диск і що всередині (образи, томи, кеш збірки). Потім той самий
# запобіжник, що й у довгих рецептах (tools/disk-guard.sh, поріг 30 ГіБ): код 1, якщо місця менше.
#
# Лише читає: `df`, розмір файлу `*.vhdx` і `docker system df`. Нічого не видаляє (прибирання — just docker-prune).
set -euo pipefail

probe="${QRIER_DISK_PROBE:-}"
if [ -n "$probe" ] && [ -d "$probe" ]; then
    echo "Диск даних Docker ($probe):"
    df -Ph "$probe" | awk 'NR == 2 { printf "  розмір %s, зайнято %s, вільно %s\n", $2, $3, $4 }'
    # Віртуальні диски Docker Desktop на WSL2: docker_data.vhdx — образи, томи, кеш; ext4.vhdx — сама ВМ.
    found=0
    while IFS= read -r -d '' vhdx; do
        found=1
        size=$(du -k --apparent-size "$vhdx" | cut -f1)
        printf '  віртуальний диск %s: %d ГіБ\n' "${vhdx#"$probe"/}" $((size / 1024 / 1024))
    done < <(find "$probe" -maxdepth 4 -name '*.vhdx' -print0 2>/dev/null)
    if [ "$found" -eq 0 ]; then
        echo "  файлів *.vhdx у $probe не знайдено"
    fi
else
    echo "УВАГА: QRIER_DISK_PROBE не задано або каталогу немає — розміру віртуального диска Docker не видно (docs/overview.md, «Місце на диску»)" >&2
fi

if command -v docker > /dev/null 2>&1 && docker info > /dev/null 2>&1; then
    echo "Усередині Docker (docker system df):"
    docker system df | sed 's/^/  /'
    echo "Томи Qrier:"
    docker system df -v | awk '/^VOLUME NAME/ { on = 1; next } on && NF == 0 { exit } on && $1 ~ /^(qrier_|act-)/ { printf "  %-24s %s\n", $1, $3 }'
else
    echo "Docker не запущено — вміст віртуального диска не показано"
fi

bash tools/disk-guard.sh "ручна перевірка"
