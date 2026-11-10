#!/usr/bin/env bash
# Відрізає контейнер від зовнішнього світу (just lan-test): видаляє маршрут за замовчуванням і перевіряє,
# що публічна адреса недосяжна. Потрібен NET_ADMIN. Multicast mDNS і підмережа лишаються.
set -euo pipefail
ip route del default
if ip route show default | grep -q .; then
    echo "маршрут за замовчуванням лишився" >&2
    exit 1
fi
if timeout 5 bash -c '</dev/tcp/1.1.1.1/53' 2>/dev/null; then
    echo "зовнішня адреса досяжна" >&2
    exit 1
fi
echo "offline: $(ip -4 route | tr '\n' ';')"
