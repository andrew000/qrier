#!/usr/bin/env bash
# Лишає вузлу лише link-local адреси (just lan-test, рішення власника 2026-11-11, ADR-0083): мережа без
# роутера й DHCP дає лише 169.254/16 і fe80::/10. Аргумент: v4 — лише 169.254.x.y; v6 — лише fe80 (IPv4 і
# глобальні IPv6 знято). Потрібен NET_ADMIN. Запускається після offline.sh.
set -euo pipefail
dev=eth0
case "$1" in
    v4)
        ip -4 addr flush dev "$dev"
        ip addr add "169.254.$((RANDOM % 250 + 1)).$((RANDOM % 250 + 1))/16" dev "$dev"
        ip -6 addr flush dev "$dev" 2>/dev/null || true
        ;;
    v6)
        ip -4 addr flush dev "$dev"
        ip -6 addr flush dev "$dev" scope global
        ip -6 route del default 2>/dev/null || true
        ip -6 addr show dev "$dev" | grep -q 'inet6 fe80' || { echo "немає fe80 на $dev" >&2; exit 1; }
        ;;
    *)
        echo "використання: linklocal.sh v4|v6" >&2
        exit 2
        ;;
esac
other=$(ip -o addr show dev "$dev" | awk '{print $4}' | grep -vE '^(169\.254\.|fe80:)' || true)
[ -z "$other" ] || { echo "лишилися не link-local адреси: $other" >&2; exit 1; }
echo "linklocal $1: $(ip -o addr show dev "$dev" | awk '{print $4}' | tr '\n' ' ')"
