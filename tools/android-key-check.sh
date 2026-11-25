#!/usr/bin/env bash
# `just android-key-check` (рішення власника 2026-11-25): сталий debug-ключ у томі android-keys — той самий, що в
# копії власника. Звіряє відбиток SHA-256 сертифіката (keytool) у томі й у копії; відмовляє, якщо тому чи копії
# немає або відбитки різні. Друкує лише відбитки (публічні: їх видно в кожному підписаному APK), а не ключ чи
# пароль. Запуск — у контейнері android, копія змонтована лише для читання в /backup.
set -euo pipefail

key=/android-keys/debug.keystore
backup=/backup/qrier-android-debug.keystore

fail() {
    echo "android-key-check: $1" >&2
    echo "Новий ключ не створюється: APK з іншим ключем не встановиться поверх наявного, а профіль на телефоні загубиться. Відновіть том із копії (docs/overview.md, «Debug-ключ Android»)." >&2
    exit 1
}

[ -f "$backup" ] || fail "немає копії ключа ($backup; QRIER_KEYS_BACKUP у .env)"
[ -f "$key" ] || fail "у томі android-keys немає ключа ($key)"

fingerprint() {
    keytool -list -v -keystore "$1" -storepass android -alias androiddebugkey 2> /dev/null |
        awk '/SHA256:/ { print $2; exit }'
}

in_volume=$(fingerprint "$key")
in_backup=$(fingerprint "$backup")
[ -n "$in_volume" ] || fail "ключ у томі не читається як сховище з androiddebugkey"
[ -n "$in_backup" ] || fail "копія не читається як сховище з androiddebugkey"
echo "відбиток у томі:  $in_volume"
echo "відбиток у копії: $in_backup"
[ "$in_volume" = "$in_backup" ] || fail "відбитки різні"
echo "debug-ключ у томі збігається з копією"
