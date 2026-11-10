#!/usr/bin/env bash
# Підготовка двоконтейнерного тесту LAN (just lan-test): два профілі в томі /lan, обмін картками,
# по повідомленню в кожен бік. Запускається в сервісі dev після збірки qrier-cli з фічею test-support
# (малі профілі й швидкий Argon2; транспорт той самий, що в продукті).
set -euo pipefail
cli=/cargo-target/debug/qrier-cli
cd /lan
rm -rf ./*
init() { echo "$2" | "$cli" init "$1" "$1.secrets" --test-file-len 4194304 | sed 's/^node_id //'; }
alice=$(init alice 111111)
bob=$(init bob 222222)
echo 111111 | "$cli" card alice alice.secrets alice.card >/dev/null
echo 222222 | "$cli" card bob bob.secrets bob.card >/dev/null
echo 111111 | "$cli" add-contact alice alice.secrets bob.card >/dev/null
echo 222222 | "$cli" add-contact bob bob.secrets alice.card >/dev/null
echo 111111 | "$cli" send alice alice.secrets "$bob" "hello bob from container a" >/dev/null
echo 222222 | "$cli" send bob bob.secrets "$alice" "hello alice from container b" >/dev/null
echo "alice $alice"
echo "bob $bob"
