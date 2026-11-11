#!/usr/bin/env bash
# Підготовка двоконтейнерного тесту LAN (just lan-test): профілі alice, bob і кур'єр carol у томі /lan;
# alice і bob обмінюються картками (файли .qrier-card). Повідомлення надсилаються вже під час роботи
# вузлів, стандартним вводом `qrier-cli run` (файли /lan/<ім'я>.sends). Збірка qrier-cli з фічею
# test-support лише заради малих профілів і швидкого Argon2; транспорт той самий, що в продукті. Keystore
# ОС у контейнері немає, тож секрети — у файлі з явним --insecure-secrets-file.
set -euo pipefail
cli=/cargo-target/debug/qrier-cli
flag=--insecure-secrets-file
cd /lan
rm -rf ./*
init() { echo "$2" | "$cli" init "$1" "$1.secrets" --test-file-len 4194304 "$flag" | sed -n 's/^node_id //p'; }
alice=$(init alice 111111)
bob=$(init bob 222222)
init carol 333333 >/dev/null
echo 111111 | "$cli" card alice alice.secrets alice.qrier-card "$flag" >/dev/null
echo 222222 | "$cli" card bob bob.secrets bob.qrier-card "$flag" >/dev/null
echo 111111 | "$cli" add-contact alice alice.secrets bob.qrier-card --mutual "$flag" >/dev/null
echo 222222 | "$cli" add-contact bob bob.secrets alice.qrier-card --mutual "$flag" >/dev/null
if [ "${LAN_SCENARIO:-}" = timing ]; then
    # Час доставки (ADR-0083): alice надсилає на 30-й секунді, bob — на 60-й, обидва разом — на 90-й.
    printf 'sleep 30
send %s first from alice
sleep 60
send %s together from alice
' "$bob" "$bob" > alice.sends
    printf 'sleep 60
send %s first from bob
sleep 30
send %s together from bob
' "$alice" "$alice" > bob.sends
else
    echo "send $bob hello bob from alice" > alice.sends
    echo "send $alice hello alice from bob" > bob.sends
fi
echo "alice $alice"
echo "bob $bob"
