#!/usr/bin/env bash
# Зонд за маршрутизатором (just lan-test, ADR-0088, ревізія 2): bob у мережі lanr2 з маршрутом до lanr1 через
# маршрутизатор пробує TCP до alice. Контрольний слухач із TTL 64 відповідає — маршрут є. Слухач Qrier з TTL 1
# не відповідає: його SYN-ACK маршрутизатор відкидає, рукостискання не завершується. Результат — у
# /lan/routed.result; код виходу 0 лише тоді, коли обидва висновки справдилися.
set -euo pipefail
ip route del default 2>/dev/null || true
ip route replace 10.88.1.0/24 via 10.88.2.254
for _ in $(seq 1 30); do
    [ -s /lan/routed.ports ] && break
    sleep 1
done
[ -s /lan/routed.ports ] || { echo "немає портів alice" | tee /lan/routed.result >&2; exit 1; }
probe() {
    python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    print("ok")
except Exception as e:
    print("fail", type(e).__name__)
' "$1" "$2"
}
fail=0
control=$(probe 10.88.1.10 5064)
echo "control 5064 через маршрутизатор: $control" | tee /lan/routed.result
[ "$control" = ok ] || { echo "маршрут не працює — сценарій нічого не доводить" >&2; fail=1; }
# Тайм-аут — саме той випадок: SYN дійшов, а SYN-ACK із TTL 1 маршрутизатор відкинув. «Відмова» (RST) означає лише,
# що на порту вже нікого немає (порт змінився з ротацією мітки), і нічого не доводить; потрібен хоч один тайм-аут.
timeouts=0
while read -r port; do
    got=$(probe 10.88.1.10 "$port")
    echo "qrier $port через маршрутизатор: $got" | tee -a /lan/routed.result
    case "$got" in
        "fail TimeoutError") timeouts=$((timeouts + 1)) ;;
        fail*) ;;
        *) echo "слухач Qrier відповів вузлу за маршрутизатором" >&2; fail=1 ;;
    esac
done < /lan/routed.ports
[ "$timeouts" -ge 1 ] || { echo "жодного тайм-ауту: слухача Qrier не перевірено" >&2; fail=1; }
[ "$fail" -eq 0 ] && echo "routed: ok" | tee -a /lan/routed.result
exit "$fail"
