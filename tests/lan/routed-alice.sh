#!/usr/bin/env bash
# Сценарій «вузол за маршрутизатором» (just lan-test, ADR-0088, ревізія 2): alice у мережі lanr1 з маршрутом до
# lanr2 через маршрутизатор. Поруч — контрольний слухач Python із TTL 64 на порту 5064: він доводить, що маршрут
# справді працює. Порти, які слухає вузол Qrier, ідуть у /lan/routed.ports для зонда з іншого боку.
set -euo pipefail
rm -f /lan/routed.ports /lan/routed.result
python3 -I -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 5064))
s.listen(8)
while True:
    c, _ = s.accept()
    c.sendall(b"hi")
    c.close()
' &
control=$!
LAN_SECONDS=40 bash /workspace/tests/lan/node.sh alice 111111 &
node=$!
# offline.sh у node.sh видаляє маршрут за замовчуванням; маршрут до lanr2 через маршрутизатор лишається.
sleep 3
ip route replace 10.88.2.0/24 via 10.88.1.254
sleep 4
ss -ltnH | awk '{print $4}' | sed 's/.*://' | sort -u | grep -v '^5064$' > /lan/routed.ports
echo "routed: alice слухає $(tr '\n' ' ' < /lan/routed.ports)"
wait "$node" || true
kill "$control" 2>/dev/null || true
