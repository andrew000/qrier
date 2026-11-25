#!/usr/bin/env bash
# Маршрутизована топологія: client-a у ttl-a, server у ttl-b, router між ними; peer-b у ttl-b (контроль).
set -u
P="$1"
img=qrier-dev:local
cleanup() {
    docker rm -f ttl-router ttl-server ttl-client-a ttl-peer-b >/dev/null 2>&1
    docker network rm ttl-a ttl-b >/dev/null 2>&1
}
cleanup
docker network create --ipv6 --subnet 10.77.1.0/24 --subnet fd77:1::/64 ttl-a >/dev/null || exit 1
docker network create --ipv6 --subnet 10.77.2.0/24 --subnet fd77:2::/64 ttl-b >/dev/null || exit 1
run() { # name net ip ip6 extra...
    local name=$1 net=$2 ip=$3 ip6=$4; shift 4
    docker run -d --name "$name" --network "$net" --ip "$ip" --ip6 "$ip6" -v "$P:/p:ro" "$@" $img sleep infinity >/dev/null
}
run ttl-router ttl-a 10.77.1.254 fd77:1::fe --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1
docker network connect --ip 10.77.2.254 --ip6 fd77:2::fe ttl-b ttl-router
run ttl-server ttl-b 10.77.2.10 fd77:2::10 --cap-add NET_ADMIN
run ttl-peer-b ttl-b 10.77.2.20 fd77:2::20
run ttl-client-a ttl-a 10.77.1.10 fd77:1::10 --cap-add NET_ADMIN
docker exec ttl-server bash -c 'ip route replace 10.77.1.0/24 via 10.77.2.254 && ip -6 route replace fd77:1::/64 via fd77:2::fe'
docker exec ttl-client-a bash -c 'ip route replace 10.77.2.0/24 via 10.77.1.254 && ip -6 route replace fd77:2::/64 via fd77:1::fe'
U="setpriv --reuid=65534 --regid=65534 --clear-groups python3 -I /p/probe.py"
echo "== маршрут: client-a → server через router (ttl 64), без особливих прав"
docker exec ttl-server bash -c "$U server dual 64 5064 >/tmp/s64 2>&1 &"
docker exec ttl-server bash -c "$U server dual 1 5001 >/tmp/s1 2>&1 &"
sleep 1
docker exec ttl-client-a $U client 10.77.2.10 5064 64 4
docker exec ttl-client-a $U client fd77:2::10 5064 64 6
echo "== той, хто дзвонить, з TTL 1 → слухач за маршрутизатором (очікується відмова)"
docker exec ttl-client-a $U client 10.77.2.10 5064 1 4
docker exec ttl-client-a $U client fd77:2::10 5064 1 6
echo "== слухач із TTL 1, клієнт за маршрутизатором з TTL 64 (очікується відмова: SYN-ACK не проходить)"
docker exec ttl-client-a $U client 10.77.2.10 5001 64 4
docker exec ttl-client-a $U client fd77:2::10 5001 64 6
echo "== контроль: та сама підмережа, обидва боки TTL 1"
docker exec ttl-peer-b $U client 10.77.2.10 5001 1 4
docker exec ttl-peer-b $U client fd77:2::10 5001 1 6
echo "== журнали слухачів"
docker exec ttl-server cat /tmp/s64 /tmp/s1
cleanup
