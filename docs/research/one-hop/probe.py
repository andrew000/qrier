"""Перевірка TTL / hop limit на сокетах TCP (експеримент для lan-on-link, не входить у репозиторій).

server <family> <ttl> <port>        — слухач з IP_TTL / IPV6_UNICAST_HOPS = ttl; друкує прийняті з'єднання
client <host> <port> <ttl> <family> — з'єднання з TTL = ttl, тайм-аут 3 с; друкує OK або причину
check                               — getsockopt після setsockopt (без особливих прав), успадкування accept()
"""
import os
import socket
import sys
import time


def set_hops(s, family, ttl):
    if family == "4":
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
    elif family == "6":
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
    else:  # dual: IPv6-сокет, що приймає й IPv4
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)


def server(family, ttl, port):
    fam = socket.AF_INET if family == "4" else socket.AF_INET6
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == "dual":
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    set_hops(s, family, ttl)
    s.bind(("0.0.0.0" if family == "4" else "::", port))
    s.listen(8)
    print(f"server uid={os.getuid() if hasattr(os, 'getuid') else '-'} family={family} ttl={ttl} port={port}", flush=True)
    while True:
        c, addr = s.accept()
        print("accepted", addr, flush=True)
        c.sendall(b"hi")
        c.close()


def client(host, port, ttl, family):
    fam = socket.AF_INET if family == "4" else socket.AF_INET6
    s = socket.socket(fam, socket.SOCK_STREAM)
    set_hops(s, family, ttl)
    s.settimeout(3)
    t = time.monotonic()
    try:
        s.connect((host, port))
        data = s.recv(2)
        print(f"client {host} ttl={ttl}: OK {data!r} {time.monotonic() - t:.2f}s")
    except Exception as e:  # noqa: BLE001
        print(f"client {host} ttl={ttl}: FAIL {type(e).__name__} {e} {time.monotonic() - t:.2f}s")


def check():
    for fam, family in ((socket.AF_INET, "4"), (socket.AF_INET6, "6"), (socket.AF_INET6, "dual")):
        s = socket.socket(fam, socket.SOCK_STREAM)
        if family == "dual":
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        try:
            set_hops(s, family, 1)
            got = []
            if family in ("4", "dual"):
                got.append(("IP_TTL", s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)))
            if family in ("6", "dual"):
                got.append(("IPV6_UNICAST_HOPS", s.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS)))
            print(f"check {family}: set OK, get {got}")
        except OSError as e:
            print(f"check {family}: FAIL {e}")
    # Успадкування accept(): слухач з TTL 1, з'єднання через петлю, getsockopt на прийнятому.
    for fam, family, host in ((socket.AF_INET, "4", "127.0.0.1"), (socket.AF_INET6, "6", "::1"), (socket.AF_INET6, "dual", "127.0.0.1")):
        l = socket.socket(fam, socket.SOCK_STREAM)
        if family == "dual":
            l.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        set_hops(l, family, 1)
        l.bind(("127.0.0.1" if family == "4" else "::", 0))
        l.listen(1)
        port = l.getsockname()[1]
        c = socket.socket(socket.AF_INET if host == "127.0.0.1" else socket.AF_INET6, socket.SOCK_STREAM)
        c.connect((host, port))
        a, _ = l.accept()
        got = []
        if family in ("4", "dual"):
            got.append(("IP_TTL", a.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)))
        if family in ("6", "dual"):
            got.append(("IPV6_UNICAST_HOPS", a.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS)))
        print(f"inherit {family} via {host}: accepted socket {got}")
        for x in (a, c, l):
            x.close()


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "server":
        server(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
    elif cmd == "client":
        client(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5])
    else:
        check()
