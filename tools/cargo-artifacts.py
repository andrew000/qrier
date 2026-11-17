#!/usr/bin/env python3
"""Шляхи артефактів із JSON-повідомлень Cargo (`--message-format=json-render-diagnostics`).

З Rust 1.100 розкладка проміжних файлів у каталозі збірки інша й Cargo прямо називає її нестабільною
(ADR-0091), тож рецепти не шукають файли в `target/…/deps` чи `target/…/build`, а беруть шляхи з
повідомлень, які Cargo видає й для свіжих (кешованих) одиниць.

Використання (кожен шлях — окремим рядком; нічого не знайдено — код 1):
  cargo-artifacts.py <json> out-dir <пакет> [<фрагмент шляху>]   OUT_DIR скрипта збірки пакета
  cargo-artifacts.py <json> rlib <префікс-пакета>                rlib пакетів із цим префіксом назви
  cargo-artifacts.py <json> exe <ціль> [<фрагмент шляху>]        виконуваний файл bin або example
  cargo-artifacts.py <json> cdylib <ціль> [<фрагмент шляху>]     динамічна бібліотека (.so) цілі
  cargo-artifacts.py <json> tests <пакет>                         тестові бінарники пакета (`--no-run`)
Фрагмент шляху відбирає потрібну ціль компіляції, наприклад `/aarch64-linux-android/` після cargo ndk,
який збирає кілька цілей одним потоком повідомлень.
"""

import json
import sys


def package_name(package_id: str) -> str:
    # Формат Package ID Spec: `registry+…#назва@версія`, `path+file:///…/каталог#назва@версія` або, коли
    # назва збігається з останнім сегментом шляху, `path+file:///…/назва#версія`.
    url, _, tail = package_id.rpartition("#")
    if "@" in tail:
        return tail.split("@", 1)[0]
    return url.rstrip("/").rsplit("/", 1)[-1]


def main() -> int:
    if len(sys.argv) < 4:
        print(__doc__, file=sys.stderr)
        return 2
    path, query, name = sys.argv[1], sys.argv[2], sys.argv[3]
    fragment = sys.argv[4] if len(sys.argv) > 4 else ""
    found: list[str] = []
    with open(path, encoding="utf-8") as stream:
        for line in stream:
            if not line.startswith("{"):
                continue
            message = json.loads(line)
            reason = message.get("reason")
            if query == "out-dir" and reason == "build-script-executed":
                if package_name(message["package_id"]) == name:
                    found.append(message["out_dir"])
            elif reason == "compiler-artifact":
                target = message["target"]
                if query == "rlib" and package_name(message["package_id"]).startswith(name):
                    found += [f for f in message["filenames"] if f.endswith(".rlib")]
                elif query == "exe" and target["name"] == name and message.get("executable"):
                    if {"bin", "example"} & set(target["kind"]):
                        found.append(message["executable"])
                elif query == "cdylib" and target["name"] == name and "cdylib" in target["kind"]:
                    found += [f for f in message["filenames"] if f.endswith(".so")]
                elif query == "tests" and package_name(message["package_id"]) == name:
                    if message["profile"]["test"] and message.get("executable"):
                        found.append(message["executable"])
    found = [f for f in found if fragment in f]
    # Порядок повідомлень залежить від паралельності збірки; дублікати — від кількох викликів cargo.
    for item in sorted(set(found)):
        print(item)
    return 0 if found else 1


if __name__ == "__main__":
    sys.exit(main())
