#!/usr/bin/env python3
"""Перелік ліцензій усього, що потрапляє в APK, — для екрана «Ліцензії» (docs/plan-android-app.md; рішення
власника 2026-11-17). Генерується під час збірки, не вручну.

Джерела:
- **Rust** — нормальні залежності `qrier-ffi` під `aarch64-linux-android` (`cargo tree`), ліцензія з
  `cargo metadata`, тексти — файли `LICENSE*`, `COPYING*`, `NOTICE*` у каталозі пакета, плюс ліцензії коду C,
  що його вбудовують `openssl-src` (OpenSSL) і `libsqlite3-sys` (SQLCipher);
- **Java/Kotlin** — `<група:назва:версія>\\t<ліцензії>` з POM (завдання Gradle `qrierJavaDeps`), тексти —
  канонічні тексти тих самих ліцензій, узяті з пакетів Rust (`LICENSE-APACHE`, `LICENSE-MIT`).

Однакові тексти групуються: кожен текст у файлі один раз, з переліком пакетів над ним.

Використання: android-licenses.py <java-deps.tsv> <вихідний файл>
"""

import json
import os
import re
import subprocess
import sys
from collections import OrderedDict

TARGET = "aarch64-linux-android"
FILES = re.compile(r"^(LICEN[SC]E|COPYING|NOTICE|UNLICENSE)([-_.].*)?$", re.I)
# Крейти збірки, чий код потрапляє в бібліотеку.
EMBEDDED_BUILD = {"openssl-src"}
# Код C, вбудований у крейти: де лежить його ліцензія відносно каталогу крейта.
EMBEDDED = {
    "openssl-src": ["openssl/LICENSE.txt"],
    "libsqlite3-sys": ["sqlcipher/LICENSE.md", "sqlcipher/LICENSE"],
}


def run(*args: str) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def rust() -> list[tuple[str, str, list[str]]]:
    tree = run("cargo", "tree", "--locked", "--offline", "-p", "qrier-ffi", "-e", "normal", "--target", TARGET,
               "--prefix", "none", "--format", "{p}")
    # Крейти збірки, чий код вкомпільовано в бібліотеку (OpenSSL з openssl-src): `-e normal` їх не показує.
    build_tree = run("cargo", "tree", "--locked", "--offline", "-p", "qrier-ffi", "-e", "normal,build", "--target", TARGET,
                     "--prefix", "none", "--format", "{p}")
    embedded = [line for line in build_tree.splitlines() if line.split(" ")[0] in EMBEDDED_BUILD]
    tree = "\n".join([tree, *embedded])
    wanted = set()
    for line in tree.splitlines():
        line = line.replace(" (*)", "").strip()
        if not line or line.startswith("qrier-"):
            continue
        name, version = line.split(" ")[:2]
        wanted.add((name, version.lstrip("v")))
    meta = json.loads(run("cargo", "metadata", "--locked", "--offline", "--format-version", "1",
                          "--filter-platform", TARGET))
    out = []
    for package in meta["packages"]:
        key = (package["name"], package["version"])
        if key not in wanted:
            continue
        root = os.path.dirname(package["manifest_path"])
        texts = []
        for entry in sorted(os.listdir(root)):
            if FILES.match(entry) and os.path.isfile(os.path.join(root, entry)):
                texts.append(open(os.path.join(root, entry), encoding="utf-8", errors="replace").read().strip())
        for extra in EMBEDDED.get(package["name"], []):
            path = os.path.join(root, extra)
            if os.path.isfile(path):
                texts.append(open(path, encoding="utf-8", errors="replace").read().strip())
        if not texts:
            # Пакет без власного файлу ліцензії (крейти uniffi*): канонічний текст за ідентифікатором SPDX.
            texts = [common(license_id) for license_id in spdx_ids(package.get("license") or "")]
        if not texts:
            raise SystemExit(f"немає тексту ліцензії: {package['name']} {package['version']} ({package['license']})")
        out.append((f"{package['name']} {package['version']} (Rust)", package.get("license") or "", texts))
    missing = wanted - {(p["name"], p["version"]) for p in meta["packages"]}
    if missing:
        raise SystemExit(f"cargo metadata не знає: {sorted(missing)}")
    return sorted(out)


COMMON = "/usr/share/common-licenses"


def common(license_id: str) -> str:
    """Канонічний текст ліцензії з пакета Debian `base-files` (`/usr/share/common-licenses`) базового образу."""
    path = os.path.join(COMMON, license_id)
    if not os.path.isfile(path):
        raise SystemExit(f"немає канонічного тексту {license_id} у {COMMON}")
    return open(path, encoding="utf-8").read().strip()


def spdx_ids(expression: str) -> list[str]:
    """Ідентифікатори з виразу SPDX (`MIT OR Apache-2.0` → обидва)."""
    return sorted({part for part in re.split(r"[ ()/]+|OR|AND|WITH", expression) if part and part not in ("OR", "AND", "WITH")})


def canonical(_rust_packages: list[tuple[str, str, list[str]]]) -> dict[str, str]:
    """Канонічні тексти для бібліотек Java/Kotlin: у їхніх POM лише назва ліцензії."""
    return {"Apache-2.0": common("Apache-2.0")}


SPDX = {
    "The Apache Software License, Version 2.0": "Apache-2.0",
    "Apache License, Version 2.0": "Apache-2.0",
    "Apache-2.0": "Apache-2.0",
    "The Apache License, Version 2.0": "Apache-2.0",
}


def java(path: str, texts: dict[str, str]) -> list[tuple[str, str, list[str]]]:
    out = []
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if not line:
            continue
        coordinate, licenses = line.split("\t", 1)
        names = [name for name in licenses.split("|") if name]
        ids = sorted({SPDX.get(name, name) for name in names})
        bodies = [texts[i] for i in ids if i in texts]
        if not bodies:
            raise SystemExit(f"немає тексту ліцензії для {coordinate}: {names}")
        out.append((f"{coordinate} (Java/Kotlin)", " OR ".join(ids), bodies))
    return sorted(out)


def main() -> None:
    java_deps, output = sys.argv[1], sys.argv[2]
    rust_packages = rust()
    packages = rust_packages + java(java_deps, canonical(rust_packages))
    groups: "OrderedDict[str, list[str]]" = OrderedDict()
    for name, license_id, texts in packages:
        body = "\n\n".join(texts)
        groups.setdefault(body, []).append(f"{name} — {license_id}")
    with open(output, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(f"Ліцензії компонентів у застосунку: {len(packages)} пакетів.\n\n")
        for body, names in groups.items():
            stream.write("\n".join(names) + "\n\n" + body + "\n\n")
    print(f"ліцензії: {len(packages)} пакетів, {len(groups)} різних текстів → {output}")


if __name__ == "__main__":
    main()
