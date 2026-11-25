#!/usr/bin/env python3
"""Реєстр закріплених версій (versions.toml, ADR-0099).

    python3 tools/versions.py check      звіряє реєстр зі справжніми файлами; без мережі (just versions-check)
    python3 tools/versions.py outdated   нові версії, дати, охолодження, політики, попередження; з мережею
                                         (just versions-outdated); пише лише в dist/
    python3 tools/versions.py prune      прибирає прострочені винятки `young` і дописує їх в історію ADR-0092
                                         (just versions-prune)
    python3 tools/versions.py dates [--network]
                                         заповнює в versions.toml `pinned` (з історії git) і `published` (дата
                                         публікації закріпленої версії): без мережі — крейти з кешу індексу Cargo
                                         й nightly з назви; з --network — решту з реєстрів (just versions-dates)

Правило віку (ADR-0092, ревізії 2026-11-24 і 2026-11-25): закріплена версія на момент закріплення (`pinned`) має
бути старша за 14 днів від публікації (`published`); інакше — запис-виняток `young` (дата рішення, ADR,
обґрунтування, строк `until`), поки версії немає 14 днів. Молода версія без винятку — помилка; прострочений
виняток — попередження, його прибирає `prune`. `check` перевіряє це без мережі за датами в реєстрі.

Джерело істини — самі файли (Cargo.toml, Cargo.lock, rust-toolchain.toml, Dockerfile-и, файли Gradle, скрипти):
жодна збірка не читає versions.toml. Реєстр — їхній покажчик із політиками, а `check` стежить, щоб він не
відставав: (1) кожен запис знаходить свою версію в усіх своїх місцях; (2) сканери перебирають файли й
знаходять закріплені версії самі — версія без запису є помилкою.

Коди виходу `outdated`: 0 — усе відповіло; 2 — якийсь хост недоступний (AGENTS.md §4, перелік у звіті);
3 — відповіді 4xx/5xx (ліміт запитів тощо), дані частини рядків неповні; 1 — змінився стан репозиторію.

Лише стандартна бібліотека Python 3.11+ (tomllib): жодних нових залежностей.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "versions.toml"

# Що сканується. `spikes/` — поза межами (див. `excluded` у versions.toml).
CARGO_MANIFESTS = sorted(
    [p for p in (ROOT / "crates").glob("*/Cargo.toml")] + [ROOT / "tests/sim/Cargo.toml", ROOT / "fuzz/Cargo.toml"]
)
CARGO_LOCKS = [ROOT / "Cargo.lock", ROOT / "fuzz/Cargo.lock"]
DOCKERFILES = [ROOT / "Dockerfile", ROOT / "android/Dockerfile", ROOT / "docs/research/plots/Dockerfile"]
GRADLE_FILES = sorted(ROOT.glob("android/**/*.gradle.kts"))
WORKFLOWS = sorted((ROOT / ".github/workflows").glob("*.yml"))
RESOURCES = [
    ROOT / "crates/qrier-desktop/fonts/Inter-Regular.ttf",
    ROOT / "crates/qrier-desktop/fonts/Inter-SemiBold.ttf",
    ROOT / "crates/qrier-core/data/bip39-english.txt",
]

# Транзитивні крейти, що несуть криптографію (за назвою) або код C (залежність збирання від cc/cmake/pkg-config).
CRYPTO_NAME = re.compile(
    r"crypt|dalek|chacha|poly1305|blake|hmac|hkdf|argon|keccak|curve25519|x25519|ed25519|cipher|digest|zeroize|"
    r"openssl|sqlcipher|sqlite|getrandom|signature|pkcs|elliptic|universal-hash|salsa|ascon|pbkdf|scrypt|"
    r"^ring$|^sha\d|^shake|^kem$|^ml-|^der$|^spki$|^subtle$|^snow$|^rand(_core|_chacha)?$|^aes|^ctr$|^ghash$|"
    r"^polyval$|^p256$|^p384$|^hybrid-array$|^block-buffer$|^fiat-crypto$"
)
C_BUILD_DEPS = {"cc", "cmake", "pkg-config", "bindgen", "nasm-rs"}

COOLING_DAYS = 14
REVIEW_WARN_DAYS = 30

# Види записів, до яких правило віку не застосовується (ADR-0092, ревізія 2026-11-24), і чому.
AGE_EXEMPT = {
    "rust-target": "ціль компілятора, а не випуск",
    "android-api": "номер рівня API, а не випуск",
    "resource": "файл закріплено SHA-256 у репозиторії",
    "bundled": "код усередині крейта: вік — у записі самого крейта",
    "apt": "пакет зі знімка Debian: вік задає запис debian-snapshot",
    "host": "інструмент хоста Windows, не образу й не дерева залежностей",
}
DEBIAN_LIST_MAX = 40  # довгі переліки (ядро для linux-perf) обрізаються у звіті


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# --- Знахідки сканерів ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Found:
    kind: str
    name: str
    version: str
    file: str


def scan_cargo() -> list[Found]:
    out = []
    for manifest in CARGO_MANIFESTS:
        data = tomllib.loads(read(manifest))
        sections = [data.get(s, {}) for s in ("dependencies", "dev-dependencies", "build-dependencies")]
        for target in data.get("target", {}).values():
            sections += [target.get(s, {}) for s in ("dependencies", "dev-dependencies", "build-dependencies")]
        for deps in sections:
            for name, spec in deps.items():
                if isinstance(spec, dict):
                    if "path" in spec or spec.get("workspace"):
                        continue
                    version, name = spec.get("version", ""), spec.get("package", name)
                else:
                    version = spec
                out.append(Found("cargo", name, version, rel(manifest)))
    return out


def lock_packages(lock: Path) -> list[dict]:
    return tomllib.loads(read(lock)).get("package", []) if lock.exists() else []


def scan_lock(direct: set[tuple[str, str]], advisory_crates: set[str]) -> list[Found]:
    """`direct` — (назва, версія) прямих залежностей: їх реєструє запис `cargo`, а не `crate`."""
    out = []
    for lock in CARGO_LOCKS:
        for pkg in lock_packages(lock):
            name, version = pkg["name"], pkg["version"]
            if "source" not in pkg or (name, version) in direct:
                continue
            deps = {d.split(" ")[0] for d in pkg.get("dependencies", [])}
            if CRYPTO_NAME.search(name) or deps & C_BUILD_DEPS or name in advisory_crates:
                out.append(Found("crate", name, version, rel(lock)))
    return out


def scan_dockerfiles() -> list[Found]:
    out = []
    for path in DOCKERFILES:
        text, f = read(path), rel(path)
        for m in re.finditer(r"^FROM\s+([^\s:@]+):(\S+?)@sha256:([0-9a-f]{64})", text, re.M):
            out.append(Found("image", m.group(1), f"{m.group(2)}@sha256:{m.group(3)}", f))
        for m in re.finditer(r"cargo install --locked --version (\S+) (\S+)", text):
            out.append(Found("tool", m.group(2), m.group(1), f))
        for m in re.finditer(r"apt-get install((?:[^\n]*\\\n)*[^\n]*)", text):
            for p in re.finditer(r"([a-z0-9][a-z0-9.+-]*)=([0-9][^\s\\]*)", m.group(1)):
                out.append(Found("apt", p.group(1), p.group(2), f))
        for m in re.finditer(r"rustup toolchain install (nightly-\d{4}-\d{2}-\d{2})", text):
            out.append(Found("toolchain", "rust-nightly", m.group(1), f))
        for m in re.finditer(r"rustup target add --toolchain (\S+) ([^\n\\]+)", text):
            for triple in m.group(2).split():
                if triple.startswith("&&"):
                    break
                out.append(Found("rust-target", triple, m.group(1), f))
        for m in re.finditer(r"nektos/act/releases/download/v([0-9.]+)/", text):
            out.append(Found("tool", "act", m.group(1), f))
        for m in re.finditer(r"temurin17-binaries/releases/download/jdk-([0-9.]+)%2B(\d+)/", text):
            out.append(Found("jdk", "temurin-17", f"{m.group(1)}+{m.group(2)}", f))
        for m in re.finditer(r"commandlinetools-linux-(\d+)_latest", text):
            out.append(Found("android-sdk", "cmdline-tools", m.group(1), f))
        for m in re.finditer(r"gradle-([0-9.]+)-bin\.zip", text):
            out.append(Found("gradle", "gradle", m.group(1), f))
        for m in re.finditer(r'"(ndk|build-tools);([^"]+)"', text):
            out.append(Found("android-sdk", m.group(1), m.group(2), f))
        for m in re.finditer(r'"platforms;android-([^"]+)"', text):
            out.append(Found("android-sdk", "platform", m.group(1), f))
    return out


def scan_misc() -> list[Found]:
    out = []
    toolchain = tomllib.loads(read(ROOT / "rust-toolchain.toml"))["toolchain"]
    out.append(Found("toolchain", "rust", toolchain["channel"], "rust-toolchain.toml"))
    snapshot = read(ROOT / "docker/debian-snapshot.sources")
    for m in sorted(set(re.findall(r"snapshot\.debian\.org/archive/[a-z-]+/(\d{8}T\d{6}Z)", snapshot))):
        out.append(Found("debian-snapshot", "debian-snapshot", m, "docker/debian-snapshot.sources"))
    for m in re.finditer(r"\+(nightly-\d{4}-\d{2}-\d{2})", read(ROOT / "justfile")):
        out.append(Found("toolchain", "rust-nightly", m.group(1), "justfile"))
    for wf in WORKFLOWS:
        for m in re.finditer(r"uses:\s*([^\s@]+)@(\S+)", read(wf)):
            out.append(Found("github-action", m.group(1), m.group(2), rel(wf)))
    # Шляхи до інструментів SDK у скриптах (tools/android-audit.sh: $ANDROID_HOME/build-tools/<версія>).
    for script in sorted((ROOT / "tools").glob("*.sh")):
        for m in re.finditer(r"build-tools/(\d+\.\d+\.\d+)", read(script)):
            out.append(Found("android-sdk", "build-tools", m.group(1), rel(script)))
    report = read(ROOT / "tools/build-windows-report.ps1")
    block = re.search(r"\$expected = \[ordered\]@\{(.*?)\}", report, re.S)
    for m in re.finditer(r"'([^']+)'\s*=\s*'([^']+)'", block.group(1) if block else ""):
        out.append(Found("host", m.group(1), m.group(2), "tools/build-windows-report.ps1"))
    return out


def scan_gradle() -> list[Found]:
    out = []
    for path in GRADLE_FILES:
        text, f = read(path), rel(path)
        for m in re.finditer(r'"([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([A-Za-z0-9_.+-]+?)(?:@aar)?"', text):
            out.append(Found("maven", f"{m.group(1)}:{m.group(2)}", m.group(3), f))
        for m in re.finditer(r'id\("([A-Za-z0-9_.-]+)"\)\s+version\s+"([^"]+)"', text):
            out.append(Found("gradle-plugin", m.group(1), m.group(2), f))
        for m in re.finditer(r'kotlin\("([a-z]+)"\)\s+version\s+"([^"]+)"', text):
            out.append(Found("gradle-plugin", f"org.jetbrains.kotlin.{m.group(1)}", m.group(2), f))
        for m in re.finditer(r"\b(compileSdk|targetSdk|minSdk)\s*=\s*(\d+)", text):
            out.append(Found("android-api", m.group(1), m.group(2), f))
        for m in re.finditer(r'buildToolsVersion\s*=\s*"([^"]+)"', text):
            out.append(Found("android-sdk", "build-tools", m.group(1), f))
    return out


def deny_reviews() -> dict[str, str]:
    """RUSTSEC-ідентифікатор → дата `review-by` з deny.toml."""
    out = {}
    lines = read(ROOT / "deny.toml").splitlines()
    for i, line in enumerate(lines):
        m = re.search(r'id = "(RUSTSEC-\d{4}-\d{4})"', line)
        if m:
            for j in range(i - 1, max(i - 4, -1), -1):
                r = re.search(r"review-by: (\d{4}-\d{2}-\d{2})", lines[j])
                if r:
                    out[m.group(1)] = r.group(1)
                    break
    return out


# --- Реєстр -----------------------------------------------------------------------------------------------


def load_registry() -> dict:
    return tomllib.loads(read(REGISTRY))


def check_location(pin: dict, loc: dict, cargo_found: list[Found]) -> str | None:
    """Помилка або None: чи стоїть версія запису в цьому місці."""
    version = pin["version"]
    if "cargo" in loc:
        name = loc["cargo"]
        decls = [f for f in cargo_found if f.name == name]
        if not decls:
            return f"жоден Cargo.toml не оголошує {name}"
        bad = [f"{f.file}: {f.version}" for f in decls if f.version != f"={version}"]
        if bad:
            return f"{name}: очікується ={version}, а є " + ", ".join(bad)
        # Кожне дерево, що оголошує залежність, має її в своєму Cargo.lock саме цієї версії.
        trees = {"fuzz/Cargo.lock" if f.file.startswith("fuzz/") else "Cargo.lock" for f in decls}
        for tree in sorted(trees):
            # Cargo.lock пише версію з метаданими збірки («0.25.18+spec-1.1.0»); Cargo.toml — без них.
            if not any(p["name"] == name and p["version"].split("+")[0] == version for p in lock_packages(ROOT / tree)):
                return f"{tree}: немає {name} {version}"
        return None
    if "lock" in loc:
        lock = ROOT / loc.get("file", "Cargo.lock")
        if not any(p["name"] == loc["lock"] and p["version"] == version for p in lock_packages(lock)):
            return f"{rel(lock)}: немає {loc['lock']} {version}"
        return None
    if "sha256" in loc:
        path = ROOT / loc["file"]
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        return None if actual == loc["sha256"] else f"{loc['file']}: SHA-256 {actual}, а не {loc['sha256']}"
    if "deny" in loc:
        review = deny_reviews().get(loc["deny"])
        if review is None:
            return f"deny.toml: немає винятку {loc['deny']}"
        if review != pin.get("until"):
            return f"deny.toml: {loc['deny']} review-by {review}, а в реєстрі until = {pin.get('until')}"
        return None
    path = ROOT / loc["file"]
    if not path.exists():
        return f"немає файлу {loc['file']}"
    pattern = loc["pattern"].replace("{version}", re.escape(version))
    if not re.search(pattern, read(path), re.M):
        return f"{loc['file']}: не знайдено «{loc['pattern']}» з версією {version}"
    return None


def expired_young(pin: dict, today: dt.date) -> bool:
    """Чи має запис виняток `young`, строк якого вже минув (`today > until`)."""
    young = pin.get("young") or {}
    return bool(young.get("until")) and today > dt.date.fromisoformat(young["until"])


def check_age(pin: dict, cooling: int, today: dt.date) -> list[str]:
    """Правило віку (ADR-0092, ревізії 2026-11-24 і 2026-11-25): помилки запису або порожньо.

    Версія, закріплена молодшою за `cooling` днів, потребує винятку `young`, поки їй не виповниться `cooling`
    днів. Строк винятку `until` — останній день, коли версія ще молода (`published + cooling − 1`); після нього
    виняток знімається сам. Прострочений виняток — не помилка, а попередження (`age_warnings`); прибирає його
    `just versions-prune` (рішення власника 2026-11-25, owner-answers-1126).
    """
    if pin.get("kind") in AGE_EXEMPT:
        return []
    errors: list[str] = []
    pinned, published = pin.get("pinned"), pin.get("published")
    if not pinned:
        return ["немає `pinned` (дата закріплення; `just versions-dates`)"]
    pinned_d = dt.date.fromisoformat(pinned)
    if pinned_d > today:
        errors.append(f"pinned {pinned} у майбутньому")
    if published is None:
        return errors + ["немає `published` (дата публікації або \"unknown\" з `published_unknown`)"]
    if published == "unknown":
        if not pin.get("published_unknown"):
            errors.append("published = \"unknown\" потребує `published_unknown` (чому дати немає)")
        return errors
    published_d = dt.date.fromisoformat(published)
    if pinned_d < published_d:
        return errors + [f"pinned {pinned} раніше за published {published}"]
    age = (pinned_d - published_d).days
    last_young = published_d + dt.timedelta(days=cooling - 1)
    young = pin.get("young")
    if age < cooling and not young and today <= last_young:
        errors.append(
            f"закріплено через {age} дн. після публікації ({published} → {pinned}), а треба щонайменше {cooling}: "
            f"виняток `young` з accepted, adr, reason, until = {last_young.isoformat()} — рішення власника"
        )
    if young:
        missing = [k for k in ("accepted", "adr", "reason", "until") if not young.get(k)]
        if missing:
            errors.append(f"виняток young без {', '.join(missing)}")
        if age >= cooling:
            errors.append(f"виняток young зайвий: версії вже було {age} дн. на час закріплення")
        elif young.get("until"):
            until = dt.date.fromisoformat(young["until"])
            if until != last_young:
                errors.append(
                    f"виняток young: until {young['until']}, а має бути {last_young.isoformat()} "
                    f"(published + {cooling - 1} дн.)"
                )
    return errors


def age_warnings(pin: dict, today: dt.date) -> list[str]:
    """Попередження правила віку: прострочений виняток `young` (рішення власника 2026-11-25, owner-answers-1126)."""
    if pin.get("kind") in AGE_EXEMPT or not expired_young(pin, today):
        return []
    return [f"виняток young прострочено {pin['young']['until']}: версія вже не молода — `just versions-prune`"]


def selftest_age() -> list[str]:
    """Самоперевірка правила віку на штучних записах: інакше поломку `check_age` не помітив би ніхто."""
    day = dt.date(2026, 11, 24)
    base = {"id": "t", "kind": "cargo", "pinned": "2026-11-20"}

    def young(until: str) -> dict:
        return {"accepted": "x", "adr": "y", "reason": "z", "until": until}

    cases = [
        ({**base, "published": "2026-11-01"}, False),  # 19 днів — гаразд
        ({**base, "published": "2026-11-06"}, False),  # рівно 14 — гаразд
        ({**base, "published": "2026-11-15"}, True),  # 5 на час закріплення, 9 сьогодні — молода
        ({**base, "published": "2026-11-15", "young": young("2026-11-28")}, False),
        ({**base, "published": "2026-11-15", "young": {"accepted": "x", "adr": "y", "reason": "z"}}, True),  # без until
        ({**base, "published": "2026-11-15", "young": young("2026-11-30")}, True),  # until не той
        ({**base, "published": "2026-11-11", "young": young("2026-11-24")}, False),  # останній день винятку
        ({**base, "published": "2026-11-11"}, True),  # 13 сьогодні — без винятку не можна
        ({**base, "published": "2026-11-07", "young": young("2026-11-20")}, False),  # прострочений — лише попередження
        ({**base, "published": "2026-11-07"}, False),  # була молодою, сьогодні 17 днів — гаразд
        ({**base, "published": "2026-11-01", "young": young("2026-11-14")}, True),  # зайвий
        ({**base, "published": "2026-11-21"}, True),  # закріплено раніше за публікацію
        ({**base, "published": "unknown"}, True),  # без пояснення
        ({**base, "published": "unknown", "published_unknown": "чому"}, False),
        ({"id": "t", "kind": "cargo", "published": "2026-11-01"}, True),  # без pinned
        ({"id": "t", "kind": "resource"}, False),  # вид поза правилом
    ]
    failures = [f"самоперевірка віку: випадок {i} — очікувалась {'помилка' if bad else 'згода'}"
                for i, (pin, bad) in enumerate(cases) if bool(check_age(pin, 14, day)) != bad]
    warned = [
        ({**base, "published": "2026-11-07", "young": young("2026-11-20")}, True),  # прострочений
        ({**base, "published": "2026-11-11", "young": young("2026-11-24")}, False),  # останній день
        ({**base, "published": "2026-11-07"}, False),  # без винятку
    ]
    failures += [f"самоперевірка віку: попередження {i} — очікувалось {'є' if want else 'немає'}"
                 for i, (pin, want) in enumerate(warned) if bool(age_warnings(pin, day)) != want]
    return failures


def cmd_check() -> int:
    reg = load_registry()
    pins = reg["pin"]
    errors: list[str] = []
    warnings: list[str] = []
    # Охолодження реєстру й Cargo — одне число (ADR-0092): інакше звіт і cargo розійдуться.
    cargo_age = tomllib.loads(read(ROOT / ".cargo/config.toml")).get("registry", {}).get("global-min-publish-age")
    if cargo_age != f"{reg.get('cooling_days')} days":
        errors.append(f"cooling_days = {reg.get('cooling_days')}, а .cargo/config.toml: global-min-publish-age = {cargo_age!r}")
    ids = [p["id"] for p in pins]
    for dup in sorted({i for i in ids if ids.count(i) > 1}):
        errors.append(f"повторений id {dup}")
    today = dt.date.today()
    errors += selftest_age()
    cargo_found = scan_cargo()
    for pin in pins:
        for field_name in ("id", "name", "kind", "version", "locations", "upstream", "policy"):
            if field_name not in pin:
                errors.append(f"{pin.get('id', '?')}: немає поля {field_name}")
        policy = pin.get("policy")
        if policy not in ("normal", "hold-until", "security-exception"):
            errors.append(f"{pin['id']}: невідома політика {policy}")
        if policy in ("hold-until", "security-exception"):
            if not pin.get("until") or not pin.get("adr"):
                errors.append(f"{pin['id']}: політика {policy} потребує until і adr")
            elif dt.date.fromisoformat(pin["until"]) < today:
                errors.append(f"{pin['id']}: строк {policy} {pin['until']} минув — рішення власника")
        for loc in pin.get("locations", []):
            err = check_location(pin, loc, cargo_found)
            if err:
                errors.append(f"{pin['id']}: {err}")
        errors += [f"{pin['id']}: {e}" for e in check_age(pin, int(reg.get("cooling_days", COOLING_DAYS)), today)]
        warnings += [f"{pin['id']}: {w}" for w in age_warnings(pin, today)]

    # Сканери: кожна знайдена закріплена версія має запис.
    direct = {(f.name, f.version.removeprefix("=")) for f in cargo_found}
    advisory_crates = {p["name"] for p in pins if p.get("advisory")}
    found = cargo_found + scan_lock(direct, advisory_crates) + scan_dockerfiles() + scan_misc() + scan_gradle()
    index = {(p["kind"], p["name"], p["version"]) for p in pins}
    for f in found:
        version = f.version[1:] if f.kind == "cargo" and f.version.startswith("=") else f.version
        if f.kind == "cargo" and not f.version.startswith("="):
            errors.append(f"{f.file}: {f.name} = \"{f.version}\" — версія не закріплена точно (=)")
        if (f.kind, f.name, version) not in index:
            errors.append(f"{f.file}: {f.kind} {f.name} {version} — немає в реєстрі")
    hashed = {loc["file"] for p in pins for loc in p.get("locations", []) if "sha256" in loc}
    for path in RESOURCES:
        if rel(path) not in hashed:
            errors.append(f"{rel(path)}: ресурс без запису з SHA-256 у реєстрі")
    for rustsec, review in sorted(deny_reviews().items()):
        if not any(p.get("advisory") == rustsec for p in pins):
            errors.append(f"deny.toml: виняток {rustsec} (review-by {review}) — немає запису в реєстрі")

    for w in warnings:
        print(f"versions-check: попередження: {w}", file=sys.stderr)
    for e in errors:
        print(f"versions-check: {e}", file=sys.stderr)
    if errors:
        print(f"versions-check: помилок {len(errors)}", file=sys.stderr)
        return 1
    print(f"versions-check: записів {len(pins)}, знайдено закріплених місць {len(found)} — усе зареєстровано й збігається")
    return 0


# --- Нові версії (мережа) ---------------------------------------------------------------------------------

USER_AGENT = "versions-outdated-script/1 (python-urllib)"
# Найменший проміжок між запитами до хоста, с. crates.io просить автоматичних клієнтів не частіше разу на
# секунду (політика доступу до даних crates.io); іншим хостам скрипт робить одиниці запитів.
MIN_INTERVAL = {"crates.io": 1.0}


@dataclass
class Net:
    blocked: dict[str, str] = field(default_factory=dict)
    process: str = ""
    last: dict[str, float] = field(default_factory=dict)
    # Відповіді 4xx/5xx (крім 404 — «немає такого»): ліміт запитів, відмова, збій сервера.
    http_errors: list[tuple[str, int, str]] = field(default_factory=list)

    def get(self, url: str, data: bytes | None = None, head: bool = False, accept: str | None = None):
        """(статус, заголовки, тіло) або None. Хост, що двічі не відповів, — заблокований; далі не питаємо."""
        host = urllib.parse.urlsplit(url).netloc
        if host in self.blocked:
            return None
        headers = {"User-Agent": USER_AGENT}
        if accept:
            headers["Accept"] = accept
        if data is not None:
            headers["Content-Type"] = "application/json"
        last = ""
        for _ in range(2):
            wait = self.last.get(host, 0.0) + MIN_INTERVAL.get(host, 0.0) - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self.last[host] = time.monotonic()
            req = urllib.request.Request(url, data=data, headers=headers, method="HEAD" if head else None)
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return resp.status, dict(resp.headers), (b"" if head else resp.read())
            except urllib.error.HTTPError as e:
                if e.code != 404:
                    self.http_errors.append((host, e.code, url))
                return e.code, dict(e.headers or {}), b""
            except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as e:
                last = str(getattr(e, "reason", e))
        self.blocked[host] = last
        return None

    def json(self, url: str, data: dict | None = None):
        r = self.get(url, data=json.dumps(data).encode() if data is not None else None, accept="application/json")
        if not r or r[0] != 200:
            return None
        return json.loads(r[2].decode("utf-8"))

    def text(self, url: str) -> str | None:
        r = self.get(url)
        return r[2].decode("utf-8", "replace") if r and r[0] == 200 else None

    def date_of(self, url: str) -> dt.date | None:
        r = self.get(url, head=True)
        if not r or r[0] != 200:
            return None
        lm = r[1].get("Last-Modified") or r[1].get("last-modified")
        if not lm:
            return None
        try:
            return dt.datetime.strptime(lm, "%a, %d %b %Y %H:%M:%S %Z").date()
        except ValueError:
            return None


PRERELEASE = re.compile(r"(?i)(alpha|beta|rc|-m\d|snapshot|dev|eap|preview|pre)")


def vkey(v: str):
    parts = re.split(r"[.+_-]", v)
    return [(0, int(p)) if p.isdigit() else (1, p) for p in parts]


def norm(pin: dict, v: str) -> str:
    """Версія без префікса «v» і без метаданих збірки «+…» (крім Debian, де «+deb12uN» — оновлення)."""
    v = v.split("@")[0].removeprefix("v")
    if pin["kind"] == "apt":
        return re.sub(r"\+b\d+$", "", v)
    return v.split("+")[0] if pin["kind"] in ("cargo", "crate", "host", "tool", "jdk") else v


def is_newer(pin: dict, candidate: str | None) -> bool:
    if candidate is None:
        return False
    a, b = norm(pin, candidate), norm(pin, pin["version"])
    if a == b:
        return False
    try:
        return vkey(a) > vkey(b)
    except TypeError:
        return True


def parse_date(s: str | None) -> dt.date | None:
    if not s:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


@dataclass
class Outdated:
    pin: dict
    latest: str | None = None
    date: dt.date | None = None
    eligible: str | None = None
    advisories: list[str] = field(default_factory=list)
    advisories_more: bool = False  # OSV повернув сторінку не повністю (next_page_token)
    note: str = ""


def look_crates(net: Net, name: str, o: Outdated, cutoff: dt.date):
    data = net.json(f"https://crates.io/api/v1/crates/{name}")
    if not data:
        o.note = "crates.io не відповів"
        return
    versions = [v for v in data.get("versions", []) if not v.get("yanked") and not PRERELEASE.search(v["num"])]
    versions.sort(key=lambda v: vkey(v["num"]), reverse=True)
    if versions:
        o.latest, o.date = versions[0]["num"], parse_date(versions[0].get("created_at"))
        cooled = [v for v in versions if (parse_date(v.get("created_at")) or dt.date.max) <= cutoff]
        o.eligible = cooled[0]["num"] if cooled else None
    # Найновіша в тій самій semver-лінії (для 0.x — та сама друга цифра): її бере `cargo update`.
    def line(v: str) -> tuple[str, ...]:
        parts = v.split("+")[0].split(".")
        return (parts[0], parts[1]) if parts[0] == "0" and len(parts) > 1 else (parts[0],)

    pinned = o.pin["version"]
    same_line = [v for v in versions if line(v["num"]) == line(pinned) and vkey(v["num"].split("+")[0]) > vkey(pinned.split("+")[0])]
    if same_line and same_line[0]["num"] != o.latest:
        d = parse_date(same_line[0].get("created_at"))
        o.note = f"сумісна новіша: {same_line[0]['num']} ({d.isoformat() if d else 'дата невідома'})"
    if not any(v["num"].split("+")[0] == pinned.split("+")[0] for v in data.get("versions", [])):
        o.note = "закріпленої версії немає на crates.io"


def maven_base(repo: str) -> str:
    return {"google": "https://dl.google.com/android/maven2", "central": "https://repo1.maven.org/maven2"}[repo]


def look_maven(net: Net, up: dict, o: Outdated, cutoff: dt.date):
    group, artifact = up["coordinate"].split(":")
    base = f"{maven_base(up['repo'])}/{group.replace('.', '/')}/{artifact}"
    meta = net.text(f"{base}/maven-metadata.xml")
    if not meta:
        o.note = f"{up['repo']}: metadata недоступні"
        return
    root = ET.fromstring(meta)
    versions = [v.text for v in root.iter("version") if v.text]
    prefix = up.get("prefix")
    stable = [v for v in versions if not PRERELEASE.search(v) and (not prefix or v.startswith(prefix))]
    stable.sort(key=vkey, reverse=True)
    if stable:
        o.latest = stable[0]
        o.date = net.date_of(f"{base}/{o.latest}/{artifact}-{o.latest}.pom")
        if o.date and o.date <= cutoff:
            o.eligible = o.latest
    if o.pin["version"].split("@")[0] not in versions:
        o.note = "закріпленої версії немає в репозиторії"


def look_github(net: Net, repo: str, o: Outdated, cutoff: dt.date, strip: str = "v"):
    data = net.json(f"https://api.github.com/repos/{repo}/releases/latest")
    if not data:
        o.note = "GitHub не відповів"
        return
    tag = data.get("tag_name", "")
    o.latest = tag[len(strip):] if strip and tag.startswith(strip) else tag
    o.date = parse_date(data.get("published_at"))
    if o.date and o.date <= cutoff:
        o.eligible = o.latest


def look_android(net: Net, up: dict, o: Outdated, cache: dict):
    path_prefix = up["prefix"]
    if "repo" not in cache:
        cache["repo"] = net.text("https://dl.google.com/android/repository/repository2-3.xml")
    text = cache["repo"]
    if not text:
        o.note = "репозиторій Android SDK недоступний"
        return
    root = ET.fromstring(text)
    found = []
    for pkg in root.iter("remotePackage"):
        path = pkg.get("path", "")
        channel = pkg.find("channelRef")
        if not path.startswith(path_prefix) or (channel is not None and channel.get("ref") != "channel-0"):
            continue
        if pkg.find("obsolete") is not None or pkg.get("obsolete") == "true":
            continue
        suffix = path[len(path_prefix):]
        if not re.fullmatch(r"\d+(\.\d+)*", suffix):
            continue  # передрелізи (-beta, -rc), розширення SDK (-ext), canary, «latest»
        urls = [u.text or "" for u in pkg.iter("url")]
        found.append((suffix, urls))
    found.sort(key=lambda f: vkey(f[0]), reverse=True)
    if not found:
        return
    suffix, urls = found[0]
    o.note = "дати публікації репозиторій не дає"
    if up.get("archive_build"):
        # cmdline-tools закріплено номером збірки архіву (commandlinetools-linux-<збірка>_latest.zip).
        builds = [m.group(1) for u in urls if (m := re.search(r"commandlinetools-linux-(\d+)_latest", u))]
        o.latest = builds[0] if builds else None
        o.note = f"збірка версії {suffix}; " + o.note
    elif up.get("major"):
        o.latest = suffix.split(".")[0]
        o.note = f"найновіша платформа {suffix}; " + o.note
    else:
        o.latest = suffix


def look_dockerhub(net: Net, up: dict, o: Outdated, cutoff: dt.date):
    repo = up["repo"]
    data = net.json(f"https://hub.docker.com/v2/repositories/{repo}/tags?page_size=100&name={up.get('name_filter', '')}")
    if not data:
        o.note = "Docker Hub не відповів"
        return
    rx = re.compile(up["tag_regex"])
    tags = [t for t in data.get("results", []) if rx.fullmatch(t["name"])]
    tags.sort(key=lambda t: vkey(t["name"]), reverse=True)
    if tags:
        o.latest, o.date = tags[0]["name"], parse_date(tags[0].get("last_updated"))
        if o.date and o.date <= cutoff:
            o.eligible = o.latest
    tag, digest = o.pin["version"].split("@sha256:")
    cur = net.json(f"https://hub.docker.com/v2/repositories/{repo}/tags/{tag}")
    if cur:
        if cur.get("digest") and cur["digest"] != f"sha256:{digest}":
            o.note = f"тег {tag} тепер указує на інший digest ({cur['digest'][:19]}…, оновлено {cur.get('last_updated', '')[:10]})"
    else:
        o.note = "закріпленого тегу немає на Docker Hub"


def look_debian(net: Net, up: dict, o: Outdated):
    data = net.json(f"https://sources.debian.org/api/src/{up['package']}/")
    if not data:
        o.note = "sources.debian.org не відповів"
        return
    suite = up.get("suite", "bookworm")
    def ours(s: str) -> bool:
        return (s == suite or s.startswith(suite + "-")) and "backports" not in s

    versions = [v["version"] for v in data.get("versions", []) if any(ours(s) for s in v.get("suites", []))]
    if versions:
        o.latest = versions[0]
        # Бінарний пакет буває перезбіркою (binNMU, «+bN») тієї самої вихідної версії.
        if o.latest == re.sub(r"\+b\d+$", "", o.pin["version"]):
            o.latest = o.pin["version"]
        o.note = f"найновіша у {suite} (без backports); дати не дає"


def look_rust(net: Net, channel: str, o: Outdated, cutoff: dt.date):
    text = net.text(f"https://static.rust-lang.org/dist/channel-rust-{channel}.toml")
    if not text:
        o.note = "static.rust-lang.org не відповів"
        return
    data = tomllib.loads(text)
    date = parse_date(data.get("date"))
    if channel == "stable":
        o.latest = data["pkg"]["rust"]["version"].split(" ")[0]
    else:
        o.latest = f"nightly-{data.get('date')}"
    o.date = date
    if date and date <= cutoff:
        o.eligible = o.latest


def look_gradle(net: Net, o: Outdated, cutoff: dt.date):
    data = net.json("https://services.gradle.org/versions/current")
    if not data:
        o.note = "services.gradle.org не відповів"
        return
    o.latest = data.get("version")
    bt = data.get("buildTime", "")
    o.date = dt.date(int(bt[:4]), int(bt[4:6]), int(bt[6:8])) if len(bt) >= 8 else None
    if o.date and o.date <= cutoff:
        o.eligible = o.latest


def look_adoptium(net: Net, up: dict, o: Outdated, cutoff: dt.date):
    data = net.json(
        f"https://api.adoptium.net/v3/assets/latest/{up['feature']}/hotspot?architecture=x64&image_type=jdk&os=linux&vendor=eclipse"
    )
    if not data:
        o.note = "api.adoptium.net не відповів"
        return
    rel_ = data[0]
    name = rel_.get("release_name", "")
    o.latest = name.removeprefix("jdk-")
    o.date = parse_date(rel_.get("binary", {}).get("updated_at"))
    if o.date and o.date <= cutoff:
        o.eligible = o.latest


def osv_query(net: Net, outs: list[Outdated]):
    """Чинні попередження OSV (RUSTSEC, GHSA, Debian) для закріплених версій — один пакетний запит."""
    queries, owners = [], []
    for o in outs:
        eco = o.pin.get("upstream", {}).get("osv")
        if not eco:
            continue
        name = o.pin["upstream"].get("osv_name", o.pin["name"])
        version = o.pin["version"]
        if eco.startswith("Debian"):
            name = o.pin["upstream"].get("package", name)
        queries.append({"package": {"name": name, "ecosystem": eco}, "version": version})
        owners.append(o)
    for start in range(0, len(queries), 500):
        data = net.json("https://api.osv.dev/v1/querybatch", {"queries": queries[start:start + 500]})
        if not data:
            for o in owners[start:start + 500]:
                o.advisories.append("OSV недоступний")
            continue
        for o, res in zip(owners[start:start + 500], data.get("results", [])):
            o.advisories += [v["id"] for v in res.get("vulns", [])]
            o.advisories_more = bool(res.get("next_page_token"))


def run_tool(args: list[str], cwd: Path, env: dict[str, str] | None = None) -> tuple[int | None, str]:
    try:
        p = subprocess.run(
            args, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900,
            env={**os.environ, **env} if env else None,
        )
        return p.returncode, (p.stdout + p.stderr)
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        return None, str(e)


def cmd_outdated() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    status_before = run_tool(["git", "status", "--porcelain"], ROOT)[1]
    reg = load_registry()
    today = dt.date.today()
    global COOLING_DAYS
    COOLING_DAYS = int(reg.get("cooling_days", COOLING_DAYS))  # з реєстру; типово 14 (ADR-0092)
    cutoff = today - dt.timedelta(days=COOLING_DAYS)
    in_container = Path("/.dockerenv").exists()
    net = Net(process="контейнер Docker, python3" if in_container else "хост, python3")
    outs: list[Outdated] = []
    cache: dict = {}
    for pin in reg["pin"]:
        o = Outdated(pin)
        up = pin["upstream"]
        src = up["source"]
        try:
            if src == "crates.io":
                look_crates(net, up.get("name", pin["name"]), o, cutoff)
            elif src == "maven":
                look_maven(net, up, o, cutoff)
            elif src == "github":
                look_github(net, up["repo"], o, cutoff, up.get("strip", "v"))
            elif src == "android-repo":
                look_android(net, up, o, cache)
            elif src == "dockerhub":
                look_dockerhub(net, up, o, cutoff)
            elif src == "debian":
                look_debian(net, up, o)
            elif src == "rust-stable":
                look_rust(net, "stable", o, cutoff)
            elif src == "rust-nightly":
                look_rust(net, "nightly", o, cutoff)
            elif src == "gradle":
                look_gradle(net, o, cutoff)
            elif src == "adoptium":
                look_adoptium(net, up, o, cutoff)
            elif src in ("manual", "none"):
                o.note = up.get("note", "перевіряється вручну")
            elif src == "bundled":
                o.note = up.get("note", "оновлюється разом із крейтом")
            else:
                o.note = f"невідоме джерело {src}"
        except (ET.ParseError, KeyError, ValueError, json.JSONDecodeError) as e:
            o.note = f"помилка розбору: {e}"
        outs.append(o)
    osv_query(net, outs)

    # cargo і cargo-deny ходять у мережу самі, зі своїми повторами. Якщо індекс crates.io чи GitHub (база
    # RUSTSEC) уже не відповів скрипту, їх не запускаємо: інакше хвилини очікування замість одного рядка.
    # CARGO_NET_RETRY=1 — одна повторна спроба, як вимагає AGENTS.md §4.
    net.get("https://index.crates.io/config.json")
    net.get("https://github.com/rustsec/advisory-db", head=True)
    cargo_env = {"CARGO_NET_RETRY": "1", "CARGO_HTTP_TIMEOUT": "30"}
    if "index.crates.io" in net.blocked:
        skipped = (None, "індекс crates.io недоступний (розділ «Недоступні адреси»)")
        cargo_update = cargo_update_fuzz = skipped
    else:
        cargo_update = run_tool(["cargo", "update", "--dry-run"], ROOT, cargo_env)
        cargo_update_fuzz = run_tool(["cargo", "update", "--dry-run", "--manifest-path", "fuzz/Cargo.toml"], ROOT, cargo_env)
    deny = run_tool(["cargo", "deny", "--version"], ROOT)
    if deny[0] != 0:
        deny_text, deny_state = "", "пропущено: cargo-deny немає на цій машині (є в контейнері dev)"
    elif "github.com" in net.blocked or "index.crates.io" in net.blocked:
        deny_text, deny_state = "", "пропущено: база RUSTSEC (github.com) або індекс crates.io недоступні"
    else:
        deny = run_tool(["cargo", "deny", "--locked", "check", "advisories"], ROOT, cargo_env)
        deny_text = deny[1]
        deny_state = "зелений" if deny[0] == 0 else f"код {deny[0]}"

    lines = [
        f"# Звіт versions-outdated, {today.isoformat()}",
        "",
        f"Охолодження — {COOLING_DAYS} днів (до {cutoff.isoformat()} включно). Де джерело не дає дати публікації — «дата невідома», а не «охолоджено».",
        f"Запущено: {net.process}.",
        "Для транзитивних крейтів (`crate:`) «Найновіша» часто — нова несумісна лінія, яку може принести лише батьківський",
        "крейт; що `cargo update` справді взяв би — у примітці «сумісна новіша» і в розділі `cargo update --dry-run`.",
        "",
    ]
    # Строки перегляду ближчі за 30 днів — окремими рядками вгорі (AGENTS.md §8).
    for p in sorted((p for p in reg["pin"] if p.get("until")), key=lambda p: p["until"]):
        days = (dt.date.fromisoformat(p["until"]) - today).days
        if days < REVIEW_WARN_DAYS:
            lines.append(f"**Перегляд через {days} дн.: `{p['id']}`, {p['policy']} до {p['until']} ({p['adr']}).**")
            lines.append("")
    lines += [
        "| Запис | Закріплено | Найновіша | Дата | Охолодження | Можна взяти | Політика | Попередження | Примітка |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    debian_lists: list[tuple[str, list[str], bool]] = []
    for o in outs:
        pin = o.pin
        ver = pin["version"]
        latest = o.latest or "—"
        newer = is_newer(pin, o.latest)
        if o.latest is None:
            cool = "—"
        elif not newer:
            # Та сама версія: охолодження показує вік самої закріпленої версії.
            cool = "та сама" + (f"; їй менше {COOLING_DAYS} дн." if o.date and o.date > cutoff else "")
        elif o.date is None:
            cool = "дата невідома"
        else:
            cool = "минуло" if o.date <= cutoff else f"ні, до {(o.date + dt.timedelta(days=COOLING_DAYS)).isoformat()}"
        take = o.eligible if is_newer(pin, o.eligible) else None
        policy = pin["policy"] + (f" до {pin['until']} ({pin['adr']})" if pin.get("until") else "")
        advisories = sorted(set(o.advisories))
        if pin.get("upstream", {}).get("osv", "").startswith("Debian") and advisories and advisories != ["OSV недоступний"]:
            debian_lists.append((pin["id"], advisories, o.advisories_more))
            adv = f"{'≥' if o.advisories_more else ''}{len(advisories)} CVE Debian (перелік нижче)"
        else:
            adv = (", ".join(advisories) or "—") + (" і ще (OSV: next_page_token)" if o.advisories_more else "")
        mark = " ⬆" if newer else ""
        lines.append(
            f"| `{pin['id']}` | {ver[:40]} | {latest[:40]}{mark} | {o.date.isoformat() if o.date else '—'} | {cool} | "
            f"{take or '—'} | {policy} | {adv} | {o.note} |"
        )
    if debian_lists:
        lines += [
            "",
            "## Попередження Debian (OSV, Debian:12)",
            "",
            "OSV перелічує всі CVE, від яких закріплена версія пакета не виправлена в Debian, зокрема ті, що Debian",
            "позначив «no-dsa», «unimportant» або ще не виправив. Дія можлива лише тоді, коли в колонці «Найновіша» є",
            "нова версія для bookworm; інакше нова дата знімка Debian (ADR-0089) нічого не змінить.",
            "",
        ]
        for pid, ids, more_pages in debian_lists:
            shown = ", ".join(ids[:DEBIAN_LIST_MAX])
            more = f" і ще {len(ids) - DEBIAN_LIST_MAX} (повний перелік — OSV, пакет Debian:12)" if len(ids) > DEBIAN_LIST_MAX else ""
            lines.append(f"- `{pid}` ({'≥' if more_pages else ''}{len(ids)}): {shown}{more}")
    # Вік на час закріплення (ADR-0092, ревізія 2026-11-24): винятки й записи без дати.
    lines += ["", "## Вік на час закріплення", ""]
    for p in reg["pin"]:
        if p["kind"] in AGE_EXEMPT or not p.get("pinned"):
            continue
        if p.get("published") == "unknown":
            lines.append(f"- `{p['id']}` {p['version'][:40]}: дати публікації немає — {p.get('published_unknown', '')}")
        elif p.get("young"):
            age = (dt.date.fromisoformat(p["pinned"]) - dt.date.fromisoformat(p["published"])).days
            lines.append(f"- `{p['id']}` {p['version'][:40]}: закріплено через {age} дн. після публікації — виняток {p['young'].get('adr')} від {p['young'].get('accepted')}, чинний до {p['young'].get('until')} включно")
        elif p.get("published"):
            age = (dt.date.fromisoformat(p["pinned"]) - dt.date.fromisoformat(p["published"])).days
            if age < COOLING_DAYS:
                lines.append(f"- `{p['id']}` {p['version'][:40]}: закріплено через {age} дн. після публікації; тепер старша за {COOLING_DAYS} дн., винятку не треба")
    lines += ["", "## Строки перегляду", ""]
    soon = [p for p in reg["pin"] if p.get("until")]
    for p in sorted(soon, key=lambda p: p["until"]):
        days = (dt.date.fromisoformat(p["until"]) - today).days
        flag = " — **менше 30 днів**" if days < REVIEW_WARN_DAYS else ""
        lines.append(f"- `{p['id']}`: {p['policy']} до {p['until']} ({p['adr']}{', ' + p['advisory'] if p.get('advisory') else ''}), лишилось {days} дн.{flag}")
    lines += [
        "",
        "## cargo update --dry-run (робочий простір)",
        "",
        "```",
        (cargo_update[1].strip() if cargo_update[0] is not None else f"пропущено: {cargo_update[1]}"),
        "```",
        "",
        "## cargo update --dry-run (fuzz)",
        "",
        "```",
        (cargo_update_fuzz[1].strip() if cargo_update_fuzz[0] is not None else f"пропущено: {cargo_update_fuzz[1]}"),
        "```",
        "",
        f"## cargo deny check advisories: {deny_state}",
        "",
    ]
    if deny_text:
        lines += ["```", deny_text.strip()[-4000:], "```", ""]
    if net.http_errors:
        lines += ["## Відповіді з помилкою HTTP (дані цих записів неповні)", ""]
        for host, code, url in net.http_errors:
            lines.append(f"- {host}: {code} — {url}")
        lines.append("")
    if net.blocked:
        lines += ["## Недоступні адреси (AGENTS.md §4: що дозволити в брандмауері)", ""]
        for host, reason in sorted(net.blocked.items()):
            lines.append(f"- {net.process} → {host}:443 (HTTPS): {reason}")
        lines.append("")
    report = "\n".join(lines) + "\n"
    out_dir = ROOT / "dist"
    out_dir.mkdir(exist_ok=True)
    out = out_dir / f"versions-outdated-{today.strftime('%Y%m%d')}.md"
    out.write_text(report, encoding="utf-8", newline="\n")
    print(report)
    print(f"Звіт: {rel(out)}")
    status_after = run_tool(["git", "status", "--porcelain"], ROOT)[1]
    if status_after != status_before:
        print("versions-outdated: стан репозиторію змінився — так не має бути", file=sys.stderr)
        return 1
    if net.blocked:
        print("versions-outdated: деякі адреси недоступні — див. кінець звіту", file=sys.stderr)
        return 2
    if net.http_errors:
        print("versions-outdated: деякі відповіді з помилкою HTTP (ліміт запитів?) — див. кінець звіту", file=sys.stderr)
        return 3
    return 0


# --- Дати закріплення й публікації (ADR-0092, ревізія 2026-11-24) ----------------------------------------


def git(*args: str) -> str:
    return subprocess.run(
        ["git", "-c", "safe.directory=*", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
        errors="replace", check=True,
    ).stdout


class History:
    """Вміст файлів у кожному коміті, що їх змінював (від найстаршого); кеш на весь прогін."""

    def __init__(self) -> None:
        self.commits: dict[str, list[tuple[str, str]]] = {}
        self.blobs: dict[tuple[str, str], str | None] = {}
        self.locks: dict[tuple[str, str], set[tuple[str, str]]] = {}

    def of(self, file: str) -> list[tuple[str, str]]:
        if file not in self.commits:
            out = git("log", "--reverse", "--format=%H %cs", "--", file)
            self.commits[file] = [tuple(line.split()) for line in out.splitlines() if line.strip()]
        return self.commits[file]

    def text(self, commit: str, file: str) -> str | None:
        key = (commit, file)
        if key not in self.blobs:
            try:
                self.blobs[key] = git("show", f"{commit}:{file}")
            except subprocess.CalledProcessError:
                self.blobs[key] = None
        return self.blobs[key]

    def lock(self, commit: str, file: str) -> set[tuple[str, str]]:
        key = (commit, file)
        if key not in self.locks:
            text = self.text(commit, file)
            packages = tomllib.loads(text).get("package", []) if text else []
            self.locks[key] = {(p["name"], p["version"].split("+")[0]) for p in packages}
        return self.locks[key]

    def first(self, file: str, present) -> str | None:
        """Дата першого коміту, де `present(commit)` істинне."""
        for commit, date in self.of(file):
            if present(commit):
                return date
        return None


def pinned_date(pin: dict, history: History) -> str | None:
    """Дата коміту, у якому закріплена версія вперше з'явилася в першому місці запису."""
    version = pin["version"]
    for loc in pin.get("locations", []):
        if "cargo" in loc or "lock" in loc:
            name = loc.get("cargo") or loc["lock"]
            file = loc.get("file", "Cargo.lock")
            if "cargo" in loc and not any(p["name"] == name for p in lock_packages(ROOT / file)):
                file = "fuzz/Cargo.lock"
            return history.first(file, lambda c: (name, version.split("+")[0]) in history.lock(c, file))
        if "pattern" in loc:
            rx = re.compile(loc["pattern"].replace("{version}", re.escape(version)), re.M)
            return history.first(loc["file"], lambda c: bool(rx.search(history.text(c, loc["file"]) or "")))
    return None


def index_path(name: str) -> str:
    """Шлях запису крейта в індексі crates.io (як у кеші Cargo)."""
    n = name.lower()
    if len(n) <= 2:
        return f"{len(n)}/{n}"
    if len(n) == 3:
        return f"3/{n[0]}/{n}"
    return f"{n[:2]}/{n[2:4]}/{n}"


def published_from_cargo_cache(name: str, version: str) -> str | None:
    """Дата публікації версії з кешу індексу Cargo (поле `pubtime`, яке пише реєстр) — без мережі."""
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    for cache in sorted((home / "registry" / "index").glob("*/.cache")):
        path = cache / index_path(name)
        if not path.exists():
            continue
        for chunk in path.read_bytes().split(b"\0"):
            if not chunk.startswith(b"{"):
                continue
            try:
                entry = json.loads(chunk)
            except ValueError:
                continue
            if entry.get("vers", "").split("+")[0] == version.split("+")[0] and entry.get("pubtime"):
                return entry["pubtime"][:10]
    return None


def published_from_network(net: "Net", pin: dict) -> str | None:
    """Дата публікації закріпленої версії з реєстру (лише з --network). Повертає None, якщо реєстр її не дає."""
    up, version = pin["upstream"], pin["version"]
    src = up["source"]
    if src == "crates.io":
        data = net.json(f"https://crates.io/api/v1/crates/{up.get('name', pin['name'])}")
        for v in (data or {}).get("versions", []):
            if v["num"].split("+")[0] == version.split("+")[0]:
                return (v.get("created_at") or "")[:10] or None
    elif src == "maven":
        group, artifact = up["coordinate"].split(":")
        base = f"{maven_base(up['repo'])}/{group.replace('.', '/')}/{artifact}"
        v = version.split("@")[0]
        d = net.date_of(f"{base}/{v}/{artifact}-{v}.pom")
        return d.isoformat() if d else None
    elif src == "github":
        tag = up.get("strip", "v") + version if not version.startswith(up.get("strip", "v")) else version
        data = net.json(f"https://api.github.com/repos/{up['repo']}/releases/tags/{tag}")
        return ((data or {}).get("published_at") or "")[:10] or None
    elif src == "rust-stable":
        text = net.text(f"https://static.rust-lang.org/dist/channel-rust-{version}.toml")
        return tomllib.loads(text).get("date") if text else None
    elif src == "gradle":
        data = net.json("https://services.gradle.org/versions/all") or []
        for v in data:
            if v.get("version") == version:
                bt = v.get("buildTime", "")
                return f"{bt[:4]}-{bt[4:6]}-{bt[6:8]}" if len(bt) >= 8 else None
    elif src == "adoptium":
        name = urllib.parse.quote(f"jdk-{version}")
        data = net.json(f"https://api.adoptium.net/v3/assets/release_name/eclipse/{name}?architecture=x64&image_type=jdk&os=linux")
        if isinstance(data, list) and data:
            data = data[0]
        return ((data or {}).get("timestamp") or "")[:10] or None
    elif src == "dockerhub":
        tag, digest = version.split("@sha256:")
        data = net.json(f"https://hub.docker.com/v2/repositories/{up['repo']}/tags/{tag}")
        # Дата тегу правдива, лише поки тег указує на закріплений digest.
        if data and data.get("digest") == f"sha256:{digest}":
            return (data.get("tag_last_pushed") or data.get("last_updated") or "")[:10] or None
    return None


def set_fields(text: str, pin_id: str, fields: dict[str, str]) -> str:
    """Ставить рядкові поля запису `pin_id` у тексті versions.toml одразу після `version = …`."""
    start = text.index(f'id = "{pin_id}"\n')
    end = text.find("\n[[pin]]", start)
    end = len(text) if end < 0 else end
    block = text[start:end]
    lines = [l for l in block.split("\n") if not any(l.startswith(f"{k} = ") for k in fields)]
    at = next(i for i, l in enumerate(lines) if l.startswith("version = ")) + 1
    lines[at:at] = [f"{k} = {json.dumps(v, ensure_ascii=False)}" for k, v in fields.items()]
    return text[:start] + "\n".join(lines) + text[end:]


def cmd_dates(network: bool) -> int:
    reg = load_registry()
    text = read(REGISTRY)
    history = History()
    net = Net(process="хост, python3") if network else None
    today = dt.date.today().isoformat()
    filled = unknown = 0
    for pin in reg["pin"]:
        if pin["kind"] in AGE_EXEMPT:
            continue
        fields: dict[str, str] = {}
        pinned = pin.get("pinned") or pinned_date(pin, history)
        if pinned:
            fields["pinned"] = pinned
        published = pin.get("published")
        if published in (None, "unknown"):
            src = pin["upstream"]["source"]
            found = None
            if src == "crates.io":
                found = published_from_cargo_cache(pin["upstream"].get("name", pin["name"]), pin["version"])
            elif src == "rust-nightly":
                found = pin["version"].removeprefix("nightly-")
            elif pin["kind"] == "debian-snapshot":
                # Версія — сама мить знімка архіву (snapshot.debian.org), тобто дата його стану.
                v = pin["version"]
                found = f"{v[:4]}-{v[4:6]}-{v[6:8]}"
            if found is None and net is not None:
                found = published_from_network(net, pin)
            if found:
                fields["published"] = found
                if pin.get("published_unknown"):
                    fields["published_unknown"] = ""
            elif published is None:
                fields["published"] = "unknown"
                fields["published_unknown"] = (
                    f"не отримано {today}: "
                    + ("реєстр дати не дав" if network else "потрібна мережа (`just versions-dates --network`)")
                )
        if fields:
            text = set_fields(text, pin["id"], fields)
            filled += 1
        if fields.get("published", published) == "unknown":
            unknown += 1
    # Порожній `published_unknown` після знайденої дати — прибрати.
    text = re.sub(r'\npublished_unknown = ""', "", text)
    REGISTRY.write_text(text, encoding="utf-8", newline="\n")
    print(f"versions-dates: оновлено записів {filled}; без дати публікації — {unknown}")
    if net is not None and net.blocked:
        for host, reason in sorted(net.blocked.items()):
            print(f"versions-dates: {net.process} → {host}:443: {reason}", file=sys.stderr)
        return 2
    return 0


ADR_0092 = ROOT / "docs/decisions/ADR-0092-min-publish-age.md"
HISTORY_HEADER = "## Історія винятків `young`"


def cmd_prune() -> int:
    """`just versions-prune`: прибирає з versions.toml прострочені винятки `young` і дописує їх у таблицю історії
    ADR-0092 (рішення власника 2026-11-25, owner-answers-1126)."""
    reg = load_registry()
    today = dt.date.today()
    text = read(REGISTRY)
    rows = []
    for pin in reg["pin"]:
        if not expired_young(pin, today):
            continue
        young = pin["young"]
        start = text.index(f'id = "{pin["id"]}"\n')
        end = text.find("\n[[pin]]", start)
        end = len(text) if end < 0 else end
        block = re.sub(r"\nyoung = \{[^\n]*\}", "", text[start:end], count=1)
        text = text[:start] + block + text[end:]
        rows.append(
            f"| `{pin['id']}` {pin['version'][:40]} | {pin.get('published')} | {pin.get('pinned')} | {young['until']} | "
            f"{today.isoformat()} | {young.get('accepted')}, {young.get('adr')}: {young.get('reason')} |"
        )
    if not rows:
        print("versions-prune: прострочених винятків young немає")
        return 0
    adr = read(ADR_0092)
    if HISTORY_HEADER not in adr:
        return print(f"versions-prune: у {rel(ADR_0092)} немає розділу «{HISTORY_HEADER}»", file=sys.stderr) or 1
    head, _, tail = adr.partition(HISTORY_HEADER)
    # Рядки дописуються в кінець таблиці розділу: таблиця — останній блок рядків «|» у розділі.
    lines = tail.split("\n")
    last = max(i for i, line in enumerate(lines) if line.startswith("|"))
    lines[last + 1:last + 1] = rows
    ADR_0092.write_text(head + HISTORY_HEADER + "\n".join(lines), encoding="utf-8", newline="\n")
    REGISTRY.write_text(text, encoding="utf-8", newline="\n")
    for row in rows:
        print(f"versions-prune: {row.split('|')[1].strip()} — прибрано, записано в ADR-0092")
    return 0


def main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "dates":
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        return cmd_dates("--network" in sys.argv[2:])
    if len(sys.argv) != 2 or sys.argv[1] not in ("check", "outdated", "prune"):
        print(__doc__)
        return 2
    # Консоль Windows може мати кодову сторінку 1251/437; вивід українською — завжди UTF-8.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if sys.argv[1] == "prune":
        return cmd_prune()
    return cmd_check() if sys.argv[1] == "check" else cmd_outdated()


if __name__ == "__main__":
    sys.exit(main())
