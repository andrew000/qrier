# Єдина точка входу (AGENTS.md §5). Рецепти виконуються в контейнері:
#   docker compose run --rm dev just check
# Винятки: `ci` — у сервісі `ci`; `build-repro` — на хості, бо сам керує контейнерами.

set shell := ["bash", "-euo", "pipefail", "-c"]
set windows-shell := ["powershell.exe", "-NoProfile", "-Command"]

# Cargo не працює з workspace без учасників, тому до появи першого крейта перевірки
# явно повідомляють про пропуск. Видалити разом із додаванням qrier-crypto.
skip_if_empty := 'cargo metadata --no-deps --format-version 1 --locked | grep -q "\"packages\":\[\]" && { echo "Workspace без крейтів: перевірку пропущено"; exit 0; };'

default:
    @just --list

# Перевірка форматування
fmt:
    @{{ skip_if_empty }} cargo fmt --all -- --check

# Лінтер, попередження є помилками
clippy:
    @{{ skip_if_empty }} cargo clippy --workspace --all-targets --locked -- -D warnings

# Усі тести workspace
test:
    @{{ skip_if_empty }} cargo test --workspace --locked

# Ліцензії, вразливості, заборонені крейти, джерела
deny:
    @{{ skip_if_empty }} cargo deny --locked check

# Документація, попередження є помилками
doc:
    @{{ skip_if_empty }} RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# Фаззинг цілі t; типова тривалість — 1 година. Nightly лише тут (ADR-0004)
fuzz t seconds="3600":
    cargo +nightly-2026-11-01 fuzz run {{ t }} -- -max_total_time={{ seconds }}

# Симулятор із параметрами за замовчуванням (крейт tests/sim, поки відсутній)
sim:
    cargo run --release --locked -p qrier-sim

# Повна перевірка перед злиттям
check: fmt clippy test deny doc

# Локальний прогін GitHub Actions у тому самому образі: docker compose run --rm ci just ci
ci:
    act -j check --pull=false -P ubuntu-latest=qrier-dev:local --container-daemon-socket -

# Дві чисті release-збірки і порівняння sha256 (запуск на хості)
build-repro:
    docker compose build repro
    docker compose run --rm repro just _repro-clean
    docker compose run --rm repro just _repro-once a
    docker compose run --rm repro just _repro-once b
    docker compose run --rm repro just _repro-compare

[private]
_repro-clean:
    rm -rf /out/a /out/b /out/SHA256SUMS

# Одна збірка в чистому контейнері: залежності лише з vendor, шляхи очищені
[private]
_repro-once slot:
    #!/usr/bin/env bash
    set -euo pipefail
    export CARGO_TARGET_DIR=/tmp/repro-target
    export RUSTFLAGS="--remap-path-prefix=/workspace=/qrier --remap-path-prefix=/tmp/vendor=/vendor --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$RUSTUP_HOME=/rustup"
    mkdir -p "/out/{{ slot }}"
    {{ skip_if_empty }}
    cargo vendor --locked --versioned-dirs /tmp/vendor > /tmp/vendor.toml
    cargo build --release --locked --offline --workspace --config /tmp/vendor.toml
    find "$CARGO_TARGET_DIR/release" -maxdepth 1 -type f -executable -exec cp -t "/out/{{ slot }}" {} +

# Розбіжність будь-якого артефакту є помилкою
[private]
_repro-compare:
    #!/usr/bin/env bash
    set -euo pipefail
    cd /out
    (cd a && find . -type f | LC_ALL=C sort | xargs -r sha256sum) > /tmp/a.sums
    (cd b && find . -type f | LC_ALL=C sort | xargs -r sha256sum) > /tmp/b.sums
    diff -u /tmp/a.sums /tmp/b.sums
    cp /tmp/a.sums SHA256SUMS
    echo "Збірки ідентичні, артефактів: $(wc -l < SHA256SUMS)"
    cat SHA256SUMS
