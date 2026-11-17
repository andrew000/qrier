# Єдиний образ для docker compose, act і GitHub Actions (AGENTS.md §4, §6).
# Версія Rust збігається з rust-toolchain.toml. Змінювати лише разом.
FROM rust:1.100.0-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea

# Фіксована мітка часу для відтворюваних артефактів: 2026-11-04T00:00:00Z.
ENV SOURCE_DATE_EPOCH=1793750400 \
    TZ=UTC \
    LC_ALL=C.UTF-8

# apt — лише зі знімка snapshot.debian.org із датою в адресі (ADR-0089): версії пакетів нижче не зникають
# після оновлення Debian, а транзитивні залежності беруться з того самого знімка. Підписи перевіряються.
COPY docker/debian-snapshot.sources /etc/apt/sources.list.d/debian.sources

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        sqlite3=3.40.1-2+deb12u2 \
        libsqlite3-dev=3.40.1-2+deb12u2 \
    && rm -rf /var/lib/apt/lists/*

# Компоненти clippy і rustfmt задані в rust-toolchain.toml.
WORKDIR /opt/toolchain
COPY rust-toolchain.toml ./
RUN rustup toolchain install

RUN cargo install --locked --version 1.59.0 just \
    && cargo install --locked --version 0.20.2 cargo-deny \
    && cargo install --locked --version 0.13.2 cargo-fuzz \
    && rm -rf "$CARGO_HOME/registry" "$CARGO_HOME/git"

# act: бінарний реліз із перевіркою SHA-256 з checksums.txt релізу v0.2.96.
RUN set -eu; \
    case "$(uname -m)" in \
        x86_64) asset=act_Linux_x86_64.tar.gz; sum=b861e901c9062d841c6e8ecd36cdf27e0ce39ea0124cfd93de6efcebea0e16e7 ;; \
        aarch64) asset=act_Linux_arm64.tar.gz; sum=158a16eee7394c266ee87dee9f15ca5f219d47193f7a1df9bad9093774e340c4 ;; \
        *) echo "Непідтримувана архітектура: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/act.tar.gz "https://github.com/nektos/act/releases/download/v0.2.96/$asset"; \
    echo "$sum  /tmp/act.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/act.tar.gz -C /usr/local/bin act; \
    rm /tmp/act.tar.gz

# Nightly лише для cargo fuzz: на stable цей інструмент не працює (ADR-0004).
# Збірка, тести й release-артефакти ніколи його не використовують.
# llvm-tools-preview потрібен для `cargo fuzz coverage`.
RUN rustup toolchain install nightly-2026-11-01 --profile minimal --component llvm-tools-preview

WORKDIR /workspace

# perf для одного профільного прогону симулятора (запит схвалено власником, зупинка С-Б). Окремий шар у
# кінці, щоб не перезбирати інструменти вище. Працює лише в сервісі `profile` з CAP_SYS_ADMIN.
RUN apt-get update \
    && apt-get install -y --no-install-recommends linux-perf=6.1.176-1 \
    && rm -rf /var/lib/apt/lists/*

# Стандартна бібліотека Windows для `cargo check` транспортних крейтів без лінкування (рішення власника,
# гілка transport-lan): несумісність із Windows видно одразу, а MSVC і лінкер не потрібні.
RUN rustup target add --toolchain 1.100.0 x86_64-pc-windows-msvc

# `ip` лише для `just lan-test` (вказівка власника 2026-11-10): контейнер вузла з NET_ADMIN видаляє маршрут
# за замовчуванням, і тест доводить, що вузли працюють без виходу назовні.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2=6.1.0-3 \
    && rm -rf /var/lib/apt/lists/*

