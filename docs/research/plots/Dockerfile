# Образ для графіків docs/research (РС7, схвалено власником). Поза `just check` і `just build-repro`:
# графіки будуються лише вручну, рецептом `just sim-plots` на хості. Та сама база, що в основного образу.
FROM rust:1.100.0-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea

ENV SOURCE_DATE_EPOCH=1793750400 \
    TZ=UTC \
    LC_ALL=C.UTF-8 \
    MPLBACKEND=Agg

# apt — лише зі знімка snapshot.debian.org із датою в адресі (ADR-0089): версії пакетів нижче не зникають
# після оновлення Debian, а транзитивні залежності беруться з того самого знімка. Підписи перевіряються.
COPY docker/debian-snapshot.sources /etc/apt/sources.list.d/debian.sources

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        python3=3.11.2-1+b1 \
        python3-matplotlib=3.6.3-1+b1 \
        python3-numpy=1:1.24.2-1+deb12u1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
