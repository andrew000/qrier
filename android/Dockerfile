# Окремий образ для Android-збірки (етап 2, рішення власника 2026-11-15; ADR-0087). Основний образ
# (`Dockerfile` у корені) не росте: `just check`, `act` і `just build-repro` його не зачіпають.
# Та сама пінована база й той самий Rust, що в основному образі (rust-toolchain.toml).
FROM rust:1.100.0-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea

# Фіксована мітка часу для відтворюваних артефактів, як в основному образі: 2026-11-04T00:00:00Z.
ENV SOURCE_DATE_EPOCH=1793750400 \
    TZ=UTC \
    LC_ALL=C.UTF-8 \
    ANDROID_HOME=/opt/android-sdk \
    ANDROID_SDK_ROOT=/opt/android-sdk \
    ANDROID_NDK_HOME=/opt/android-sdk/ndk/30.0.16248370 \
    GRADLE_HOME=/opt/gradle-9.9.1 \
    JAVA_HOME=/opt/jdk-17.0.21+9
ENV PATH=$PATH:/opt/jdk-17.0.21+9/bin:/opt/android-sdk/cmdline-tools/latest/bin:/opt/gradle-9.9.1/bin

# JDK 17 для sdkmanager і Gradle (AGP 9.5 вимагає 17): архів Eclipse Temurin 17.0.21+9 з перевіркою SHA-256
# (рішення власника 2026-11-16, ADR-0087). Не apt: пінована версія пакета зникає з дзеркала Debian після
# наступного оновлення, а архів із SHA-256 той самий і через пів року. Без жодного apt-get цей образ
# залежить лише від дайджесту бази й пінованих сум; unzip і python3 уже є в базі.
RUN set -eu; \
    tgz=OpenJDK17U-jdk_x64_linux_hotspot_17.0.21_9.tar.gz; \
    curl -fsSL -o "/tmp/$tgz" "https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.21%2B9/$tgz"; \
    echo "8b9b611d917e3dfd8419d3566b5949226f69b052fed7e109c1368add1dfe8711  /tmp/$tgz" | sha256sum -c -; \
    tar -xzf "/tmp/$tgz" -C /opt; \
    rm "/tmp/$tgz"; \
    test -x /opt/jdk-17.0.21+9/bin/java

# Rust тієї самої версії з цілями Android (arm64-v8a і x86_64, рішення власника 2026-11-15).
WORKDIR /opt/toolchain
COPY rust-toolchain.toml ./
RUN rustup toolchain install \
    && rustup target add --toolchain 1.100.0 aarch64-linux-android x86_64-linux-android

RUN cargo install --locked --version 1.59.0 just \
    && cargo install --locked --version 4.1.2 cargo-ndk \
    && rm -rf "$CARGO_HOME/registry" "$CARGO_HOME/git"

# Android SDK command-line tools 23.0 (build 16111833): архів перевіряється за SHA-256, обчисленим під час
# пінування, і за SHA-1 з маніфесту Google repository2-3.xml (ADR-0087).
RUN set -eu; \
    zip=commandlinetools-linux-16111833_latest.zip; \
    curl -fsSL -o "/tmp/$zip" "https://dl.google.com/android/repository/$zip"; \
    echo "0877a1d048fe4a24efe2eff536ca4223f7adeb58648bb81909d33c446918cfa8  /tmp/$zip" | sha256sum -c -; \
    echo "e025545c62a8e64c7559119566a569fb1dec5f60  /tmp/$zip" | sha1sum -c -; \
    mkdir -p "$ANDROID_HOME/cmdline-tools"; \
    unzip -q "/tmp/$zip" -d /tmp/cmdline-tools; \
    mv /tmp/cmdline-tools/cmdline-tools "$ANDROID_HOME/cmdline-tools/latest"; \
    rm -rf "/tmp/$zip" /tmp/cmdline-tools

# Ліцензію Android SDK приймає виконавець у цьому кроці: власник її читав і приймав (рішення власника
# 2026-11-15, ADR-0087). sdkmanager перевіряє SHA-1 кожного архіву з маніфесту Google; ревізії
# встановленого звіряються нижче, тож інша ревізія тих самих пакетів зупиняє збірку образу.
RUN set -eu; \
    yes | sdkmanager --sdk_root="$ANDROID_HOME" --licenses > /dev/null; \
    sdkmanager --sdk_root="$ANDROID_HOME" --install \
        "ndk;30.0.16248370" \
        "platforms;android-37.0" \
        "build-tools;36.0.0" > /dev/null; \
    grep -qx 'Pkg.Revision = 30.0.16248370' "$ANDROID_HOME/ndk/30.0.16248370/source.properties"; \
    grep -qx 'Pkg.Revision=36.0.0' "$ANDROID_HOME/build-tools/36.0.0/source.properties"; \
    grep -q '^Pkg.Revision=2$' "$ANDROID_HOME"/platforms/android-37*/source.properties; \
    rm -rf /root/.android /tmp/*

# Gradle 9.9.1: SHA-256 із services.gradle.org (gradle-9.9.1-bin.zip.sha256).
RUN set -eu; \
    zip=gradle-9.9.1-bin.zip; \
    curl -fsSL -o "/tmp/$zip" "https://services.gradle.org/distributions/$zip"; \
    echo "d8a18a7a841dd5df825d35a685fad6f2d7f12ac0c280e57b67c27b4a520ba228  /tmp/$zip" | sha256sum -c -; \
    unzip -q "/tmp/$zip" -d /opt; \
    rm "/tmp/$zip"

WORKDIR /workspace
