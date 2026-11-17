#!/usr/bin/env bash
# `cargo build` під Android з JSON-повідомленнями Cargo (ADR-0087, ADR-0091).
#
# `cargo ndk build` сам розбирає JSON-повідомлення Cargo (так він знаходить .so для `--output-dir`) і
# в stdout їх не пропускає. Тому тут середовище NDK бере `cargo ndk-env` (компілятори C, AR, sysroot для
# скриптів збірки — те саме, що ставить `cargo ndk build`), лінкує clang-обгортка NDK, а збирає звичайний
# `cargo build --target`.
# JSON-повідомлення йдуть у stdout, діагностика — у stderr.
#
# Використання: android-cargo.sh <ABI…> -- <аргументи cargo build>
#   ABI: arm64-v8a, x86_64. API — 29 (мінімум етапу 2).
set -euo pipefail

abis=()
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
    abis+=("$1")
    shift
done
[ "$#" -gt 0 ] && shift

for abi in "${abis[@]}"; do
    case "$abi" in
        arm64-v8a) triple=aarch64-linux-android ;;
        x86_64) triple=x86_64-linux-android ;;
        *) echo "android-cargo.sh: невідомий ABI $abi" >&2; exit 2 ;;
    esac
    echo "    Building $abi ($triple)" >&2
    (
        eval "$(cargo ndk-env -t "$abi" -P 29)"
        # Лінкер — clang-обгортка NDK для цілі й API (`<ціль>29-clang`), а не cargo-ndk: обгортка cargo-ndk
        # поза `cargo ndk build` свого режиму лінкера не вмикає (cargo-ndk 4.1.2, ADR-0091).
        linker="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/${triple}29-clang"
        [ -x "$linker" ] || { echo "android-cargo.sh: немає $linker" >&2; exit 1; }
        export "CARGO_TARGET_$(echo "$triple" | tr 'a-z-' 'A-Z_')_LINKER=$linker"
        cargo build --target "$triple" --message-format=json-render-diagnostics "$@"
    )
done
