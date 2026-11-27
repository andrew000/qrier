#!/usr/bin/env bash
# Після just build-windows: release qrier-desktop.exe і qrier-cli.exe — у dist/windows-<commit>/ разом із SHA256SUMS, щоб
# збірки для власника лежали поряд з APK і не перезаписувались наступною збіркою (just owner-builds).
set -euo pipefail

cd "$(dirname "$0")/.."
commit="$(git rev-parse --short HEAD)"
out="dist/windows-$commit"
mkdir -p "$out"
cp target/release/qrier-desktop.exe target/release/qrier-cli.exe "$out/"
cd "$out"
sha256sum qrier-desktop.exe qrier-cli.exe | tee SHA256SUMS
