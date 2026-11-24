#!/usr/bin/env bash
# Гігієна APK (К5; docs/plan-android-app.md, п. 11). Запуск: `just android-audit` після `just android-apk`.
#   1) злитий маніфест: uses-permission — рівно перелік ADR-0097, п. 6, плюс <пакет>.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION
#      (androidx.core);
#      allowBackup=false, dataExtractionRules, fullBackupContent; одна активність, експортована лише лаунчером;
#   2) у залежностях APK немає com.google.android.gms, firebase і мережевих клієнтів (okhttp, ktor, retrofit);
#   3) .so в APK нестиснені й вирівняні на 16 KB (zipalign -c -P 16), ELF — tools/android-check-elf.sh-правила;
#   4) у release немає коду журналу між запусками (debug — є: перевірка не порожня);
#   5) release не debuggable (ADR-0100).
# Код 1 — порушення.
set -euo pipefail

package=io.github.qrier_dev.qrier
tools="$ANDROID_HOME/build-tools/36.0.0"
commit=$(git -c safe.directory=/workspace rev-parse --short HEAD)
debug="dist/android/qrier-$commit-debug.apk"
release="dist/android/qrier-$commit-release-unsigned.apk"
# Очікувані дозволи (ADR-0097, п. 6), відсортовані, як їх друкує `sort -u`.
expected="$(printf '%s\n' \
    android.permission.ACCESS_LOCAL_NETWORK \
    android.permission.ACCESS_NETWORK_STATE \
    android.permission.CHANGE_WIFI_MULTICAST_STATE \
    android.permission.FOREGROUND_SERVICE \
    android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE \
    android.permission.INTERNET \
    android.permission.POST_NOTIFICATIONS \
    android.permission.WAKE_LOCK \
    "$package.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION" | sort -u)"
fail=0
bad() { echo "ПОМИЛКА: $*" >&2; fail=1; }

for apk in "$debug" "$release"; do
    [ -f "$apk" ] || { echo "немає $apk: спершу just android-apk" >&2; exit 1; }
    name=$(basename "$apk")
    perms="$("$tools/aapt2" dump permissions "$apk" | awk '/uses-permission/ { print $2 }' | sed "s/name='//; s/'//" | sort -u)"
    echo "$name: uses-permission: $(tr '\n' ' ' <<< "${perms:-немає}")"
    if [ "$perms" != "$expected" ]; then
        bad "$name: дозволи не за ADR-0097: $(diff <(echo "$expected") <(echo "$perms") | tr '\n' ' ')"
    fi
    # Служба вузла — не експортована й типу connectedDevice.
    grep -q 'E: service' <<< "$("$tools/aapt2" dump xmltree --file AndroidManifest.xml "$apk")" || bad "$name: немає служби вузла"
    manifest="$("$tools/aapt2" dump xmltree --file AndroidManifest.xml "$apk")"
    grep -q 'android:allowBackup.*=false' <<< "$manifest" || bad "$name: allowBackup не false"
    grep -q 'android:dataExtractionRules' <<< "$manifest" || bad "$name: немає dataExtractionRules"
    grep -q 'android:fullBackupContent' <<< "$manifest" || bad "$name: немає fullBackupContent"
    activities=$(grep -c 'E: activity ' <<< "$manifest" || true)
    # Експортованих компонентів — рівно один: активність-лаунчер.
    exported=$(grep -c 'android:exported(0x01010010)=true' <<< "$manifest" || true)
    [ "$exported" -eq 1 ] || bad "$name: експортованих компонентів $exported (має бути 1 — лаунчер)"
    if [ "$apk" = "$release" ]; then
        [ "$activities" -eq 1 ] || bad "$name: активностей $activities (має бути 1)"
        # Release не debuggable: інакше run-as, налагоджувач і дамп пам'яті процесу без root (ADR-0100).
        if grep -q 'android:debuggable(0x0101000f)=true' <<< "$manifest"; then
            bad "$name: debuggable"
        else
            echo "$name: не debuggable"
        fi
    else
        # Debug: ще неекспортована ComponentActivity з ui-test-manifest (тести Compose під Robolectric).
        [ "$activities" -le 2 ] || bad "$name: активностей $activities"
    fi
    components=$(grep -cE 'E: (service|receiver|provider) ' <<< "$manifest" || true)
    echo "$name: активностей $activities, експортованих компонентів $exported, служб/приймачів/провайдерів $components"
    "$tools/zipalign" -c -P 16 4 "$apk" || bad "$name: zipalign -P 16 не пройшов"
    if unzip -l "$apk" | grep -q 'lib/.*\.so$'; then
        tmp=$(mktemp -d)
        unzip -q -o "$apk" 'lib/*' -d "$tmp"
        readelf="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
        for so in "$tmp"/lib/*/*.so; do
            align="$("$readelf" -lW "$so" | awk '$1 == "LOAD" { print $NF }' | sort -u | tr '\n' ' ')"
            echo "$name: ${so#$tmp/}: LOAD $align"
            [ "$align" = "0x4000 " ] || bad "$name: ${so#$tmp/} не вирівняно на 16 KB ($align)"
        done
        rm -rf "$tmp"
    fi
done

deps=android/app/build/qrier/java-deps.tsv
if grep -Eiq 'com\.google\.android\.gms|firebase|okhttp|ktor|retrofit' "$deps"; then
    bad "у залежностях APK заборонене: $(grep -Ei 'gms|firebase|okhttp|ktor|retrofit' "$deps" | tr '\n' ' ')"
fi
echo "залежностей Java/Kotlin в APK: $(wc -l < "$deps")"

dex() { unzip -p "$1" 'classes*.dex' | grep -ac 'setDiagnosticsPersistent' || true; }
[ "$(dex "$debug")" -gt 0 ] || bad "у debug-APK немає вимикача журналу: перевірка порожня"
[ "$(dex "$release")" -eq 0 ] || bad "у release-APK є код журналу між запусками"
echo "журнал між запусками: debug — є, release — немає"
exit "$fail"
