#!/usr/bin/env bash
# Перевірка нативних збірок під Android (ADR-0087): для кожного ABI й артефакту —
#   1) усі сегменти LOAD вирівняно на 16 KB (0x4000): пристрої Android 15+ зі сторінкою 16 KB;
#   2) OpenSSL і SQLCipher злінковано статично: серед NEEDED немає libssl, libcrypto, libsqlite;
#   3) яка версія OpenSSL усередині (має бути пінована openssl-src із Cargo.lock, а не системна);
#   5) libqrier_ffi.so (місток UniFFI, гілка ffi): є експортовані функції містка, але немає журналу
#      діагностики між запусками (лише debug-збірка застосунку) і тестового конструктора (фіча test-support).
# Використання: android-check-elf.sh <CARGO_TARGET_DIR>. Код 1 — порушення.
set -euo pipefail

target_dir="$1"
bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
fail=0
for triple in aarch64-linux-android x86_64-linux-android; do
    for file in "$target_dir/$triple/release/qrier-cli" "$target_dir/$triple/release/examples/bench_reconcile" "$target_dir/$triple/release/libqrier_ffi.so"; do
        if [ ! -f "$file" ]; then
            echo "НЕМАЄ: $file" >&2
            fail=1
            continue
        fi
        aligns="$("$bin/llvm-readelf" -lW "$file" | awk '$1 == "LOAD" { print $NF }' | sort -u | tr '\n' ' ')"
        needed="$("$bin/llvm-readelf" -dW "$file" | awk '/NEEDED/ { print $NF }' | tr -d '[]' | tr '\n' ' ')"
        openssl="$("$bin/llvm-strings" "$file" | grep -m1 -o 'OpenSSL [0-9][0-9.]*[a-z]* *[0-9]* [A-Z][a-z][a-z] [0-9]*' || true)"
        size="$(stat -c %s "$file")"
        echo "$triple $(basename "$file"): розмір $size, LOAD align: $aligns| NEEDED: $needed| $openssl"
        if [ "$aligns" != "0x4000 " ]; then
            echo "ПОМИЛКА: $file — сегменти LOAD не вирівняно на 16 KB ($aligns)" >&2
            fail=1
        fi
        if echo "$needed" | grep -Eq 'libssl|libcrypto|libsqlite'; then
            echo "ПОМИЛКА: $file — динамічно залежить від системної бібліотеки ($needed)" >&2
            fail=1
        fi
    done
    # 5) Символи містка в release-бібліотеці.
    so="$target_dir/$triple/release/libqrier_ffi.so"
    if [ -f "$so" ]; then
        exported="$("$bin/llvm-nm" -D --defined-only "$so" | awk '{ print $NF }')"
        bridge="$(printf '%s\n' "$exported" | grep -c '^uniffi_qrier_ffi_fn_' || true)"
        echo "$triple libqrier_ffi.so: експортованих функцій містка — $bridge"
        for wanted in uniffi_qrier_ffi_fn_constructor_qriernode_new uniffi_qrier_ffi_fn_method_qriernode_unlock; do
            if ! printf '%s\n' "$exported" | grep -qx "$wanted"; then
                echo "ПОМИЛКА: $so — немає $wanted" >&2
                fail=1
            fi
        done
        forbidden="$(printf '%s\n' "$exported" | grep -E 'diagnostics_persistent|for_tests' || true)"
        if [ -n "$forbidden" ]; then
            echo "ПОМИЛКА: $so — у release-бібліотеці debug- чи тестовий код: $forbidden" >&2
            fail=1
        fi
    fi
    # 4) OpenSSL з асемблером, як вимагає ADR-0086: табличний AES без constant-time заборонено.
    #    arm64 — aes_v8_ (ARMv8 Crypto Extensions) і vpaes_ (NEON); x86_64 — aesni_ і vpaes_.
    lib="$(find "$target_dir/$triple/release/build" -path '*openssl-build/install/lib/libcrypto.a' | head -1)"
    if [ -z "$lib" ]; then
        echo "ПОМИЛКА: $triple — немає libcrypto.a збірки openssl-src" >&2
        fail=1
        continue
    fi
    case "$triple" in
        aarch64-*) want="aes_v8_ vpaes_" ;;
        x86_64-*) want="aesni_ vpaes_" ;;
    esac
    symbols="$("$bin/llvm-nm" --defined-only "$lib" 2>/dev/null)"
    for prefix in $want; do
        count="$(printf '%s\n' "$symbols" | grep -c " $prefix" || true)"
        echo "$triple libcrypto.a: символів $prefix — $count"
        if [ "$count" -eq 0 ]; then
            echo "ПОМИЛКА: $triple — у libcrypto.a немає $prefix: OpenSSL без асемблера (ADR-0086)" >&2
            fail=1
        fi
    done
done
exit "$fail"
