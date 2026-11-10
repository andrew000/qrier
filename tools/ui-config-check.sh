#!/usr/bin/env bash
# Вимоги власника до безпеки десктоп-UI (відповідь 9 до docs/plan-ui.md, ADR-0080), перевірка grep'ом по
# конфігурації й коду. Частину, яку grep не бачить (захист від невідомої команди, однаковість відмов),
# перевіряють тести qrier-desktop.
set -euo pipefail

app=crates/qrier-desktop
conf="$app/tauri.conf.json"
caps="$app/capabilities"
fail=0

bad() {
    echo "ui-config: $*" >&2
    fail=1
}

# 1. withGlobalTauri вимкнено явно; немає devUrl і ключів dangerous*; ізоляційного шаблону немає.
grep -qE '"withGlobalTauri":\s*false' "$conf" || bad "withGlobalTauri має бути false"
grep -qE '"devUrl"' "$conf" && bad "devUrl заборонено: лише вбудований ui/dist"
grep -qiE '"dangerous' "$conf" && bad "ключі dangerous* заборонено"
grep -qE '"pattern"' "$conf" && bad "ізоляційний шаблон не використовується (відповідь 9)"

# 2. Суворий CSP: є; без unsafe-inline, unsafe-eval, wasm-unsafe-eval, *, data: у скриптах; жодної
# віддаленої адреси, крім IPC Tauri під Windows (http://ipc.localhost).
csp="$(grep -oE '"csp":\s*"[^"]*"' "$conf" || true)"
[ -n "$csp" ] || bad "CSP не задано"
echo "$csp" | grep -qE "unsafe-inline|unsafe-eval|wasm-unsafe-eval|unsafe-hashes" && bad "CSP містить unsafe-*: $csp"
echo "$csp" | grep -qE "(^|[ ;'\"])\*" && bad "CSP містить *: $csp"
echo "$csp" | grep -qE "script-src 'self';" || bad "script-src має бути лише 'self'"
echo "$csp" | grep -qE "default-src 'self';" || bad "default-src має бути 'self'"
echo "$csp" | grep -qE "object-src 'none'" || bad "object-src має бути 'none'"
remote="$(echo "$csp" | grep -oE "(https?|wss?)://[^ ;\"]+" | grep -vxF "http://ipc.localhost" || true)"
[ -z "$remote" ] || bad "CSP дозволяє віддалені адреси: $remote"

# 3. Capabilities: без remote; лише події й власні команди; жодних дозволів плагінів.
grep -rqE '"remote"' "$caps" && bad "capabilities не можуть мати remote"
perms="$(grep -hoE '"[a-z0-9:-]+"' "$caps"/*.json | tr -d '"' | grep -E '^(core:|allow-|deny-|[a-z-]+:)' || true)"
for perm in $perms; do
    case "$perm" in
        core:event:allow-listen | core:event:allow-unlisten | allow-*) ;;
        *) bad "дозвіл поза переліком: $perm" ;;
    esac
done

# 4. Плагіни: лише dialog, і лише з Rust. tauri-plugin-fs є в дереві як залежність tauri-plugin-dialog
# (ADR-0081), але не реєструється; shell і http не існують навіть у Cargo.lock.
grep -qE '^name = "tauri-plugin-(shell|http|opener|updater|process)"' Cargo.lock && bad "у Cargo.lock плагін shell/http/opener/updater/process"
grep -qE '^tauri-plugin-(fs|shell|http)' "$app/Cargo.toml" && bad "пряма залежність від плагіна fs/shell/http"
plugins="$(grep -oE '\.plugin\([a-z_:]+' "$app"/src/*.rs | sed 's/.*\.plugin(//' | sort -u)"
[ "$plugins" = "tauri_plugin_dialog::init" ] || bad "зареєстровано плагіни: ${plugins:-жодного}; дозволено лише tauri_plugin_dialog::init"
grep -rqE 'tauri_plugin_fs::init|tauri_plugin_fs::Builder' "$app/src" && bad "плагін fs не реєструється"
grep -qE '"devtools"|"isolation"' "$app/Cargo.toml" && bad "фічі tauri devtools та isolation заборонено"

# 5. Фронтенд: текст лише як текст, жодного eval, сховищ браузера й віддалених адрес.
src="$app/ui/src $app/ui/index.html"
grep -rnE '\{@html|innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function' $src && bad "розмітка з рядка або eval у фронтенді"
grep -rnE 'localStorage|sessionStorage|indexedDB|document\.cookie' $src && bad "сховища браузера у фронтенді"
grep -rnE '(https?|wss?)://' $src && bad "віддалені адреси у фронтенді"
grep -rnE '__TAURI__' $src && bad "глобальний __TAURI__ заборонено (withGlobalTauri вимкнено)"

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "ui-config: вимоги безпеки UI виконано"
