# Windows-збірка з асемблерним OpenSSL (`just build-windows`, AGENTS.md §4; ADR-0086, рішення власника 2026-11-13).
#
# 1. Знаходить NASM: спершу в PATH, далі той, що постачає Strawberry Perl (`c\bin\nasm.exe` поряд із perl).
#    NASM не знайдено — помилка з поясненням. Тихої збірки `no-asm` бути не може.
# 2. Додає каталог NASM у PATH лише цього процесу й задає OPENSSL_RUST_USE_NASM=1 (openssl-src без NASM
#    передає OpenSSL `no-asm`, тобто табличний AES без constant-time).
# 3. Збирає release `qrier-cli` і `qrier-desktop`.
# 4. Перевіряє результат: у libcrypto.lib, з якою зібрано бінарники, є символи `aesni_` і `vpaes_`, а в
#    `qrier-desktop.exe` — інструкція AESENC. Чого бракує — помилка рецепта. openssl-src не перезбирає OpenSSL,
#    коли змінюється лише NASM, тож збірку `no-asm` у кеші виявляє саме ця перевірка; тоді OpenSSL
#    перезбирається один раз (`cargo clean -p openssl-sys`).
# 5. Перевіряє гігієну випускної збірки: запускає `qrier-desktop.exe` на 5 с із тимчасовим каталогом даних і
#    вимагає, щоб ОС бачила його вікно як WDA_EXCLUDEFROMCAPTURE (ADR-0100).
# 6. Друкує SHA-256 і версії інструментів (tools/build-windows-report.ps1).
#
# OpenSSL налаштовує Windows-perl з OPENSSL_SRC_PERL (tools/windows-shell.ps1), а не perl MSYS, який стоїть
# першим у PATH, коли just запущено з Git Bash.
#
# Лише засоби мови й зовнішні програми: модулі PowerShell можуть не завантажитися, якщо powershell.exe
# запущено з PowerShell 7. Файл у UTF-8 з BOM: інакше Windows PowerShell 5.1 прочитає кирилицю як ANSI.

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
function Say([string] $text) { [Console]::WriteLine($text) }
function Fail([string] $text) { [Console]::Error.WriteLine("ПОМИЛКА: $text"); exit 1 }

# 1. NASM.
$nasm = $null
$where = & cmd /c 'where nasm 2>nul'
if ($LASTEXITCODE -eq 0 -and $where) { $nasm = @($where)[0] }
if (-not $nasm) {
    $perl = & cmd /c 'where perl 2>nul'
    foreach ($candidate in @($perl)) {
        if (-not $candidate) { continue }
        # Strawberry Perl: <корінь>\perl\bin\perl.exe, а NASM — <корінь>\c\bin\nasm.exe.
        $root = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetDirectoryName([System.IO.Path]::GetDirectoryName($candidate)))
        $probe = [System.IO.Path]::Combine($root, 'c', 'bin', 'nasm.exe')
        if ([System.IO.File]::Exists($probe)) { $nasm = $probe; break }
    }
}
if (-not $nasm) {
    Fail ("NASM не знайдено ні в PATH, ні поряд зі Strawberry Perl (c\bin\nasm.exe). Без NASM OpenSSL збирається " +
        "без асемблера, тобто з табличним AES без constant-time (ADR-0086), тож збірку зупинено. Вимоги до хоста — " +
        "docs/overview.md, «Збірка під Windows».")
}
$nasmDir = [System.IO.Path]::GetDirectoryName($nasm)
$env:PATH = "$nasmDir;$env:PATH"
$env:OPENSSL_RUST_USE_NASM = '1'
$nasmVersion = (& $nasm -v) -join ' '
Say "NASM: $nasm ($nasmVersion)"

# Perl для Configure OpenSSL — лише Windows-perl: perl MSYS із Git for Windows (першим у PATH, коли just
# запущено з Git Bash) дає шляхи у стилі Unix, і Configure цілі VC-WIN64A на ньому падає. OPENSSL_SRC_PERL
# задає tools/windows-shell.ps1 (оболонка рядків justfile); скрипт, запущений напряму, шукає так само.
. ([System.IO.Path]::Combine($PSScriptRoot, 'windows-shell.ps1'))
if (-not $env:OPENSSL_SRC_PERL) {
    Fail ("Windows-perl (наприклад, Strawberry Perl) у PATH не знайдено: perl MSYS із Git for Windows OpenSSL для " +
        "MSVC не налаштує. Вимоги до хоста — docs/overview.md, «Збірка під Windows».")
}
Say "Perl для OpenSSL: $env:OPENSSL_SRC_PERL"

# 4. Перевірка: символи в libcrypto.lib і AESENC (66 0F 38 DC) у готовому exe.
function Find-Bytes([string] $path, [byte[]] $needle) {
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $first = $needle[0]
    $last = $bytes.Length - $needle.Length
    $at = [Array]::IndexOf($bytes, $first, 0)
    while ($at -ge 0 -and $at -le $last) {
        $match = $true
        for ($k = 1; $k -lt $needle.Length; $k++) {
            if ($bytes[$at + $k] -ne $needle[$k]) { $match = $false; break }
        }
        if ($match) { return $true }
        $at = [Array]::IndexOf($bytes, $first, $at + 1)
    }
    return $false
}

# Шляхи до libcrypto.lib і exe — з JSON-повідомлень Cargo, а не з розкладки target (з Rust 1.100 розкладка
# проміжних файлів інша й нестабільна; ADR-0091): `build-script-executed` openssl-sys дає його OUT_DIR,
# `compiler-artifact` qrier-desktop — шлях exe. Cargo видає ці повідомлення й для свіжих (кешованих) одиниць.
$script:OpensslOut = $null
$script:DesktopExe = $null

function Check-Asm {
    if (-not $script:OpensslOut) { return 'Cargo не повідомив OUT_DIR openssl-sys' }
    if (-not $script:DesktopExe) { return 'Cargo не повідомив шлях qrier-desktop.exe' }
    $lib = [System.IO.Path]::Combine($script:OpensslOut, 'openssl-build', 'install', 'lib', 'libcrypto.lib')
    if (-not [System.IO.File]::Exists($lib)) { return "libcrypto.lib не знайдено: $lib" }
    $text = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($lib))
    $missing = @()
    foreach ($symbol in 'aesni_', 'vpaes_') { if (-not $text.Contains($symbol)) { $missing += $symbol } }
    if ($missing.Count -gt 0) { return "у $lib немає символів $($missing -join ', ')" }
    if (-not (Find-Bytes $script:DesktopExe ([byte[]](0x66, 0x0F, 0x38, 0xDC)))) {
        return 'у qrier-desktop.exe немає інструкції AESENC'
    }
    Say "  асемблерний OpenSSL: aesni_* і vpaes_* у $lib, AESENC у $($script:DesktopExe)"
    return $null
}

function Build {
    $script:OpensslOut = $null
    $script:DesktopExe = $null
    # Діагностика — у stderr як звичайно, у stdout — лише JSON-рядки.
    $lines = @(& cargo build --release --locked -p qrier-cli -p qrier-desktop --message-format=json-render-diagnostics)
    if ($LASTEXITCODE -ne 0) { Fail 'cargo build не вдався' }
    foreach ($line in $lines) {
        if (-not $line.StartsWith('{')) { continue }
        $message = ConvertFrom-Json $line
        if ($message.reason -eq 'build-script-executed' -and $message.package_id -match '#openssl-sys@') {
            $script:OpensslOut = $message.out_dir
        }
        if ($message.reason -eq 'compiler-artifact' -and $message.target.name -eq 'qrier-desktop' -and $message.executable) {
            $script:DesktopExe = $message.executable
        }
    }
}

# 3. Збірка й перевірка; збірку no-asm із кешу перезбираємо один раз.
Build
$problem = Check-Asm
if ($problem) {
    Say "Збірка в кеші без асемблера ($problem): перезбираю OpenSSL з NASM."
    & cargo clean --release -p openssl-sys
    if ($LASTEXITCODE -ne 0) { Fail 'cargo clean -p openssl-sys не вдався' }
    Build
    $problem = Check-Asm
    if ($problem) { Fail "OpenSSL зібрано без асемблера: $problem (ADR-0086)" }
}

# 5. Гігієна випускної збірки (рішення власника 2026-11-25, ADR-0100): вікно ховається від знімків екрана й Recall
#    лише у випускній збірці. Імпорт SetWindowDisplayAffinity цього не доводить: він лишається в exe і тоді, коли
#    виклик вимкнено (перевірено). Тож exe запускається: порожній тимчасовий каталог даних, вихід сам за 5 с, і
#    застосунок пише, що ОС каже про його вікно (GetWindowDisplayAffinity). Вимога — 0x11 (WDA_EXCLUDEFROMCAPTURE).
$auditDir = Join-Path ([System.IO.Path]::GetTempPath()) ("qrier-audit-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $auditDir | Out-Null
$report = Join-Path $auditDir 'protection.txt'
$env:QRIER_DESKTOP_DIR = Join-Path $auditDir 'data'
$env:QRIER_DESKTOP_EXIT_AFTER = '5'
$env:QRIER_DESKTOP_PROTECTION_REPORT = $report
$process = Start-Process -FilePath $script:DesktopExe -PassThru
$finished = $process.WaitForExit(60000)
Remove-Item Env:\QRIER_DESKTOP_DIR, Env:\QRIER_DESKTOP_EXIT_AFTER, Env:\QRIER_DESKTOP_PROTECTION_REPORT
if (-not $finished) { $process.Kill(); Remove-Item -Recurse -Force $auditDir; Fail 'qrier-desktop.exe не закрився сам за 60 с (аудит гігієни)' }
$text = if (Test-Path -LiteralPath $report) { (Get-Content -LiteralPath $report -Raw).Trim() } else { '' }
Remove-Item -Recurse -Force $auditDir
if ($text -ne 'protect_window=true affinity=0x11') {
    Fail "вікно випускної збірки не сховане від знімків: «$text», а треба «protect_window=true affinity=0x11» (ADR-0100)"
}
Say "  гігієна: вікно випускної збірки — WDA_EXCLUDEFROMCAPTURE ($text)"

# 6. Звіт.
& powershell -NoProfile -ExecutionPolicy Bypass -File tools/build-windows-report.ps1
exit $LASTEXITCODE
