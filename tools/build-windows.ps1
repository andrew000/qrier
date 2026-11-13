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
# 5. Друкує SHA-256 і версії інструментів (tools/build-windows-report.ps1).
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

function Check-Asm {
    $libs = @(Get-ChildItem -Path 'target\release\build' -Filter 'libcrypto.lib' -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -like '*openssl-sys-*\out\openssl-build\install\lib\libcrypto.lib' } |
        Sort-Object LastWriteTime)
    if ($libs.Count -eq 0) { return 'libcrypto.lib не знайдено в target\release\build' }
    $lib = $libs[-1].FullName
    $text = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($lib))
    $missing = @()
    foreach ($symbol in 'aesni_', 'vpaes_') { if (-not $text.Contains($symbol)) { $missing += $symbol } }
    if ($missing.Count -gt 0) { return "у $lib немає символів $($missing -join ', ')" }
    if (-not (Find-Bytes 'target\release\qrier-desktop.exe' ([byte[]](0x66, 0x0F, 0x38, 0xDC)))) {
        return 'у qrier-desktop.exe немає інструкції AESENC'
    }
    Say "  асемблерний OpenSSL: aesni_* і vpaes_* у $lib, AESENC у qrier-desktop.exe"
    return $null
}

function Build {
    & cargo build --release --locked -p qrier-cli -p qrier-desktop
    if ($LASTEXITCODE -ne 0) { Fail 'cargo build не вдався' }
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

# 5. Звіт.
& powershell -NoProfile -ExecutionPolicy Bypass -File tools/build-windows-report.ps1
exit $LASTEXITCODE
