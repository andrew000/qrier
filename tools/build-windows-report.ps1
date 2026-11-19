# Звіт після Windows-збірки (`just build-windows`, AGENTS.md §4): SHA-256 бінарника і версії
# інструментів. Якщо версія відрізняється від записаної в docs/overview.md («Збірка під Windows»),
# друкується попередження, але збірка не зупиняється (рішення власника 2026-11-10). Для Visual Studio
# записано кілька перевірених версій: інша дрібна версія тієї самої головної — лише примітка, не
# попередження (рішення власника 2026-11-13).
#
# Лише засоби мови й зовнішні програми: модулі PowerShell можуть не завантажитися, якщо powershell.exe
# запущено з PowerShell 7 (так не знайшовся Get-FileHash). Файл у UTF-8 з BOM: інакше Windows
# PowerShell 5.1 прочитає кирилицю як ANSI.

# Ті самі значення, що в docs/overview.md; змінювати разом.
$expected = [ordered]@{
    'Visual Studio (MSVC)' = '18.11.3, 18.12.0'
    'Windows SDK'          = '10.0.26100.0'
    'Perl'                 = 'v5.42.3'
    'rustc'                = '1.100.0'
}

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
function Say([string] $text) { [Console]::WriteLine($text) }

$found = [ordered]@{}
foreach ($name in $expected.Keys) { $found[$name] = 'не знайдено' }

$vswhere = ${env:ProgramFiles(x86)} + '\Microsoft Visual Studio\Installer\vswhere.exe'
if ([System.IO.File]::Exists($vswhere)) {
    $version = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property catalog_productDisplayVersion
    if ($version) { $found['Visual Studio (MSVC)'] = "$version".Trim() }
}

$include = ${env:ProgramFiles(x86)} + '\Windows Kits\10\Include'
if ([System.IO.Directory]::Exists($include)) {
    [string[]] $sdks = [System.IO.Directory]::GetDirectories($include) | ForEach-Object { [System.IO.Path]::GetFileName($_) }
    if ($sdks) {
        [Array]::Sort($sdks)
        $found['Windows SDK'] = $sdks[-1]
    }
}

try {
    # Версія того perl, яким налаштовано OpenSSL (OPENSSL_SRC_PERL, tools/windows-shell.ps1), а не першого в PATH.
    $perlExe = if ($env:OPENSSL_SRC_PERL) { $env:OPENSSL_SRC_PERL } else { 'perl' }
    $perl = & $perlExe -e 'print $^V' 2>$null
    if ($perl) { $found['Perl'] = "$perl".Trim() }
} catch {}

try {
    $rustc = & rustc --version 2>$null
    if ($rustc) { $found['rustc'] = ("$rustc" -split ' ')[1] }
} catch {}

Say 'Збірка під Windows:'
foreach ($binary in 'qrier-cli', 'qrier-desktop') {
    $hash = @(& certutil -hashfile "target/release/$binary.exe" SHA256)
    if ($hash.Count -ge 2) { Say ("  {0}.exe SHA-256 {1}" -f $binary, $hash[1]) } else { Say ("  {0}.exe: SHA-256 не обчислено" -f $binary) }
}
$differs = 0
foreach ($name in $expected.Keys) {
    Say ("  {0}: {1}" -f $name, $found[$name])
    [string[]] $known = $expected[$name] -split ',\s*'
    if ($known -contains $found[$name]) { continue }
    $major = ($found[$name] -split '\.')[0]
    $sameMajor = @($known | Where-Object { ($_ -split '\.')[0] -eq $major }).Count -gt 0
    if ($name -eq 'Visual Studio (MSVC)' -and $sameMajor) {
        Say ("  примітка: {0} {1} ще не перевірено (перевірено {2}); головна версія та сама, збірка звичайна" -f $name, $found[$name], $expected[$name])
        continue
    }
    Say ("УВАГА: {0} {1}, а в docs/overview.md записано {2}; збірку зроблено, але відтворюваність не гарантовано" -f $name, $found[$name], $expected[$name])
    $differs += 1
}
if ($differs -eq 0) { Say '  версії збігаються з docs/overview.md' }
exit 0
