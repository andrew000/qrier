# SQLCipher + libtomcrypt під Windows MSVC (спайк, docs/research/sqlcipher-libtomcrypt.md). Лише C-частина: чи
# збирається без Perl і NASM. Запуск на Windows-хості з кореня репозиторію після fetch.sh (вихідники в src\).
# Результат: spikes\sqlcipher-ltc\out-msvc\sqlcipher.lib.
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$out = Join-Path $here 'out-msvc'
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath
# Середовище MSVC з vcvars64.bat у цей процес PowerShell.
cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul && set" | ForEach-Object {
    if ($_ -match '^([^=]+)=(.*)$') { Set-Item "env:$($Matches[1])" $Matches[2] }
}
# Perl і NASM прибрано з PATH: збірка має обійтися без них.
$env:PATH = ($env:PATH -split ';' | Where-Object { $_ -notmatch 'Strawberry|nasm' }) -join ';'
if (Get-Command perl -ErrorAction SilentlyContinue) { throw 'perl досі в PATH' }
Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
New-Item -ItemType Directory $out | Out-Null
# Окрема копія дерева libtomcrypt: у src\ лежать об'єкти Linux-збірки.
Copy-Item -Recurse "$here\src\libtomcrypt-1.18.2" "$out\ltc"
Get-ChildItem "$out\ltc" -Recurse -Include *.o, *.a | Remove-Item
$sw = [Diagnostics.Stopwatch]::StartNew()
Push-Location "$out\ltc"
# Без libtommath: SQLCipher потрібні лише AES, SHA, HMAC, PBKDF2 і Fortuna. /MD — той самий CRT, що в Rust.
nmake /nologo -f makefile.msvc "CFLAGS=/Ox /MD" tomcrypt.lib *> "$out\ltc-build.log"
if ($LASTEXITCODE -ne 0) { Get-Content "$out\ltc-build.log" -Tail 30; throw 'nmake libtomcrypt' }
Pop-Location
$ltcSeconds = [int]$sw.Elapsed.TotalSeconds
$defines = @(
    'SQLITE_CORE', 'SQLITE_DEFAULT_FOREIGN_KEYS=1', 'SQLITE_ENABLE_API_ARMOR', 'SQLITE_ENABLE_COLUMN_METADATA',
    'SQLITE_ENABLE_DBSTAT_VTAB', 'SQLITE_ENABLE_FTS3', 'SQLITE_ENABLE_FTS3_PARENTHESIS', 'SQLITE_ENABLE_FTS5',
    'SQLITE_ENABLE_JSON1', 'SQLITE_ENABLE_LOAD_EXTENSION=1', 'SQLITE_ENABLE_MEMORY_MANAGEMENT', 'SQLITE_ENABLE_RTREE',
    'SQLITE_ENABLE_STAT4', 'SQLITE_SOUNDEX', 'SQLITE_THREADSAFE=1', 'SQLITE_USE_URI', 'HAVE_ISNAN',
    'SQLITE_HAS_CODEC', 'SQLITE_TEMP_STORE=2', 'SQLITE_EXTRA_INIT=sqlcipher_extra_init',
    'SQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown', 'HAVE_STDINT_H=1', 'SQLCIPHER_CRYPTO_LIBTOMCRYPT'
) | ForEach-Object { "/D$_" }
cl /nologo /c /O2 /MD /w "/I$out\ltc\src\headers" @defines "/Fo$out\sqlite3.obj" "$here\src\sqlite3.c"
if ($LASTEXITCODE -ne 0) { throw 'cl sqlite3.c' }
lib /nologo "/OUT:$out\sqlcipher.lib" "$out\ltc\tomcrypt.lib" "$out\sqlite3.obj"
if ($LASTEXITCODE -ne 0) { throw 'lib' }
"libtomcrypt: $ltcSeconds s; усього: $([int]$sw.Elapsed.TotalSeconds) s; sqlcipher.lib: $((Get-Item "$out\sqlcipher.lib").Length) байтів"
'Зовнішні символи ОС, яких просить архів (для лінкування з Rust):'
dumpbin /symbols "$out\sqlcipher.lib" | Select-String 'UNDEF.*(Crypt[A-Z]\w+)' | ForEach-Object { $_.Matches[0].Groups[1].Value } | Sort-Object -Unique
