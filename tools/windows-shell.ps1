# Оболонка рядків justfile на Windows-хості (`set windows-shell`; рішення власника 2026-11-19).
#
# just виконує кожен рядок рецепта як `powershell.exe -NoProfile -ExecutionPolicy Bypass -Command
# ". ./tools/windows-shell.ps1; <рядок>"` — однаково, з PowerShell його запущено чи з Git Bash. Тож рядок бачить
# те саме середовище з обох оболонок, а цей файл прибирає дві відмінності, на яких рецепти падали.
#
# 1. Функція `bash`. Рядок `bash <скрипт>` іде в Git Bash (Git for Windows), а не в `bash` із PATH. У PATH
#    Windows першим зазвичай стоїть WindowsApps\bash.exe — запускач WSL. На машині з Docker Desktop
#    дистрибутивом WSL за замовчуванням буває службовий docker-desktop без /bin/bash, і рядок падав із
#    «execvpe(/bin/bash) failed». Git Bash шукається за явним порядком (Find-GitBash); `bash.exe` із PATH не
#    береться ніколи. Не знайдено — помилка з переліком місць, де шукали. Шукається лише тоді, коли рядок
#    викликає `bash`: рецептам без bash (наприклад, `build-windows`) Git Bash не потрібен.
#    Береться `<Git>\bin\bash.exe`, а не `<Git>\usr\bin\bash.exe`: перший задає MSYSTEM і ставить /usr/bin
#    у PATH, тож `df`, `awk` і решта утиліт знаходяться й тоді, коли just запущено з PowerShell.
# 2. OPENSSL_SRC_PERL. OpenSSL для MSVC налаштовує лише Windows-perl (Strawberry): perl MSYS із Git for
#    Windows дає шляхи у стилі Unix, і Configure цілі VC-WIN64A на ньому падає (OpenSSL, NOTES-WINDOWS.md).
#    У Git Bash першим у PATH стоїть саме perl MSYS, тож з Git Bash `cargo` на хості збирав би OpenSSL не тим
#    perl. openssl-src бере perl зі змінної OPENSSL_SRC_PERL, якщо її задано; тут вона дістає перший perl із
#    PATH, поряд із яким немає msys-2.0.dll чи cygwin1.dll. Задану вручну змінну файл не змінює. Windows-perl
#    не знайдено — змінна лишається порожньою, а `tools/build-windows.ps1` зупиняється з поясненням.
#
# Лише засоби мови й зовнішні програми, як у tools/build-windows.ps1. Файл у UTF-8 з BOM: інакше Windows
# PowerShell 5.1 прочитає кирилицю як ANSI.

function Find-GitBash {
    $roots = New-Object System.Collections.Generic.List[string]
    # Інсталятор Git for Windows записує каталог у реєстр (для всіх користувачів чи для одного).
    foreach ($key in 'HKLM:\SOFTWARE\GitForWindows', 'HKCU:\SOFTWARE\GitForWindows') {
        $item = Get-ItemProperty -Path $key -Name InstallPath -ErrorAction SilentlyContinue
        if ($item -and $item.InstallPath) { $roots.Add($item.InstallPath) }
    }
    # git.exe у PATH: <Git>\cmd\git.exe, <Git>\bin\git.exe або <Git>\mingw64\bin\git.exe.
    foreach ($git in @(Get-Command git.exe -CommandType Application -All -ErrorAction SilentlyContinue)) {
        $dir = [System.IO.Path]::GetDirectoryName($git.Source)
        for ($i = 0; $i -lt 3 -and $dir; $i++) {
            $dir = [System.IO.Path]::GetDirectoryName($dir)
            if ($dir) { $roots.Add($dir) }
        }
    }
    # Типові місця встановлення.
    if ($env:ProgramFiles) { $roots.Add([System.IO.Path]::Combine($env:ProgramFiles, 'Git')) }
    if ($env:LOCALAPPDATA) { $roots.Add([System.IO.Path]::Combine($env:LOCALAPPDATA, 'Programs', 'Git')) }

    $tried = New-Object System.Collections.Generic.List[string]
    foreach ($root in $roots) {
        $candidate = [System.IO.Path]::Combine($root, 'bin', 'bash.exe')
        if ($tried.Contains($candidate)) { continue }
        $tried.Add($candidate)
        if ([System.IO.File]::Exists($candidate)) { return @{ Path = $candidate; Tried = $tried } }
    }
    return @{ Path = $null; Tried = $tried }
}

function bash {
    $found = Find-GitBash
    if (-not $found.Path) {
        $wsl = @(Get-Command bash.exe -CommandType Application -All -ErrorAction SilentlyContinue | ForEach-Object { $_.Source })
        $lines = @(
            'ПОМИЛКА: рядок рецепта викликає bash, а Git Bash (Git for Windows) не знайдено.',
            'Шукав <Git>\bin\bash.exe, де <Git> — каталог із реєстру GitForWindows (InstallPath), каталог git.exe з PATH,',
            '%ProgramFiles%\Git і %LOCALAPPDATA%\Programs\Git. Перевірено:'
        ) + @($found.Tried | ForEach-Object { "  $_" })
        if ($wsl.Count -gt 0) {
            $lines += "bash.exe у PATH ($($wsl -join '; ')) не береться: на Windows це зазвичай запускач WSL, а не Git Bash."
        }
        $lines += 'Потрібен Git for Windows (docs/overview.md, «Рецепти на Windows-хості»).'
        foreach ($line in $lines) { [Console]::Error.WriteLine($line) }
        exit 1
    }
    & $found.Path @args
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

function Find-WindowsPerl {
    $where = & cmd /c 'where perl 2>nul'
    foreach ($candidate in @($where)) {
        if (-not $candidate) { continue }
        $dir = [System.IO.Path]::GetDirectoryName($candidate)
        $posix = [System.IO.File]::Exists([System.IO.Path]::Combine($dir, 'msys-2.0.dll')) -or
            [System.IO.File]::Exists([System.IO.Path]::Combine($dir, 'cygwin1.dll'))
        if (-not $posix) { return $candidate }
    }
    return $null
}

if (-not $env:OPENSSL_SRC_PERL) {
    $perl = Find-WindowsPerl
    if ($perl) { $env:OPENSSL_SRC_PERL = $perl }
}
