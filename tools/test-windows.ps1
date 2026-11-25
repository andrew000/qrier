# `just test-windows` (AGENTS.md §5, §7; рішення власника 2026-11-13 і 2026-11-25): тести крейтів із платформним
# кодом на Windows-хості й підсумок пропущених тестів.
#
# 1. Попередження про публічну мережу на фізичному адаптері (tools/network-check.ps1); рецепт не зупиняє.
# 2. `cargo test` для qrier-store (з точками падіння), qrier-keystore, qrier-transport-lan, qrier-core і
#    qrier-desktop. Другий запуск — навіть після невдалого першого, щоб у підсумку було видно все.
# 3. Підсумок: кількість і перелік пропущених тестів із файлу QRIER_SKIP_REPORT, куди пропущений тест пише себе
#    сам. Тест fe80 без адрес IPv6 link-local не падає, а пропускається вголос: IPv6 на хості буває вимкнено
#    навмисно й надовго (рішення власника 2026-11-25). Мовчазного пропуску не буває.
#
# Змінні з tools/windows-shell.ps1 (OPENSSL_SRC_PERL тощо) успадковуються від процесу рецепта. Файл у UTF-8 з
# BOM: інакше Windows PowerShell 5.1 прочитає кирилицю як ANSI.

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
& powershell -NoProfile -ExecutionPolicy Bypass -File tools/network-check.ps1

$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path (Get-Location) 'target' }
New-Item -ItemType Directory -Force -Path $target | Out-Null
$env:QRIER_SKIP_REPORT = Join-Path $target 'qrier-skipped-tests.txt'
Remove-Item -ErrorAction SilentlyContinue -LiteralPath $env:QRIER_SKIP_REPORT

$failed = @()
& cargo test --locked -p qrier-store --features test-support
if ($LASTEXITCODE -ne 0) { $failed += 'qrier-store' }
& cargo test --locked -p qrier-keystore -p qrier-transport-lan -p qrier-core -p qrier-desktop
if ($LASTEXITCODE -ne 0) { $failed += 'qrier-keystore, qrier-transport-lan, qrier-core, qrier-desktop' }

[Console]::WriteLine('')
[Console]::WriteLine('=== Підсумок test-windows ===')
$skipped = @()
if (Test-Path -LiteralPath $env:QRIER_SKIP_REPORT) {
    $skipped = @(Get-Content -Encoding UTF8 -LiteralPath $env:QRIER_SKIP_REPORT | Where-Object { $_ })
}
[Console]::WriteLine("Пропущено тестів: $($skipped.Count)")
foreach ($line in $skipped) { [Console]::WriteLine("  ПРОПУЩЕНО $line") }
if ($failed.Count -gt 0) {
    [Console]::WriteLine("Не пройшли: $($failed -join '; ')")
    exit 1
}
[Console]::WriteLine('Решта тестів — зелені.')
exit 0
