# Перевірка перед `just test-windows` (рішення власника 2026-11-13): якщо фізичний мережевий адаптер у
# публічному профілі мережі, брандмауер може блокувати вхідні з'єднання тестових бінарників, і тести
# `qrier-transport-lan` падатимуть не через код. Лише попередження: рецепт не зупиняється. Віртуальні адаптери
# (VPN, віддалений доступ) не враховуються: вони часто публічні й на LAN-тести не впливають.
#
# Файл у UTF-8 з BOM: інакше Windows PowerShell 5.1 прочитає кирилицю як ANSI.

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
try {
    $physical = @(Get-NetAdapter -Physical -ErrorAction Stop | ForEach-Object { $_.Name })
    $public = @(Get-NetConnectionProfile -ErrorAction Stop |
        Where-Object { $_.NetworkCategory -eq 'Public' -and $physical -contains $_.InterfaceAlias })
    foreach ($profile in $public) {
        [Console]::WriteLine(("УВАГА: мережа «{0}» на адаптері {1} — публічна. Тести qrier-transport-lan можуть падати через брандмауер; запускайте test-windows у довіреній (приватній) мережі (docs/overview.md, «Брандмауери»)." -f $profile.Name, $profile.InterfaceAlias))
    }
} catch {
    [Console]::WriteLine("Профіль мережі не визначено: $($_.Exception.Message)")
}
exit 0
