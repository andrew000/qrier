# Дані: constant-time і продуктивність Windows-збірки

Документ — [../../windows-constant-time.md](../../windows-constant-time.md); рішення — ADR-0086. Гілка `windows-hardening`, 2026-11-13, commit бази `a422cd5`. Машина — Windows 11 Pro, Visual Studio 2026 18.12.0, `rustc` 1.99.1. Процесор має `aes`, `ssse3`, `avx2`, `avx512f`, `avx512ifma`.

| Файл | Що |
| --- | --- |
| `bench-noasm-1.tsv`, `bench-noasm-2.tsv` | `bench_reconcile`, зерно 1, на Windows-хості з OpenSSL `no-asm` (збірка до гілки) |
| `bench-asm-1.tsv`, `bench-asm-2.tsv` | те саме після `just build-windows` з NASM |

**Відтворення.**

```powershell
$env:QRIER_COMMIT = (git rev-parse --short HEAD); $env:QRIER_TREE = 'asm'
cargo run --release --locked -q -p qrier-store --example bench_reconcile -- 1 > bench-asm-1.tsv
```

Спершу `just build-windows`: інакше `cargo run` може взяти OpenSSL `no-asm` із кешу. Для «до» потрібна збірка без NASM у `PATH`, тобто стан `a422cd5`.

**Перевірка асемблера** (та сама, що в `tools/build-windows.ps1`).

| Що | До (`a422cd5`, `no-asm`) | Після (`just build-windows`) |
| --- | --- | --- |
| `aesni_` у `libcrypto.lib` | ні | так |
| `vpaes_` у `libcrypto.lib` | ні | так |
| AESENC (`66 0F 38 DC`) у `qrier-desktop.exe` | ні | так |
| розмір `libcrypto.lib` | 50 728 026 байтів | 54 382 008 байтів |

**Рецепт без NASM.** Із `PATH` без NASM і без Strawberry Perl `tools/build-windows.ps1` завершується кодом 1 з повідомленням «NASM не знайдено ні в PATH, ні поряд зі Strawberry Perl…». Перша збірка з NASM на машині, де OpenSSL уже лежав у кеші `no-asm`, виявила це перевіркою й перезібрала OpenSSL. Увесь рецепт тривав 529 с.
