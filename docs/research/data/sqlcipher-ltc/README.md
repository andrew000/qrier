# Сирі дані спайку SQLCipher + libtomcrypt

Методика й висновки — [../../sqlcipher-libtomcrypt.md](../../sqlcipher-libtomcrypt.md). Основне дерево — commit `439b282` (`master`); спайк — `spikes/sqlcipher-ltc/` на гілці `research-sqlcipher`. Машина: AMD Ryzen 9 9950X3D, 16 ядер, AES-NI; Linux — контейнер `qrier-dev:local` у Docker Desktop (WSL2); Windows — хост, Visual Studio 2026 (MSVC 14.51).

| Файл | Що | Чим зроблено |
| --- | --- | --- |
| `bench-openssl-{1,2}.tsv`, `bench-libtomcrypt-{1,2}.tsv` | `bench_reconcile`, зерно 1, по черзі OpenSSL → libtomcrypt → OpenSSL → libtomcrypt; стовпці: bundle, вимір, медіана мкс, p95 мкс, вибірок | `spikes/sqlcipher-ltc/bench.sh` |
| `build-time.tsv` | збірка з нуля `qrier-store` release | `bench.sh` |
| `size.tsv` | розмір бінарника `probe` обома провайдерами | `bench.sh` |
| `compat.log` | сумісність файлів профілю в обидва боки | `compat.sh` |
| `repro.txt` | SHA-256 двох чистих збірок `build-lib.sh` | вручну, команда в `sqlcipher-libtomcrypt.md` |
| `test-ltc-linux.txt` | підсумки `cargo test -p qrier-store` проти libtomcrypt (Linux) | `setup-store.sh`, `cargo test` |
| `test-openssl-msvc.txt`, `test-ltc-msvc.txt` | підсумки `cargo test -p qrier-store --no-fail-fast` на Windows-хості обома провайдерами | `build-lib-msvc.ps1`, `cargo test` |
