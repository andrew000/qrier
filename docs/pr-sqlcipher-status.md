# PR: `sqlcipher-status` — стан SQLCipher у ADR-0024

**Гілка** `sqlcipher-status` від `deps-age`. Завдання власника 2026-11-24, п. 5: лише запис стану. Рішення не змінюється, перегляд — 2027-02-01. **Не зливати.**

## Що записано

[ADR-0024](decisions/ADR-0024-sqlcipher-openssl.md), «Стан на 2026-11-24».
- **OpenSSL лишається.** `libsqlite3-sys` 0.40.0 бере вихідники з `sqlcipher-src =420.0.0`, але `bundled-sqlcipher-vendored-openssl` лишився, а провайдер на всіх нативних цілях — OpenSSL; на Apple — CommonCrypto. Перевірено за `build.rs` і `Cargo.toml` версії 0.40.0.
- **libtomcrypt.** `libsqlite3-sys` 0.40.0 не використовує його для жодної цілі. Вихідники libtomcrypt лише лежать у `sqlcipher-src`. За README `sqlcipher-src`, з ними збирається `sqlite-wasm-rs` (фіча `sqlcipher`) під `wasm32-unknown-unknown`.
- **Отже, перехід не прибирає OpenSSL.**
- **Умови переходу:**
  - власник досі один;
  - нових версій після `420.0.0` (2026-10-30) немає;
  - залежних крейтів 4: `libsqlite3-sys`, `sqlite-wasm-rs`, `rightkit-db`, `mikrio-libsqlite3-sys`;
  - стороння активність — одна issue (#56); сторонніх PR і оглядів немає;
  - з CI прибрано CodeQL і ClusterFuzzLite (#53, 2026-11-09);
  - виконано, як і раніше, одну умову з чотирьох, ще одна — частково.

Джерела — crates.io API, docs.rs, GitHub API. Їх прочитано засобом виконавця, не скриптом хоста: брандмауер на це не вплинув.
