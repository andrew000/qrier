# Спайк crypto-v2

Дослідницький код до [`docs/research/crypto-v2.md`](../../docs/research/crypto-v2.md). Поза робочим простором (власний `[workspace]`), у продукт не потрапляє. Версії `ml-kem`, `x25519-dalek`, `sha3`, `shake`, `sha2`, `blake3`, `argon2` ті самі, що в `Cargo.lock` репозиторію. `x-wing`, `hkdf`, `hmac` — лише тут, до відповіді на REQUEST.

| Файл | Що |
| --- | --- |
| `tests/xwing.rs` | X-Wing проти векторів draft-11, concrete-hybrid-kems-04 і крейта; власна реалізація за специфікацією; нульовий X25519 з обох боків (14 кодувань малого порядку, неканонічні); неявне відхилення; перевірка модуля |
| `tests/kdf.rs` | `hkdf`/`hmac` проти RFC 5869 і RFC 4231; пропоновані `H_tag`, KDF_RK, KDF_CK, `dest_tag` |
| `src/main.rs` | виміри: SHA-256 проти BLAKE3, X-Wing проти нинішнього KEM, Argon2id для відбитка |
| `vectors/*.json` | вектори; `parse_drafts.py` і `parse_rfcs.py` витягують їх із текстів чернеток і RFC (тексти — в `dist/`, не в репозиторії; SHA-256 — у `crypto-v2.md`) |

Запуск (з кореня репозиторію):

```bash
docker compose run --rm -e CARGO_TARGET_DIR=/cargo-target/spike-crypto-v2 dev bash -c 'cd spikes/crypto-v2 && cargo test --release'
docker compose run --rm -e CARGO_TARGET_DIR=/cargo-target/spike-crypto-v2 dev bash -c 'cd spikes/crypto-v2 && cargo run --release -- all'
```
