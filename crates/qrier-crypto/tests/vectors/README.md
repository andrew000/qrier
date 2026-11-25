# Тестові вектори `qrier-crypto`

Вектори зберігаються в репозиторії: тести працюють офлайн і не залежать від доступності джерел. Зовнішні файли відтворює [`fetch.sh`](fetch.sh), який звіряє sha256 завантаженого і фільтрує його через [`examples/filter_acvp.rs`](../../examples/filter_acvp.rs). Перевірено 2026-11-04.

## Зовнішні

Вектори ACVP [Ref 39] отримано з commit `a7f283cdc87d2d6dd93c1bac59e5622c5f9f8324` (`internalProjection.json`). Лишено лише групи потрібного набору параметрів, режими `preHash` та `externalMu` відкинуто, бо `qrier-crypto` їх не використовує.

| Файл | Джерело | Випадків | sha256 відфільтрованого файлу |
| --- | --- | --- | --- |
| `acvp/ML-KEM-keyGen-FIPS203.json` | ACVP, ML-KEM-768 | 25 | `f096da27e773b4b420913f6a6a8218636ebf9240845e6640676e834f69d8dc77` |
| `acvp/ML-KEM-encapDecap-FIPS203.json` | ACVP, ML-KEM-768 | 55 | `3cd63b9e39c27b13edb35a649836a872b269d0f87defe3c57d351001bcf25eed` |
| `acvp/ML-DSA-keyGen-FIPS204.json` | ACVP, ML-DSA-65 | 25 | `7f3e3bc50c62baa611f0766b37c0b967b58e858833448070c63afd2f796f180a` |
| `acvp/ML-DSA-sigGen-FIPS204.json` | ACVP, ML-DSA-65, pure | 60 | `0af7978917e4fbba5ff137881bb2e56350f2741a727c32eb90d046af25e723ea` |
| `acvp/ML-DSA-sigVer-FIPS204.json` | ACVP, ML-DSA-65, pure | 30 | `97159c6f1495794f9a1f0ad45b0477a1954f83fc1256456f2548c67e1b73f56a` |
| `rfc8032-ed25519.json` | RFC 8032 §7.1 [Ref 7], перенесено у JSON | 5 | |
| `noise-cacophony.json` | `tests/vectors/cacophony.txt` крейта `snow` 0.10.0 [Ref 40] (sha256 вихідного файлу `3bde7c09a6f349ee11c825c50fcc02649f8f02a47c857a459206b357f9386cae`), лише XX та IK на 25519, ChaChaPoly і SHA256 (з 2026-11-25; до того BLAKE2s) | 2 | `cf1fe83a84c130ecc16f1c2d4abe725fb1214dca80bf38287de2a7e8414fb39b` |
| `xwing-draft-11.json` | draft-connolly-cfrg-xwing-kem-11, додаток C | 3 | `4029f8b1ad74abf82ecee9ca2bd781a31bd3aa260973e474a32be606836d4647` |
| `concrete-hybrid-kems-04-mlkem768-x25519.json` | draft-irtf-cfrg-concrete-hybrid-kems-04, B.2 MLKEM768-X25519 | 10 | `2d5c8bd9c7c55e2d11d2cdbc7afc0ad246b2988c71194fe9ee61fbe7f06adeec` |
| `x-wing-crate-0.1.1.json` | тести крейта `x-wing` 0.1.1 | 3 | `a8726596f4c7629590f727b1bbeb483f6932292fbf5fd85c9cbb803190014f00` |
| `rfc4231-sha256.json` | RFC 4231, 4.2–4.8, HMAC-SHA-256 | 7 | `09592a8481edb3ff72a8fc4de093f456c67e4599c50958b8bb03b7bf1a1f7a33` |
| `rfc5869-sha256.json` | RFC 5869, A.1–A.3, HKDF-SHA-256 | 3 | `f6851f17e89a80da35a392cdaf15e947d419a7d9340fe4d1a9448d92dc6a4e26` |
| `qrier-tagged-hash-v1.json` | тегований SHA-256 (ADR-0001), пораховано незалежно Python `hashlib` | 9 | |

Вектори RFC 8439 §2.8.2 [Ref 9], draft-irtf-cfrg-xchacha-03 A.3.1 [Ref 42], RFC 7748 §5.2, §6.1 [Ref 8] та RFC 9106 §5.3 [Ref 10] вміщено безпосередньо в тести `kat_aead.rs`, `kat_x25519.rs` і `kat_argon2.rs`.

Ці вектори перевіряють залежності та захищають від регресій при їх оновленні.

## Власні

`qrier-hybrid-kem-v1.json`, `qrier-hybrid-sig-v1.json`, `qrier-session-init-v1.json`, `qrier-ratchet-v1.json`, `qrier-tags-v1.json`, `qrier-sender-key-v1.json` і `qrier-pin-slots-v3.json` створює [`examples/gen_qrier_kats.rs`](../../examples/gen_qrier_kats.rs). Вони фіксують формат власних конструкцій і **не є незалежною перевіркою правильності**, бо створені цим самим кодом. Правило змін (рішення власника): **до v0.1.0 KAT перегенеруються без зміни версії контексту; після цього лише з новою версією контексту KDF і записом в ADR.**

`qrier-pin-slots-v1.json` і `qrier-pin-slots-v1-r2.json` заморожено: це файли слотів версії 1 (до ADR-0096 і після). Тест `old_version_files_open_with_no_pin` перевіряє, що новий код не відкриває їх жодним PIN (ADR-0098). Версію 2 з новим контекстом KDF (`qrier 2026-11-19 pin-slot v2`) фіксує `qrier-pin-slots-v2.json`.

`qrier-pin-slots-v2.json` заморожено так само: файл слотів версії 2 (до заміни криптографії 2026-11-25) не відкривається жодним PIN (рішення власника 7). Вектори доказу роботи (`qrier-pow-v1.json`) прибрано разом із заготовкою PoW (ADR-0011, ревізія 2026-11-25). Вектори відбитка лежать у `qrier-core` (`tests/vectors/fingerprint-v1.tsv`).
