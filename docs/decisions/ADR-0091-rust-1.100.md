# ADR-0091: Rust 1.100.0, лінт невикористаних залежностей, артефакти з JSON-повідомлень Cargo

**Статус:** рішення власника, 2026-11-17 (частина Б). Виконання й перевірки — гілка `rust-1.100`.

## Контекст

Rust 1.100.0 вийшов 2026-11-12 [Ref 109]; 1.100.1 на момент роботи немає. Власник доручив оновити компілятор 1.99.1 → 1.100.0 і окремо перевірити зміни з приміток до випуску:

- нова розкладка проміжних файлів Cargo;
- тип `!` і зміна fallback, `Infallible` як псевдонім `!`;
- точніше захоплення змінних у замиканнях;
- узагальнені для аллокаторів impl для `Box`;
- `cargo install` типово бере lock-файл із пакета.

Власник доручив також увімкнути нові можливості Cargo:
- лінт невикористаних залежностей як помилку `just check`;
- мінімальний вік публікації залежностей — це окреме рішення, ADR-0092.

## Рішення

**1. Версії.**

| Що | Було | Стало |
| --- | --- | --- |
| `rust-toolchain.toml`, `rust-version` | 1.99.1 | 1.100.0 |
| базовий образ (основний, `android`, графіки) | `rust:1.99.1-bookworm@sha256:c9155318…` | `rust:1.100.0-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea` |
| знімок apt (ADR-0089) | `20261027T000000Z` | `20261104T212339Z` — дата з `/etc/apt/sources.list.d/debian.sources` нового базового образу |
| ціль Windows для `cargo check` в образі, цілі Android | `--toolchain 1.99.1` | `--toolchain 1.100.0` |
| очікувана версія `rustc` у звіті `build-windows` | 1.99.1 | 1.100.0 |

- Усі піновані версії apt (`sqlite3`, `libsqlite3-dev`, `linux-perf`, `iproute2`) є в новому знімку, тож піни не змінено.
- `SOURCE_DATE_EPOCH` не змінено.

**2. Компіляція.** Робочий простір зібрався новим компілятором без жодної правки коду. `just check` зелений, тож clippy з `-D warnings` теж нічого нового не знайшов. Зміни мови з приміток (fallback `!`, `Infallible`, захоплення в замиканнях, impl `Box`) нашого коду й залежностей не зачепили. Чужих крейтів, які не збираються, немає.

**3. Розкладка каталогу збірки.** Нова розкладка:
- проміжні файли — `<профіль>/build/<пакет>/<хеш>/{fingerprint,out,run}`;
- rlib/rmeta — у `…/out/`;
- каталогу `deps/` із rlib-ами робочого простору більше немає.

Cargo прямо називає цю розкладку нестабільною й радить брати шляхи з JSON-повідомлень [Ref 109].

Три місця ламалися б, причому `build-repro` — мовчки:
- `_repro-once` шукав `libqrier_*.rlib` у `release/deps` — порівняння лишилося б без rlib;
- `tools/build-windows.ps1` шукав `libcrypto.lib` у `*openssl-sys-*\out\…` — рецепт решту збірки впав би на «OpenSSL без асемблера»;
- `tools/android-check-elf.sh` шукав `libcrypto.a` у `release/build` — пошук знаходив би й застарілі копії старої розкладки.

Усі рецепти й скрипти, які заглядали в каталог збірки, переведено на JSON-повідомлення Cargo (`--message-format=json-render-diagnostics`). Розбір — `tools/cargo-artifacts.py`: `build-script-executed` дає `out_dir`, `compiler-artifact` — `executable` і `filenames`.

| Місце | Що бралося з розкладки | Тепер |
| --- | --- | --- |
| `_repro-once` (`just build-repro`) | виконувані файли `release/`, `release/examples/bench_reconcile`, `release/deps/libqrier_*.rlib` | `exe` і `rlib` з повідомлень |
| `_android-native`, `tools/android-check-elf.sh` | бінарники `<ціль>/release/…`, `libcrypto.a` у `<ціль>/release/build` | `exe` і `out-dir openssl-sys` з повідомлень, ціль — фрагментом шляху; збірка — `tools/android-cargo.sh` (нижче) |
| `_android-repro-once` (`just android-repro`) | бінарники `<ціль>/release/…` | `exe` з повідомлень; збірка — `tools/android-cargo.sh` |
| `tools/build-windows.ps1` | `libcrypto.lib` у `target\release\build\openssl-sys-*`, `target\release\qrier-desktop.exe` | `out_dir` openssl-sys і `executable` qrier-desktop з повідомлень (розбір у PowerShell) |
| мутації (`run.sh`, `slow-mutants.sh`, `speed.sh`) | рядки `Executable (…)` людського виводу `cargo test --no-run` | тестові бінарники з повідомлень (`profile.test`) |

**Android: `cargo ndk build` → `tools/android-cargo.sh`.** `cargo ndk build` (4.1.2) сам розбирає JSON-повідомлення Cargo, бо так знаходить `.so` для `--output-dir`, і в stdout їх не пропускає: з `--message-format` stdout порожній. Тому Android-збірка тепер іде через `tools/android-cargo.sh`:
- середовище NDK (компілятори C, `AR`, sysroot, прапорці для скриптів збірки OpenSSL і SQLCipher) дає `cargo ndk-env -t <ABI> -P 29`;
- збирає звичайний `cargo build --target <ціль> --message-format=json-render-diagnostics`;
- лінкер — clang-обгортка NDK `<ціль>29-clang`. Лінкер-обгортка cargo-ndk, яку теж друкує `cargo ndk-env`, поза `cargo ndk build` свого режиму не вмикає (проба: `unexpected argument '-W'`). Вмикати її внутрішніми змінними cargo-ndk не стали.

Перевірено `just android-native` на чистому томі:
- обидва ABI: сегменти LOAD вирівняні на 16 KB;
- `NEEDED` лише `libdl`, `liblog`, `libm`, `libc`;
- OpenSSL 3.6.3 з асемблером: arm64 — `aes_v8_` 10 символів і `vpaes_` 8; x86_64 — `aesni_` 108 і `vpaes_` 5.

Не змінено місця, які беруть кінцеві артефакти з `target/<профіль>/`: їх Cargo й далі кладе туди. Це:
- `just sim`, `just s1-check` (бінарник `qrier-sim`);
- `just lan-test` (`/cargo-target/debug/qrier-cli`);
- `just bench-store`;
- `just build-linux`;
- `just ui-shots` — шляхів до каталогу збірки не має взагалі;
- звіт `build-windows-report.ps1`, який хешує `target\release\*.exe`.

**4. `cargo install`.** З 1.100 `cargo install` типово бере `Cargo.lock` із пакета, і `--locked` став зайвим [Ref 109]. Перевірено: у всіх пакетах інструментів, які ставляться в образах, `Cargo.lock` є (`just` 1.59.0, `cargo-deny` 0.20.2, `cargo-fuzz` 0.13.2, `cargo-ndk` 4.1.2), тож встановлення бере той самий lock, що й раніше, і лишається відтворюваним. `--locked` у `Dockerfile` залишено: він і далі забороняє змінювати lock.

**5. Nightly для фаззингу лишається `nightly-2026-11-01`** (ADR-0004). Це `rustc 1.101.0-nightly (2026-10-31)`, гілка, з якої 1.100.0 відгалужено раніше. Отже, усі зміни 1.100 у ньому вже є, і новіший nightly нічого не дає проти поточних цілей. Годинний фаззинг `bundle_parse` після оновлення виконано на ньому (результат — `docs/pr-rust-1.100.md`).

**6. Лінт невикористаних залежностей.**
- `[workspace.lints.cargo] unused_dependencies = "deny"`; кожен крейт робочого простору підхоплює його через `[lints] workspace = true`.
- `qrier-crypto` і `qrier-sync` мають власні `[lints.rust]`, а Cargo не дозволяє поєднати їх з `workspace = true`. Тому в них той самий рядок записано прямо в `[lints.cargo]`.
- Лінт спрацьовує під час `cargo clippy`, `cargo test` і `cargo check`, тож він — помилка `just check`.
- Перевірено пробою: навмисно зайва залежність у `qrier-transport` (успадкований лінт) і в `qrier-sync` (власний) дає `error: unused dependency`.
- **Зайвих залежностей у робочому просторі не знайдено**, тож окремих комітів із прибиранням немає.

**Fuzz-крейт** — окремий робочий простір (`fuzz/`). У ньому той самий рядок записано в `[lints.cargo]`, але його спрацювання **не підтверджено**:
- проба з навмисно зайвою залежністю не дала помилки ні в `cargo fuzz check` на nightly, ні в стабільному `cargo check --all-targets` з `--cfg fuzzing`;
- в обох випадках Cargo навіть не перезібрав цілі після зміни маніфесту.

Причину не з'ясовано. Залежності fuzz-крейта переглянуто вручну: усі використовуються цілями.

## Наслідки

- Хеші артефактів `build-repro`, Windows- і Android-бінарників змінилися через новий компілятор. Це очікувано: нові хеші — у `docs/pr-rust-1.100.md`.
- S1 має лишитися побайтово як базова, бо поведінка симулятора від компілятора не залежить. Результат — у тому самому звіті.
- Під час роботи з новими рецептами треба пам'ятати таке. Шлях до будь-якого проміжного файлу — лише з JSON-повідомлень Cargo. Кінцеві артефакти — з `target/<профіль>/` або з повідомлень.
- `trim-paths` на stable Cargo 1.100.0 досі недоступна (перевірено: «not stabilized in this version»), тож очищення шляхів через `--remap-path-prefix` (ADR-0005) лишається.
