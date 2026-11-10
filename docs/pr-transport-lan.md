# PR: `transport-lan` — LAN-транспорт mDNS + TCP (етап 1, крок 2)

План — [plan-transport-lan.md](plan-transport-lan.md); рішення власника 2026-11-10 записано там само. Цей документ замінює PR (`AGENTS.md` §8).

**Два вузли в LAN знаходять один одного через mDNS і проводять зустріч `qrier-sync` поверх TCP:**
- **Два процеси** (`cargo test`): повідомлення доставлено в обидва боки, ACK повернувся обом.
- **Два контейнери** (`just lan-test`): те саме, в обох варіантах — обидва анонсуються або B пасивний.
- **Мутації:** 110 мутацій нових і змінених модулів, усі виявлено після доповнення одного тесту.
- **Перевірки:** `just check` зелений, разом із `cargo check`/`clippy` під `x86_64-pc-windows-msvc`. S1 як регресія дає ту саму таблицю критерію, що й `40452cd`.

## Що зроблено

| Що | Де | ADR / документ |
| --- | --- | --- |
| Трейти `Transport`, `LinkIo`, події, `PeerAddr`, `HandshakeSignal`, правило `dials_first`; без залежності від ядра й сховища | `crates/qrier-transport` | [crates/qrier-transport.md](crates/qrier-transport.md) |
| mDNS `_qrier._tcp.local.`: ім'я й хост — `ephemeral_id`, TXT лише `v=1`; TCP на випадковому порту, новому на кожну ротацію; ліміт 4 незавершених вхідних і сторож 10 с; пасивний режим | `crates/qrier-transport-lan` | [ADR-0069](decisions/ADR-0069-lan-over-tcp.md), [protocol/lan.md](protocol/lan.md), [crates/qrier-transport-lan.md](crates/qrier-transport-lan.md) |
| `qrier-cli lan <профіль> <секрети> [--passive] [--seconds N] [--remeet N]`: цикл вузла над транспортом (хто кличе, повторна зустріч 900 с, ротація, вхідні) | `crates/qrier-cli/src/lan.rs` | [crates/qrier-cli.md](crates/qrier-cli.md), [plan-core.md](plan-core.md) вимога 30 |
| `run_meeting_watched` (сигнал після рукостискання Noise), `PipeConfig::transport_id` | `crates/qrier-cli/src/pipe.rs` | — |
| `just windows` у `just check`: target у `Dockerfile`, `cargo check` і `clippy` транспортних крейтів без лінкування | `Dockerfile`, `justfile` | — |
| `just boundaries`: транспортні крейти не тягнуть ядра, сховища, SQLCipher, OpenSSL | `justfile` | — |
| `just lan-test`: два контейнери в окремій docker-мережі, два сценарії | `docker-compose.yml`, `justfile`, `tests/lan/` | — |
| Fuzz-ціль `lan_announce` | `fuzz/fuzz_targets/lan_announce.rs` | — |
| `transport_id = 1` для LAN | `protocol/sync.md` | ADR-0069 |
| `ARCHITECTURE.md`: рядок LAN — mDNS + TCP, `_qrier._tcp`; модель загроз — IP/MAC зв'язують анонси (прийнято), DoS відкритого порту | `docs/ARCHITECTURE.md` | — |

**Відхилення від плану й уточнення:**
- **`_qrier._tcp`, а не `_udp`.** З переходом на TCP мітка протоколу в імені служби — `_tcp` (RFC 6763 §7).
- **`qrier-transport` не залежить від `qrier-sync`.** Інакше `cargo check` під Windows тягнув би C-збірку SQLCipher і OpenSSL. Клас лінка й роль мають власні типи; `qrier_cli::lan::link_caps` перекладає їх у `LinkCaps`.
- **Двоконтейнерний тест — не в `internal: true`-мережі.** Docker відкидає в ній multicast mDNS між контейнерами: правило ізоляції не пропускає пакети з адресою призначення поза підмережею. Перевірено: два вузли в одному контейнері тієї ж мережі знаходять один одного, у двох — ні. Мережа без NAT (`enable_ip_masquerade: false`) у Docker Desktop вихід назовні не перекрила. Тож `lan-test` іде в окремій звичайній bridge-мережі: вихід назовні в ній є, вузли його не використовують, але тест цього не доводить.
- **Правило «раніше за 900 с після нового власного повідомлення»** у `qrier-cli` не діє: профіль тримає один процес, тож надіслати можна лише до запуску `lan`. Записано як вимогу 30 до `qrier-core`.
- **`just lan-test` збирає `qrier-cli` з фічею `test-support`** лише заради малих профілів і швидкого Argon2; транспорт той самий.

## Залежності

Окремим комітом `1f2a97c` з обґрунтуванням:
- `mdns-sd =0.21.7` (Apache-2.0 OR MIT, лише фіча `async`);
- фічі `tokio` `net` і `macros`.

`quinn`, `rustls`, `ring`, `rcgen` і виняток ISC відхилено власником. Нових пакетів ОС немає. Target `x86_64-pc-windows-msvc` — компонент rustup у `Dockerfile`, понад нього `cargo check` нічого не вимагав.

## Тести

| Тест | Що |
| --- | --- |
| `qrier-transport` `src/lib.rs` | хто кличе (рівно один, менший, пасивний — завжди, сам до себе — ні); сигнал; адреса |
| `qrier-transport-lan` `src/*` | анонс туди й назад і суворий розбір; адреси туди й назад і відмови; ліміт і одноразове звільнення місця |
| `qrier-transport-lan` `tests/lan.rs` | дискавері й байти в обидва боки; понад ліміт закривається без події; сторож закриває незавершене, яке ніхто не читає; ротація й пасивний режим; сусід бачить зняття старого й появу нового анонсу; власний анонс і версія 2 не повідомляються |
| `qrier-cli` `tests/lan.rs` | два процеси `qrier-cli lan`: доставка в обидва боки й ACK обом; те саме з пасивним B |
| `qrier-cli` `tests/pipe.rs` | сигнал рукостискання рівно один раз на боці; різні `transport_id` не зустрічаються |
| `qrier-cli` `src/lan.rs` | черговість дзвінків і повторна зустріч; лінк без потоку; ролі |
| `just lan-test` | два контейнери: 10 зустрічей за 30 с, по повідомленню в кожен бік, ACK обом; те саме з пасивним B |

**Мутації** (раз на гілку, [mutation-testing.md](research/mutation-testing.md#qrier-transport-qrier-transport-lan-і-qrier-cli-на-гілці-transport-lan-етап-1)):
- `187f9c2`: 110 мутацій `qrier-cli`, `qrier-transport-lan`, `qrier-transport`, виявлено 109.
- Вижила `кличе більший`: напрям правила закріплював лише doctest. Тест доповнено, і на `57e6c8b` всі 4 мутації `qrier-transport` виявлено.
- `qrier-sync` і `qrier-store` не змінювались.

**Fuzz:** `lan_announce` на `57e6c8b`, 1 година (3 601 с), 619 284 004 виконань, падінь немає, `fuzz/artifacts/lan_announce` немає. Корпус мінімізовано (`just fuzz-cmin`) і закомічено: 208 файлів, 23018 байтів.

**S1 як регресія:** `5f4950e`, `--workers 10`, 4 хв 22 с; таблиця критерію побайтово та сама, що в `40452cd` ([manifest і таблиця](research/data/sim/s1-100x7/run-5f4950e-20261110T092603Z/)).

## Що лишилось

- Перевірка під Windows під час виконання — на гілці UI (рішення власника).
- `internal`-мережа для `lan-test` потребує іншого способу відрізати вихід назовні, ніж правило ізоляції Docker (див. відхилення).
- Наступна гілка — `qrier-core` (`Node` і цикл LAN переїжджають, keystore ОС).
