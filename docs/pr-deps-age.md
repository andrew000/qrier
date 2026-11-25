# PR: `deps-age` — правило 14 днів за межами Cargo

**Гілка** `deps-age` від `change-pin`. Завдання власника 2026-11-24, п. 4. **Не зливати.** Рішення — [ADR-0092](decisions/ADR-0092-min-publish-age.md), ревізія 2026-11-24; `AGENTS.md` §4.

## Що зроблено

- **Хто вміє сам.** Лише Cargo. Gradle, Docker, rustup і `sdkmanager` мінімального віку не мають; apt закріплено знімком із датою (таблиця — в ADR).
- **`versions.toml`.** У кожному записі, крім видів поза правилом (`rust-target`, `android-api`, `resource`, `bundled`, `apt`, `host` — з причиною кожного):
  - `pinned` — дата коміту, коли версію закріплено;
  - `published` — дата публікації або `"unknown"` з `published_unknown`;
  - за потреби — виняток `young = { accepted, adr, reason }`.
- **`versions-check`** (без мережі, у `just check`):
  - відмовляє, якщо `pinned − published < 14` без винятку;
  - відмовляє й на зайвий виняток, `pinned` раніше за `published` і `unknown` без пояснення;
  - самоперевірка правила на 11 штучних випадках.
- **`just versions-dates [--network]`.**
  - `pinned` — з історії git: перший коміт, де версія з'явилася в першому місці запису; для `Cargo.lock` — точно за назвою й версією пакета;
  - `published` без мережі — крейти з кешу індексу Cargo (`pubtime` від crates.io), nightly з назви, знімок Debian з версії;
  - `published` з мережею — решта з реєстрів.
- **`versions-outdated`.** Розділ «Вік на час закріплення»: винятки й записи без дати.

## Заповнення й винятки

- **Дати.** 84 крейти, nightly і знімок Debian — без мережі. 24 записи — зі звіту `versions-outdated` за 2026-11-19: де найновіша версія тоді збігалася із закріпленою, «Дата» — дата публікації саме закріпленої версії.
- **16 записів `unknown`**, бо мережа з хоста заблокована (див. нижче): образ `rust`, `cargo-deny`, `act`, JDK, чотири Android SDK, `actions/checkout` і сім Maven. Android SDK лишиться `unknown` і з мережею: репозиторій Google дат не дає.
- **19 винятків `young`.**
  - **Названі вами:** Rust 1.100.0, Gradle 9.9.1, Roborazzi 1.79.0 (два записи), rfd 0.18.0.
  - **Знайдені перевіркою** — закріплені до правила 17.11:
    - крейти: ml-dsa і ml-kem (4 дні), zbus (9), mdns-sd (8), toml_edit (0), der (10), openssl-sys (4);
    - nightly (3 дні);
    - AGP і Lint 9.5.1 / 32.5.1 — п'ять записів (12 днів);
    - знімок Debian (13 днів).

  **Їх потрібно підтвердити.** Записано так само, без відкату.

## Відповіді власника 2026-11-25

- **Винятки.** 14 знайдених підтверджено. Кожному — дата, після якої виняток знімається сам; `versions-check` відмовляє, коли прострочений виняток досі записаний. Зроблено на гілці `owner-answers-1125` (ADR-0092, ревізія 2026-11-25).
- **Мережа.** Брандмауер переведено в автоматичний режим. `versions-outdated` і `versions-dates --network` пройшли — гілка `owner-answers-1125`.

## Мережа (зупинка за `AGENTS.md` §4)

`just versions-outdated` (на початку гілки) і `just versions-dates --network` не дійшли до мережі:
- **процес:** хост, `python3` (`C:\Users\<користувач>\AppData\Roaming\uv\python\cpython-3.12-windows-x86_64-none\python.exe`);
- **адреси, порт 443 (HTTPS):** `crates.io`, `index.crates.io`, `api.github.com`, `github.com`, `api.osv.dev`, `api.adoptium.net`, `dl.google.com`, `hub.docker.com`, `repo1.maven.org`, `services.gradle.org`, `sources.debian.org`, `static.rust-lang.org`;
- **помилка:** `[WinError 10013] An attempt was made to access a socket in a way forbidden by its access permissions`;
- **одна повторна спроба** — та сама помилка;
- **що дозволити:** вихідні TCP 443 для цього `python.exe`. 2026-11-19 той самий скрипт мережу мав.

Після «дозволив»: `just versions-outdated` (звіт гілок) і `just versions-dates --network` (16 дат), потім прибрати `published_unknown`, де дата знайшлася.

## Перевірки

Перевірки — на вершині ланцюжка (`sqlcipher-status`, код усіх гілок 1–4), якщо не сказано інше.

| Перевірка | Результат |
| --- | --- |
| `just check` | зелений на кожній гілці перед комітом |
| `just ci` | зелений («Job succeeded») на `9f8a0a8`; після нього змінено лише тест `qrier-store` (`134aa94`) і документи |
| `just android-check` | зелений на кожній гілці; на вершині — lint і всі тести застосунку |
| `just ffi-test` | зелений (`change-pin`; далі Rust містка не змінювався) |
| `just test-windows` | зелений, **крім двох тестів `qrier-transport-lan`** (fe80 зі scope, «чужі анонси»). Код транспорту й `Cargo.lock` від `lan-on-link` не змінювалися, а на `lan-on-link` обидва були зелені. Змінилася мережа хоста: Ethernet тепер без адреси fe80, з'явився VPN-адаптер з однією адресою. Обидва тести падають так само й без навантаження контейнерів |
| `just build-windows` | асемблерний OpenSSL, версії інструментів збігаються; `dist/windows-9f8a0a8/`: `qrier-cli.exe` `0026bd630ccf71a8d8bd9b74f9a3dd686751fabc60edc1762759f3617a113760`, `qrier-desktop.exe` `90e7badde6d84350143d17b0afc6a7784d7ab0fa63212b12f487246cde0db79e` |
| `just build-repro` | 28 артефактів ідентичні |
| `just android-apk-repro` | unsigned release-APK побайтово однаковий: `06b8215bc702eae0437990f8a783a1b1b07d7b9ce0ba1dc0d99de2403c616ce1` |
| S1 | **побайтово як базова** (`run-9f8a0a8-20261124T203716Z`, `just s1-check`) |
| Мутації Rust | змінені модулі (`store/profile`, `core/profile`, `core/session`, `core/crash`, `ffi/node`, `desktop/ui/state`): 129, виявлено 127, дві еквівалентні (`mutation-testing.md`, розділ «Ланцюжок 2026-11-24») |
| Мутації Kotlin | нові (`model`, `hygiene`): 9 з 9 виявлено |
| Знімки | перезібрано (`ui-shots`, `android-shots`) |
| Debug-APK | **не зібрано**: сталий debug-ключ зник разом із даними Docker (том `qrier_android-keys`), а рецепт створив би новий ключ — APK не встановився б поверх наявного |
| `versions-outdated` | **не зібрано**: брандмауер не пускає `python3` хоста в мережу (`pr-deps-age.md`, розділ «Мережа») |
