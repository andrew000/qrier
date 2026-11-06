# PR: `store-sync-api`

**Гілка:** `store-sync-api` → `master`. Маленька гілка `qrier-store` перед `qrier-sync` (рішення власника С11, план `qrier-sync` §11).

## Що зроблено

| Зміна | Навіщо |
| --- | --- |
| `Store::apply_acks` | одне повідомлення `Acks` коштує один fsync; `apply_ack` тепер викликає цю функцію |
| `Store::set_copies_batch` | те саме для `Received`; `set_copies` тепер викликає цю функцію |
| `Store::for_each_seen_newest` | фільтр звіряння будується за `seen`; обхід покривного індексу без сортування |
| `Store::recv_tag_keys`, `SessionTags` | фільтр адресата і розкриття контакту, по сесії, від останнього руху |
| прибрано `QRIER_TEST_SYNC_OFF` і виняток для тесту | рішення власника М1: у пам'яті перемикач нічого не давав. ADR-0035 дістав поправку, пункти 1 і 4 скасовано |
| `--config profile.dev.package."*".opt-level=2` у збірці мутацій | рішення власника М2, дешевий виграш: залежності швидші на 40 %, мутований код той самий |
| один підготовлений профіль у `every_point_keeps_the_transaction_atomic` | той самий М2: тест став у 2,3 раза швидшим за тих самих перевірок |
| `docs/research/mutation/speed.sh` | тепер час кожного тесту; стан на `c2f7d54` порівнював диск і пам'ять |
| правило `cases` у `mutation-testing.md` | рішення власника: нові крейти читають `PROPTEST_CASES`, `qrier-crypto`, `qrier-bundle` і `qrier-store` не змінюються |

**Нових залежностей немає, схема не змінилася.** `SessionTags` віддає обидва ключі, бо вони потрібні розкриттю контакту. Для `test-support` додано `Store::seen_newest_plan`, три точки падіння `copies:*` і `acks:between_items`.

## Як перевірити

```bash
docker compose run --rm dev just check
```

```bash
docker compose run --rm ci just ci
```

```bash
docker compose run --rm -T -e MUTATION_ONLY='^store/' dev just mutation docs/research/data/mutation-qrier-store.txt
```

## Тести

| Що | Де |
| --- | --- |
| `apply_acks` дає той самий стан, що й `apply_ack` по черзі, разом із варіантом, власними, невідомим доказом і повтором; порожній виклик; межа рядків | `tests/evict.rs` |
| `set_copies_batch`: межі 0 і 200, невідомий `id`, повтор, порожній виклик | `tests/evict.rs` |
| `for_each_seen_newest`: порядок за `until`, рівні `until`, рядок переживає тіло, зупинка, план запиту без сортування | `tests/evict.rs` |
| `recv_tag_keys`: порядок, дві сесії одного співрозмовника, межа, надсилання є рухом, пошкоджений рядок | `tests/flow.rs` |
| падіння між доказами, між записами копій, до і після коміту | `tests/crash.rs` |

`just check` на `ecf1ce6`: 506 тестів пройшло, 0 упало, 2 проігноровано.

## Мутації

На `ecf1ce6`: **130 із 130 виявлено, таймаутів немає, 25 хв 12 с,** з яких близько 6 хвилин є разовим перезбиранням залежностей. 19 мутацій нові. Стани всіх 111 спільних із `c2f7d54` однакові, жоден тест із переліків не зник ([методика і таблиця часу](research/mutation-testing.md#прискорення-прогону)). Мутації `qrier-crypto` і `qrier-bundle` не повторювалися: їхній `src` не змінено.

## Час тестів (М2)

Топ-5 тестів, кожен окремим процесом, два одночасно, файли в пам'яті, другий повтор ([дані](research/data/mutation-test-times.txt)):

| Тест | До, с | Після, с |
| --- | --- | --- |
| `store_follows_the_model` | 13,7 | 9,1 |
| `store_follows_the_model_with_tight_row_limits` | 13,8 | 9,0 |
| `every_point_keeps_the_transaction_atomic` | 19,3 | 3,9 |
| `rows_at_the_limit_stay_within_a_tenth_of_the_file` | 5,7 | 4,3 |
| `kill_at_random_moments_loses_no_acknowledged_commit` | 2,5 | 2,3 |
| усі 127, час на стіні | 36,9 | 19,5 |

У модельних тестах зайвого обороту немає, тому їх не змінено.

## Покриття

`just store-coverage`: 93,98 % рядків, 95,10 % функцій, 79,03 % областей ([дані](research/data/coverage-qrier-store.txt)). У нових функціях не покрито лише прокидання `Corrupt` за неправильної довжини `seen.id`, яку виключає `CHECK` схеми (`relay.rs:261`, `:263`).

## Що лишилось

Нічого в цій гілці. Далі `qrier-sync` за планом.
