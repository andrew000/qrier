# PR: `store-relay-meta`

**Гілка:** `store-relay-meta` → `master`. Маленька гілка перед `qrier-sync`: рішення власника Д3 після зупинки 2 і функція для розкладу зупинки 3, разом, щоб повтор мутацій був один.

## Що зроблено

| Зміна | Навіщо |
| --- | --- |
| `crates/qrier-store/src/store.rs`: `MIGRATIONS` імпортується лише в модулі `test-support` | без цієї фічі компілятор давав `unused import` |
| другий прохід `cargo clippy --workspace --locked` у `just clippy` | причина, чому попередження не було видно: тести вмикають `test-support` через dev-залежність, а Cargo об'єднує фічі ([ADR-0046](decisions/ADR-0046-clippy-two-passes.md)) |
| `Store::relay_meta`, `RelayMeta` | локальні пріоритет, клас і копії для вибору передачі. `for_each_relay` читає лише покривний індекс, тому ці значення беруться окремо й лише для bundle, яких бракує співрозмовнику |

**Нових залежностей немає, схема не змінилася.** `just check` і CI викликають той самий рецепт, тому файлів CI не змінено. Коментар у `AGENTS.md` §5 описує лише перший прохід: цей файл змінюється тільки за запитом власника.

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

`relay_meta_gives_the_local_values_of_one_bundle` у `tests/evict.rs`: чужі й власні bundle, два класи, зміна копій, невідомий `id`, номер `rid` веде до того самого bundle. Новий прохід clippy перевірено на коді з вадою: перший прохід зелений, другий дає `error: unused import: MIGRATIONS`.

`just check` на `d5d7e49`: усі тести пройшли, `fuzz-build` зібрав усі цілі.

## Мутації

На `d5d7e49`: **134 мутації, виявлено всі, таймаутів немає, 20 хв 10 с.** Чотири нові рядки `relay_meta` спершу не застосувалися, бо `?` у шаблоні не було екрановано; шаблони виправлено в `4984a61`, і ці чотири виконано окремо через `MUTATION_ONLY` за [правилом повтору](research/mutation-testing.md#метод). Їхні рядки в [даних](research/data/mutation-qrier-store.txt) замінено на результат другого прогону.

## Що лишилось

Нічого в цій гілці. Функцію використовує `qrier-sync` на зупинці 3.
