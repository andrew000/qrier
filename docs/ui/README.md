# Знімки екранів `qrier-desktop`

Кожен екран десктоп-застосунку в світлій і темній темах. Знімки зроблено без вікна, програмним рендерером tiny-skia (`iced_test`, ADR-0084), рецептом:

```bash
docker compose run --rm dev just ui-shots
```

Рецепт видаляє старі PNG і малює нові з тих самих станів, що й тест `crates/qrier-desktop/tests/shots.rs`. Знімки зроблено у 2× масштабі: вікно 1000×700 логічних пікселів, PNG — 2000×1400. Налаштування — на всю висоту, 1000×1640. Суфікс `-tiny-skia` у назві файла додає `iced_test` — він показує, яким рендерером намальовано знімок.

Дані на знімках вигадані: контакти, відбитки й повідомлення задає тест. Час — 11.11.2026 09:30 UTC; застосунок показує місцевий час машини, а контейнер рендеру живе в UTC. Повідомлення не сьогоднішнього дня показуються з датою, тож знімки, зроблені після 11.11.2026, мають «11.11.2026 09:30», а зроблені того дня — лише «09:30»: від дати рендеру змінюються лише ці підписи.

| Екран | Світла | Темна | Що показує |
| --- | --- | --- | --- |
| Створення профілю без keystore ОС | [1-create-light](1-create-light-tiny-skia.png) | [1-create-dark](1-create-dark-tiny-skia.png) | PIN двічі (режим пароля), розмір, попередження й згода на файл секретів |
| Створення з DPAPI | [2-create-dpapi-light](2-create-dpapi-light-tiny-skia.png) | [2-create-dpapi-dark](2-create-dpapi-dark-tiny-skia.png) | попередження про DPAPI |
| Розблокування | [3-unlock-light](3-unlock-light-tiny-skia.png) | [3-unlock-dark](3-unlock-dark-tiny-skia.png) | одне поле PIN і однакова відмова «PIN не підходить» |
| Порожнє головне вікно | [4-empty-light](4-empty-light-tiny-skia.png) | [4-empty-dark](4-empty-dark-tiny-skia.png) | профіль без контактів |
| Розмова | [5-chat-light](5-chat-light-tiny-skia.png) | [5-chat-dark](5-chat-dark-tiny-skia.png) | дві панелі; бульбашки; усі чотири статуси (`○` у черзі, `✓` у кур'єрів, `✓✓` доставлено, `⊘` строк минув); пропуск «очікуємо»; лічильник байтів |
| Підказка про брандмауер і мітка | [6-firewall-label-light](6-firewall-label-light-tiny-skia.png) | [6-firewall-label-dark](6-firewall-label-dark-tiny-skia.png) | банер «схоже, брандмауер блокує пошук…»; редагування мітки |
| Моя картка й нова картка | [7-card-light](7-card-light-tiny-skia.png) | [7-card-dark](7-card-dark-tiny-skia.png) | власний відбиток, строк 7/30/90, попередній перегляд картки з міткою й позначками |
| Налаштування | [8-settings-light](8-settings-light-tiny-skia.png) | [8-settings-dark](8-settings-dark-tiny-skia.png) | пасивний режим, тема, блокування й автоблокування, другий профіль (пояснення, попередження, утримання 2 с для заміни, посилання на довідку), сховище, «Знищити все на пристрої» з утриманням (смуга на 40 %); ті самі тексти в обох профілях (ADR-0098) |
| PIN стирання | [8a-settings-nuke-light](8a-settings-nuke-light-tiny-skia.png) | [8a-settings-nuke-dark](8a-settings-nuke-dark-tiny-skia.png) | той самий блок для PIN стирання: пояснення «знищує обидва профілі», кнопка без утримання |
| Відповідальність людини | [8b-responsibility-light](8b-responsibility-light-tiny-skia.png) | [8b-responsibility-dark](8b-responsibility-dark-tiny-skia.png) | довідка з налаштувань: наповнення, порядок створення, знищення, мережа |
| Вузли поруч | [9-nearby-light](9-nearby-light-tiny-skia.png) | [9-nearby-dark](9-nearby-dark-tiny-skia.png) | анонімні вузли, підсумки зустрічей, збої з'єднання, нещодавні зустрічі |
| Рядок «Запити · N» | [10-requests-light](10-requests-light-tiny-skia.png) | [10-requests-dark](10-requests-dark-tiny-skia.png) | один рядок над контактами (ADR-0085, рішення власника 2026-11-13): контакти не зсуваються |
| Перелік запитів | [11-requests-list-light](11-requests-list-light-tiny-skia.png) | [11-requests-list-dark](11-requests-list-dark-tiny-skia.png) | праворуч: два слова відбитка або «Невідомий відправник» (запит ще не відкривали, ADR-0075), кількість повідомлень і час останнього |
| Запит від незнайомого | [12-request-light](12-request-light-tiny-skia.png) | [12-request-dark](12-request-dark-tiny-skia.png) | відбиток із дванадцяти слів (три рядки по чотири), текст, пояснення, «Прийняти» і «Відхилити», «← Запити»; поля вводу немає |
| Підтвердження відхилення | [13-decline-light](13-decline-light-tiny-skia.png) | [13-decline-dark](13-decline-dark-tiny-skia.png) | дія незворотна: «Скасувати» або «Відхилити назавжди» |

## Розмова

![Розмова, світла тема](5-chat-light-tiny-skia.png)

![Розмова, темна тема](5-chat-dark-tiny-skia.png)

## Створення профілю

![Створення профілю, світла тема](1-create-light-tiny-skia.png)

## Налаштування

![Налаштування, темна тема](8-settings-dark-tiny-skia.png)

## Запит від незнайомого

![Перелік запитів, світла тема](11-requests-list-light-tiny-skia.png)

![Запит від незнайомого, світла тема](12-request-light-tiny-skia.png)
