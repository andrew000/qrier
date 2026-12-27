# Безпека

*[English version below](#security).*

## Стан: не використовуйте для справжнього листування

Qrier — у розробці, і жодного випуску ще немає.

- **Незалежного аудиту не було** — ні криптографії, ні протоколу, ні коду. Власні тести, фаззинг і мутаційні перевірки його не замінюють.
- **Протокол і формати зміняться.** Критичні зміни в безпеці ще заплановано, і сумісності зі старими профілями й картками може не бути.
- Не покладайтесь на Qrier там, де від таємниці листування залежить чиясь безпека, свобода чи життя.

Що система має захищати, від кого і чого вона **не** захищає — модель загроз у [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Прийняті ризики — у [docs/decisions/](docs/decisions/), зокрема [ADR-0103](docs/decisions/ADR-0103-classical-initiator-auth.md).

## Як повідомити про вразливість

**Не створюйте відкритого issue.** Напишіть приватно через GitHub: вкладка **Security** цього репозиторію → **Report a vulnerability**.

Додайте, що знаєте:
- що може зробити нападник і що йому для цього потрібно (бути поруч, бути кур'єром, мати телефон у руках);
- commit або версію, платформу;
- кроки, тест чи приклад, що це показує.

Не надсилайте справжніх профілів, PIN, ключів і чужих повідомлень: для відтворення досить тестового профілю.

Строків відповіді не обіцяємо. Просимо не публікувати подробиць, доки виправлення не вийшло або доки ми разом не погодили дату. Хто знайшов вразливість, того назвемо в описі виправлення, якщо він цього хоче.

## Які версії підтримуються

Випусків немає. Виправлення йдуть лише в гілку `master`.

---

# Security

## Status: do not use it for real conversations

Qrier is under development and has no release yet.

- **There has been no independent audit** of the cryptography, the protocol or the code. Our own tests, fuzzing and mutation testing do not replace one.
- **The protocol and formats will change.** Critical security changes are still planned, and old profiles and contact cards may stop working.
- Do not rely on Qrier where someone's safety, freedom or life depends on the secrecy of messages.

The threat model, including what Qrier does **not** protect against, is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (in Ukrainian).

## Reporting a vulnerability

**Please do not open a public issue.** Report it privately on GitHub: this repository's **Security** tab → **Report a vulnerability**.

Tell us what an attacker can do and what they need for it, the commit and platform, and the steps or a test that shows it. Do not send real profiles, PINs, keys or other people's messages.

We cannot promise response times. Please keep the details private until a fix is out or we have agreed on a date together. We will credit you in the fix if you wish.

## Supported versions

There are no releases. Fixes go to `master` only.
