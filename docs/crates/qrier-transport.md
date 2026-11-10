# `qrier-transport`

Трейт транспорту: як вузол знаходить співрозмовників і отримує лінк — двонапрямний потік байтів, у якому `qrier-sync` веде зустріч. Перший крейт етапу 1, разом із [`qrier-transport-lan`](qrier-transport-lan.md) ([ADR-0069](../decisions/ADR-0069-lan-over-tcp.md)).

## Межі

- Транспорт **лише дає байти й події**: знайдено, зник, вхідне з'єднання. Він не розбирає Noise, не знає про bundle, контакти чи сховище і не вирішує, коли зустрічатися.
- Автентифікацію й шифрування дає сесія `qrier-sync` усередині лінка, тому від транспорту їх не вимагають.
- Крейт не залежить ні від `qrier-sync`, ні від сховища. `qrier-sync` тягне `qrier-store`, а з ним SQLCipher і OpenSSL, що збираються з C; транспорт мусить збиратися під Windows без MSVC (`just windows`). Тому клас лінка, кадрування й `transport_id` він має власні, а вузол перекладає їх у `LinkCaps` (`qrier_cli::lan::link_caps`).
- Залежить лише від трейтів `AsyncRead`/`AsyncWrite` з `tokio` без фіч. Рецепт `just boundaries` перевіряє, що транспортні крейти не тягнуть ядра, сховища й C-коду.

## Публічний API

| Елемент | Що |
| --- | --- |
| `Transport` | `transport_id`, `set_identity(ephemeral)`, `set_presence(Announce \| Passive)`, `next_event()`, `connect(&PeerAddr)` |
| `LinkIo` | `AsyncRead + AsyncWrite + Unpin + Send`; `info()`, `peer()`, `handshake_signal()` |
| `TransportEvent` | `PeerSeen { addr, ephemeral }`, `PeerGone { ephemeral }`, `Incoming(Box<dyn LinkIo>)` |
| `LinkInfo` | `framing` (`Stream` \| `Frames { mtu }`), `class` (`Low { contact_bytes }` \| `High`), `transport_id`, `role` (`Dialer` \| `Listener`) |
| `PeerAddr` | непрозора адреса: `transport_id` і байти, які розуміє лише транспорт, що її видав |
| `HandshakeSignal` | `done()`: рукостискання Noise завершено, транспорт знімає обмеження незавершеного з'єднання |
| `Presence` | `Announce` — анонс і прийом; `Passive` — лише пошук і вихідні з'єднання |
| `dials_first(own, peer, presence)` | хто з'єднується першим |
| `TransportError` | `Io`, `Discovery`, `BadAddr`, `Unreachable`, `Closed` |

Методи `Transport` повертають `impl Future + Send` (Rust ≥ 1.75), без `async_trait`. QUIC-транспорт пізнішого етапу (`qrier-transport-inet`) реалізує той самий трейт: QUIC-потік — теж `LinkIo` із `Framing::Stream`.

## Правила

- **Хто з'єднується.** Коли обидва вузли анонсуються й бачать одне одного, з'єднується той, у кого менший `ephemeral_id`, і зустріч одна. Пасивного вузла ніхто не бачить, тому він з'єднується завжди.
- **Роль у Noise.** Хто відкрив лінк (`Role::Dialer`), той `Initiator`.
- **`ephemeral_id`** — 16 випадкових байтів, не пов'язаних з identity. Він змінюється разом із ключем лінка кожні 15 хв (ADR-0015, ADR-0060). Ним же сховище позначає peer.

## Тести

`src/lib.rs`: з двох вузлів, що анонсуються, з'єднується рівно один, і сам до себе — жоден; пасивний з'єднується завжди; `HandshakeSignal` викликає зворотний виклик, а сигнал без нього нічого не робить; `PeerAddr` пам'ятає свій транспорт. Мутації — розділ `transport/` у [mutation-testing.md](../research/mutation-testing.md).

## Відомі обмеження

- Події йдуть по одній через `next_event`. Хто не читає подій, той не приймає вхідних з'єднань; на етапі 1 події читає один цикл вузла.
- `PeerGone` залежить від транспорту. mDNS повідомляє його, коли співрозмовник зняв анонс; вузол, що зник без цього, лишається «знайденим», доки не мине TTL запису.
