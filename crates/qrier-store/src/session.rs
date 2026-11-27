//! Сесії, пул pre-key, ідентичність, контакти, доставка і надсилання.
//!
//! Стан ratchet і пул читаються, змінюються й записуються всередині однієї транзакції, а шифрування
//! виконує замикання викликача. Копії стану поза транзакцією немає, тому застарілий пул чи сесія не
//! можуть перезаписати новіші, а той самий ключ повідомлення не використається двічі (ADR-0031).
//! Помилка замикання скасовує все, зокрема крок ratchet.

use core::fmt;

use qrier_bundle::{AckProof, Bundle};
use qrier_crypto::{
    FirstMessage, IdentityKeys, IdentityPublic, NodeId, PreKeyBundle, PreKeyKind, PreKeyPool,
    Session, SessionConfig, TagKey,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use zeroize::Zeroizing;

use crate::accept::{queue_own_in, remember_seen};
use crate::store::{Resolved, to_i64};
use crate::{Store, StoreError, ack, failpoint, history, inbox};

// Стовпець `identity.seed` у схемі має ту саму довжину.
const _: () = assert!(IdentityKeys::SEED_LEN == 128);

/// Ключі тегів однієї сесії: фільтр адресата бере `recv_tag_key`, а розкриття контакту обидва.
pub struct SessionTags {
    /// Співрозмовник.
    pub peer: NodeId,
    /// Ключ тегів напрямку до співрозмовника.
    pub send_tag_key: TagKey,
    /// Ключ тегів напрямку до цього вузла.
    pub recv_tag_key: TagKey,
    /// Час останнього запису стану сесії.
    pub updated_at: u64,
}

/// Власний ACK, який створює доставка.
pub struct OwnAck {
    /// Доказ: має відповідати `ack_commit` доставленого bundle.
    pub proof: AckProof,
    /// Bundle підтвердження в напрямку відправника.
    pub bundle: Bundle,
    /// Скільки копій він має.
    pub copies: u8,
}

/// Що записати про розшифроване повідомлення. Розбір тексту належить викликачу.
pub struct Delivered {
    /// Значення лічильника з повідомлення, від 1 до [`crate::MAX_LAMPORT`].
    pub lamport: u64,
    /// Час із повідомлення.
    pub sent_at: u64,
    /// Тіло для `inbox`.
    pub body: Zeroizing<Vec<u8>>,
    /// ACK. `None`, якщо доказу немає: bundle усе одно видаляється.
    pub ack: Option<OwnAck>,
}

impl fmt::Debug for Delivered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Delivered")
            .field("lamport", &self.lamport)
            .finish_non_exhaustive()
    }
}

/// Результат доставки.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// Сесія.
    pub sid: i64,
    /// Співрозмовник.
    pub peer: NodeId,
    /// Запис у `inbox`.
    pub mid: i64,
    /// Вид використаного pre-key, якщо сесію створено цією доставкою.
    pub new_session: Option<PreKeyKind>,
    /// Те саме повідомлення вже є в `inbox` (той самий відправник, лічильник і текст): відправник надіслав його
    /// заново в новій сесії після оновлення картки, і дійшли обидва листи (ADR-0104). Другий запис не
    /// створюється, `mid` — наявного, а ACK і `seen` записуються, як завжди.
    pub duplicate: bool,
}

/// Власний bundle, який створило шифрування.
#[derive(Debug)]
pub struct Outgoing {
    /// Сам bundle.
    pub bundle: Bundle,
    /// Скільки копій він має.
    pub copies: u8,
}

/// Рядок `outbox` для повторного надсилання: номер запису, співрозмовник, лічильник, час, текст.
type OutboxRow = (i64, Vec<u8>, i64, i64, Vec<u8>);

/// Результат надсилання.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent {
    /// Значення лічильника повідомлення.
    pub lamport: u64,
    /// `bundle_id`.
    pub bundle_id: [u8; 32],
}

fn load_session(conn: &Connection, sid: i64) -> Result<Session, StoreError> {
    let state: Option<Vec<u8>> = conn
        .query_row("SELECT state FROM sessions WHERE sid = ?1", [sid], |row| {
            row.get(0)
        })
        .optional()?;
    let state = Zeroizing::new(state.ok_or(StoreError::InvalidArgument("sid"))?);
    Session::from_bytes(&state).map_err(|_| StoreError::Corrupt)
}

fn find_session(
    conn: &Connection,
    init_id: &[u8; 32],
) -> Result<Option<(i64, Session)>, StoreError> {
    let row: Option<(i64, Vec<u8>)> = conn
        .query_row(
            "SELECT sid, state FROM sessions WHERE init_id = ?1",
            [&init_id[..]],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    row.map(|(sid, state)| {
        let state = Zeroizing::new(state);
        Session::from_bytes(&state)
            .map(|session| (sid, session))
            .map_err(|_| StoreError::Corrupt)
    })
    .transpose()
}

fn save_session(
    conn: &Connection,
    sid: i64,
    session: &Session,
    now: i64,
) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE sessions SET state = ?1, updated_at = ?2 WHERE sid = ?3",
        params![&session.to_bytes()[..], now, sid],
    )?;
    Ok(())
}

fn insert_session(conn: &Connection, session: &Session, now: i64) -> Result<i64, StoreError> {
    Ok(conn.query_row(
        "INSERT INTO sessions (init_id, peer, state, updated_at) \
         VALUES (?1, ?2, ?3, ?4) RETURNING sid",
        params![
            &session.init_id()[..],
            &session.peer().as_bytes()[..],
            &session.to_bytes()[..],
            now
        ],
        |row| row.get(0),
    )?)
}

pub(crate) fn load_pool(conn: &Connection) -> Result<Option<PreKeyPool>, StoreError> {
    let state: Option<Vec<u8>> = conn
        .query_row("SELECT state FROM prekey_pool WHERE id = 1", [], |row| {
            row.get(0)
        })
        .optional()?;
    state
        .map(|state| {
            let state = Zeroizing::new(state);
            PreKeyPool::from_bytes(&state).map_err(|_| StoreError::Corrupt)
        })
        .transpose()
}

pub(crate) fn save_pool(conn: &Connection, pool: &PreKeyPool) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO prekey_pool (id, state) VALUES (1, ?1) \
         ON CONFLICT (id) DO UPDATE SET state = excluded.state",
        [&pool.to_bytes()[..]],
    )?;
    Ok(())
}

fn load_identity(conn: &Connection) -> Result<Option<IdentityKeys>, StoreError> {
    let seed: Option<Vec<u8>> = conn
        .query_row("SELECT seed FROM identity WHERE id = 1", [], |row| {
            row.get(0)
        })
        .optional()?;
    seed.map(|seed| {
        let seed = Zeroizing::new(seed);
        let seed: &[u8; IdentityKeys::SEED_LEN] = seed
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Corrupt)?;
        Ok(IdentityKeys::from_seed(seed))
    })
    .transpose()
}

/// Ідентичність із картки контакта. Вона лежить на початку формату картки; підпис перевірено під
/// час додавання контакта.
fn contact_identity(conn: &Connection, node: &NodeId) -> Option<IdentityPublic> {
    let card: Vec<u8> = conn
        .query_row(
            "SELECT card FROM contacts WHERE node_id = ?1",
            [&node.as_bytes()[..]],
            |row| row.get(0),
        )
        .optional()
        .ok()??;
    IdentityPublic::from_bytes(card.get(..IdentityPublic::LEN)?).ok()
}

/// Спільний кінець доставки: `inbox`, ACK, видалення bundle, `seen`.
fn finish(
    conn: &Connection,
    limits: &Resolved,
    bundle: &Bundle,
    peer: &NodeId,
    delivered: &Delivered,
    now: i64,
) -> Result<(i64, bool), StoreError> {
    // Повтор того самого повідомлення в новій сесії (ADR-0104): лічильник розмови спільний для сесій пари, тож той
    // самий відправник, лічильник і текст — це те саме повідомлення.
    let duplicate: Option<i64> = conn
        .query_row(
            "SELECT mid FROM inbox WHERE peer = ?1 AND lamport = ?2 AND body = ?3 LIMIT 1",
            params![
                &peer.as_bytes()[..],
                to_i64(delivered.lamport, "lamport")?,
                &delivered.body[..]
            ],
            |row| row.get(0),
        )
        .optional()?;
    let mid = match duplicate {
        Some(mid) => mid,
        None => {
            // Від незнайомого — лише в межах запитів; інакше вся транзакція відкочується (ADR-0085).
            crate::requests::admit(conn, peer, delivered.body.len())?;
            inbox::insert(
                conn,
                peer,
                delivered.lamport,
                delivered.sent_at,
                &delivered.body,
                now,
            )?
        }
    };
    failpoint::hit("deliver:after_inbox");
    if let Some(own) = &delivered.ack {
        if !own.proof.matches(bundle) {
            return Err(StoreError::InvalidArgument("ack"));
        }
        // Видаляє і цей bundle, і всі варіанти зі спільним зобов'язанням (ADR-0021).
        ack::apply_in(conn, limits, &own.proof, now)?;
        queue_own_in(conn, limits, &own.bundle, own.copies, now)?;
        failpoint::hit("deliver:after_ack");
    }
    conn.execute("DELETE FROM bundles WHERE id = ?1", [&bundle.id()[..]])?;
    remember_seen(conn, limits, bundle, now)?;
    Ok((mid, duplicate.is_some()))
}

impl Store {
    /// Сесія за `init_id` разом із її номером.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn session_by_init_id(
        &self,
        init_id: &[u8; 32],
    ) -> Result<Option<(i64, Session)>, StoreError> {
        find_session(&self.conn, init_id)
    }

    /// Усі сесії із цим співрозмовником. За одночасного початку їх дві, а вибір належить вищому
    /// рівню (ADR-0007).
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn sessions_with(&self, peer: &NodeId) -> Result<Vec<(i64, Session)>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT sid, state FROM sessions WHERE peer = ?1 ORDER BY sid")?;
        let mut rows = statement.query([&peer.as_bytes()[..]])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let state = Zeroizing::new(row.get::<_, Vec<u8>>(1)?);
            out.push((
                row.get(0)?,
                Session::from_bytes(&state).map_err(|_| StoreError::Corrupt)?,
            ));
        }
        Ok(out)
    }

    /// Ключі тегів усіх сесій від останнього руху до найдавнішого, щонайбільше `limit`, для фільтра
    /// адресата і розкриття контакту. Сесія, а не контакт: за одночасного початку співрозмовник
    /// має дві (ADR-0007). Кожен рядок розбирає весь стан сесії, а порядок сортує таблицю, бо
    /// індексу за `updated_at` немає.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn recv_tag_keys(&self, limit: u32) -> Result<Vec<SessionTags>, StoreError> {
        tag_keys(
            &self.conn,
            "SELECT state, updated_at FROM sessions ORDER BY updated_at DESC, sid DESC LIMIT ?1",
            limit,
        )
    }

    /// Ключі тегів сесій для синхронізації: те саме, що [`Self::recv_tag_keys`], але лише сесії контактів —
    /// з карткою або прийнятих запитів (рішення власника 2026-11-13, ADR-0085). Сесія відкритого запиту (і
    /// будь-яка інша сесія з вузлом, що не є контактом) не дає тегів ні фільтру `Hello`, ні розкриттю, тож
    /// незнайомий не стає контактом у зустрічі: ні `Contacts` і `Prophet`, ні останньої копії, ні
    /// ACK-статистики. Межа `limit` рахує лише сесії, що лишилися.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn sync_tag_keys(&self, limit: u32) -> Result<Vec<SessionTags>, StoreError> {
        tag_keys(
            &self.conn,
            "SELECT state, updated_at FROM sessions \
             WHERE EXISTS (SELECT 1 FROM contacts WHERE contacts.node_id = sessions.peer) \
             OR EXISTS (SELECT 1 FROM accepted WHERE accepted.node_id = sessions.peer) \
             ORDER BY updated_at DESC, sid DESC LIMIT ?1",
            limit,
        )
    }

    /// Зберігає нову сесію ініціатора. Ключів повідомлень вона ще не використала, тому падіння між
    /// цим викликом і першим [`Self::send`] нічим не загрожує.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`] за `now` поза межами `i64`, [`StoreError::Sql`],
    /// [`StoreError::Full`].
    pub fn create_session(&mut self, session: &Session, now: u64) -> Result<i64, StoreError> {
        insert_session(&self.conn, session, to_i64(now, "now")?)
    }

    /// Пул pre-key, якщо він уже є. Це копія для читання публічних частин: змінювати пул треба
    /// через [`Self::update_prekeys`].
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn prekey_pool(&self) -> Result<Option<PreKeyPool>, StoreError> {
        load_pool(&self.conn)
    }

    /// Записує перший пул.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`], якщо пул уже є: заміна знищила б ключі непомітно.
    pub fn set_prekey_pool(&mut self, pool: &PreKeyPool) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if load_pool(&tx)?.is_some() {
            return Err(StoreError::InvalidArgument("prekey_pool"));
        }
        save_pool(&tx, pool)?;
        Ok(tx.commit()?)
    }

    /// Змінює пул в одній транзакції, наприклад додає одноразові ключі. Помилка замикання нічого
    /// не змінює.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`], якщо пулу немає; помилка замикання; [`StoreError::Sql`],
    /// [`StoreError::Full`].
    pub fn update_prekeys<T, E: From<StoreError>>(
        &mut self,
        update: impl FnOnce(&mut PreKeyPool) -> Result<T, E>,
    ) -> Result<T, E> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        let mut pool = load_pool(&tx)?.ok_or(StoreError::InvalidArgument("prekey_pool"))?;
        let value = update(&mut pool)?;
        save_pool(&tx, &pool)?;
        failpoint::hit("prekey:before_commit");
        tx.commit().map_err(StoreError::from)?;
        failpoint::hit("prekey:after_commit");
        Ok(value)
    }

    /// Ідентичність вузла, якщо вона вже є.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn identity(&self) -> Result<Option<IdentityKeys>, StoreError> {
        load_identity(&self.conn)
    }

    /// Записує ідентичність вузла.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`], якщо вона вже є: заміна знищила б ідентичність непомітно.
    pub fn set_identity(&mut self, keys: &IdentityKeys) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if load_identity(&tx)?.is_some() {
            return Err(StoreError::InvalidArgument("identity"));
        }
        tx.execute(
            "INSERT INTO identity (id, seed) VALUES (1, ?1)",
            [&keys.to_seed()[..]],
        )?;
        Ok(tx.commit()?)
    }

    /// Додає контакта або оновлює його картку. Підпис і термін дії перевіряються тут, тому надалі
    /// `contacts` містить лише перевірені картки. Відкритий запит цього вузла тією самою транзакцією стає
    /// звичайним контактом з історією, а відхилення знімається (ADR-0085).
    ///
    /// # Помилки
    ///
    /// [`StoreError::Crypto`] за недійсної картки, [`StoreError::InvalidArgument`] за `now` поза
    /// межами `i64`, [`StoreError::Sql`].
    pub fn add_contact(&mut self, card: &PreKeyBundle, now: u64) -> Result<(), StoreError> {
        let added_at = to_i64(now, "now")?;
        card.clone().verify(now)?;
        let node = card.node_id();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO contacts (node_id, card, added_at) VALUES (?1, ?2, ?3) \
             ON CONFLICT (node_id) DO UPDATE SET card = excluded.card",
            params![&node.as_bytes()[..], card.to_bytes(), added_at],
        )?;
        failpoint::hit("contact:after_card");
        crate::requests::on_card_added(&tx, &node)?;
        tx.commit()?;
        Ok(())
    }

    /// Картки всіх контактів.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn contacts(&self) -> Result<Vec<PreKeyBundle>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT card FROM contacts ORDER BY node_id")?;
        let mut rows = statement.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let card: Vec<u8> = row.get(0)?;
            out.push(PreKeyBundle::from_bytes(&card).map_err(|_| StoreError::Corrupt)?);
        }
        Ok(out)
    }

    /// Доставляє повідомлення наявної сесії. Стан ratchet, `inbox`, ACK, видалення bundle і `seen`
    /// становлять одну транзакцію. Bundle може бути відсутнім у сховищі, якщо кур'єр віддав його
    /// одразу адресату: `seen` тоді все одно записується.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Crypto`] за невдалого розшифрування, зокрема `Replay`; помилка замикання;
    /// [`StoreError::InvalidArgument`] за `sid` без сесії, значень поза межами або доказу, що не
    /// відповідає bundle; [`StoreError::Full`]. В усіх випадках нічого не змінюється.
    pub fn deliver<E: From<StoreError>>(
        &mut self,
        bundle: &Bundle,
        sid: i64,
        now: u64,
        open: impl FnOnce(&Session, &[u8]) -> Result<Delivered, E>,
    ) -> Result<Delivery, E> {
        let limits = self.limits;
        let at = to_i64(now, "now")?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        let mut session = load_session(&tx, sid)?;
        let plaintext = session
            .decrypt(bundle.payload(), &bundle.aad(), now)
            .map_err(StoreError::from)?;
        let delivered = open(&session, &plaintext)?;
        save_session(&tx, sid, &session, at)?;
        failpoint::hit("deliver:after_session");
        let peer = session.peer();
        let (mid, duplicate) = finish(&tx, &limits, bundle, &peer, &delivered, at)?;
        failpoint::hit("deliver:before_commit");
        tx.commit().map_err(StoreError::from)?;
        failpoint::hit("deliver:after_commit");
        Ok(Delivery {
            sid,
            peer,
            mid,
            new_session: None,
            duplicate,
        })
    }

    /// Доставляє повідомлення з `Initiation`. **Спершу пошук сесії за `init_id`** (ADR-0007):
    /// повторний `Initiation` іде до наявної сесії й пула не торкається. Інакше сесія, пул, `inbox`,
    /// ACK і видалення bundle становлять одну транзакцію, а пул читається всередині неї. Тому
    /// другий `FirstMessage` на той самий одноразовий ключ бачить його вже витраченим.
    ///
    /// # Помилки
    ///
    /// Як [`Self::deliver`]; [`StoreError::InvalidArgument`], якщо немає ідентичності чи пула;
    /// [`StoreError::Crypto`] із `PreKeyUnknown` для вже витраченого ключа.
    pub fn deliver_first<E: From<StoreError>>(
        &mut self,
        bundle: &Bundle,
        first: &FirstMessage,
        config: SessionConfig,
        now: u64,
        open: impl FnOnce(&Session, &[u8]) -> Result<Delivered, E>,
    ) -> Result<Delivery, E> {
        let limits = self.limits;
        let at = to_i64(now, "now")?;
        let aad = bundle.aad();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        let (sid, peer, delivered, new_session) = match find_session(&tx, first.init_id())? {
            Some((sid, mut session)) => {
                let plaintext = session
                    .decrypt(first.ratchet_wire(), &aad, now)
                    .map_err(StoreError::from)?;
                let delivered = open(&session, &plaintext)?;
                save_session(&tx, sid, &session, at)?;
                failpoint::hit("deliver:after_session");
                (sid, session.peer(), delivered, None)
            }
            None => {
                let identity =
                    load_identity(&tx)?.ok_or(StoreError::InvalidArgument("identity"))?;
                let mut pool = load_pool(&tx)?.ok_or(StoreError::InvalidArgument("prekey_pool"))?;
                let responded = Session::respond(
                    &identity,
                    &mut pool,
                    first,
                    |node| contact_identity(&tx, node),
                    &aad,
                    config,
                    now,
                )
                .map_err(StoreError::from)?;
                let delivered = open(&responded.session, &responded.plaintext)?;
                let sid = insert_session(&tx, &responded.session, at)?;
                failpoint::hit("deliver:after_session");
                save_pool(&tx, &pool)?;
                failpoint::hit("deliver:after_pool");
                (
                    sid,
                    responded.session.peer(),
                    delivered,
                    Some(responded.prekey_kind),
                )
            }
        };
        let (mid, duplicate) = finish(&tx, &limits, bundle, &peer, &delivered, at)?;
        failpoint::hit("deliver:before_commit");
        tx.commit().map_err(StoreError::from)?;
        failpoint::hit("deliver:after_commit");
        Ok(Delivery {
            sid,
            peer,
            mid,
            new_session,
            duplicate,
        })
    }

    /// Надсилає повідомлення однією транзакцією зі станом сесії: без цього після падіння той самий
    /// ключ повідомлення використався б удруге. Замикання отримує сесію та наступне значення
    /// лічильника й повертає готовий bundle.
    ///
    /// # Помилки
    ///
    /// Помилка замикання; [`StoreError::InvalidArgument`] за `sid` без сесії, значень поза межами
    /// або вже відомого bundle; [`StoreError::Full`]. В усіх випадках стан сесії не просувається.
    pub fn send<E: From<StoreError>>(
        &mut self,
        sid: i64,
        now: u64,
        seal: impl FnOnce(&mut Session, u64) -> Result<Outgoing, E>,
    ) -> Result<Sent, E> {
        self.send_in(sid, now, None, seal)
    }

    /// Те саме, що [`Self::send`], і в тій самій транзакції записує `body` в історію власних повідомлень
    /// (ADR-0071). Після падіння або є і надіслане, і запис історії, або нічого.
    ///
    /// # Помилки
    ///
    /// Як [`Self::send`].
    pub fn send_recorded<E: From<StoreError>>(
        &mut self,
        sid: i64,
        now: u64,
        body: &[u8],
        seal: impl FnOnce(&mut Session, u64) -> Result<Outgoing, E>,
    ) -> Result<Sent, E> {
        self.send_in(sid, now, Some(body), seal)
    }

    /// Надсилає заново ще не доставлений запис історії з `bundle_id` у сесії `sid` (знахідка №25, ADR-0104):
    /// замикання отримує сесію, значення лічильника, час і текст запису — ті самі, що й першого разу, тож
    /// адресат, якому дійдуть обидва листи, побачить повідомлення один раз ([`Delivery::duplicate`]). Запис історії
    /// отримує новий `bundle_id`, а попередній лягає в `outbox_resent`: ACK будь-якого з них позначає запис
    /// доставленим. Лічильник розмови не змінюється. Стан сесії, bundle й історія — одна транзакція.
    ///
    /// # Помилки
    ///
    /// Помилка замикання; [`StoreError::InvalidArgument`] за `sid` без сесії, запису без недоставленого
    /// `bundle_id`, сесії з іншим співрозмовником або вже відомого bundle; [`StoreError::Full`].
    pub fn resend_recorded<E: From<StoreError>>(
        &mut self,
        sid: i64,
        bundle_id: &[u8; 32],
        now: u64,
        seal: impl FnOnce(&mut Session, u64, u64, &[u8]) -> Result<Outgoing, E>,
    ) -> Result<Sent, E> {
        let limits = self.limits;
        let at = to_i64(now, "now")?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        let row: Option<OutboxRow> = tx
            .query_row(
                "SELECT oid, peer, lamport, sent_at, body FROM outbox \
                 WHERE bundle_id = ?1 AND delivered_at IS NULL",
                [&bundle_id[..]],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(StoreError::from)?;
        let (oid, peer, lamport, sent_at, body) =
            row.ok_or(StoreError::InvalidArgument("outbox"))?;
        let body = Zeroizing::new(body);
        let mut session = load_session(&tx, sid)?;
        if session.peer().as_bytes()[..] != peer[..] {
            return Err(StoreError::InvalidArgument("sid").into());
        }
        session.expire_skipped(now);
        let lamport = u64::try_from(lamport).map_err(|_| StoreError::Corrupt)?;
        let sent_at = u64::try_from(sent_at).map_err(|_| StoreError::Corrupt)?;
        let outgoing = seal(&mut session, lamport, sent_at, &body)?;
        save_session(&tx, sid, &session, at)?;
        if !queue_own_in(&tx, &limits, &outgoing.bundle, outgoing.copies, at)? {
            return Err(StoreError::InvalidArgument("bundle").into());
        }
        tx.execute(
            "UPDATE outbox SET bundle_id = ?1, sid = ?2 WHERE oid = ?3",
            params![&outgoing.bundle.id()[..], sid, oid],
        )
        .map_err(StoreError::from)?;
        tx.execute(
            "INSERT INTO outbox_resent (bundle_id, oid) VALUES (?1, ?2) ON CONFLICT (bundle_id) DO NOTHING",
            params![&bundle_id[..], oid],
        )
        .map_err(StoreError::from)?;
        tx.commit().map_err(StoreError::from)?;
        Ok(Sent {
            lamport,
            bundle_id: *outgoing.bundle.id(),
        })
    }

    /// Коли стан сесії `sid` записано востаннє (секунди Unix); `None` — такої немає.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn session_updated_at(&self, sid: i64) -> Result<Option<u64>, StoreError> {
        self.conn
            .query_row(
                "SELECT updated_at FROM sessions WHERE sid = ?1",
                [sid],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .map(|at| u64::try_from(at).map_err(|_| StoreError::Corrupt))
            .transpose()
    }

    /// Видаляє сесію `sid`: `qrier-core` знімає так сесію, що лишилась без відповіді на витраченій картці
    /// (ADR-0104). `false`, якщо такої немає.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn delete_session(&mut self, sid: i64) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .execute("DELETE FROM sessions WHERE sid = ?1", [sid])?
            == 1)
    }

    /// Видаляє контакт (рішення власника 2026-11-26, ADR-0105): картку, сесії, історію в обидва боки, позначки,
    /// мітку, відбиток, оцінку PRoPHET, статистику передач, прийняття запиту, власні ще не доставлені bundle до
    /// нього і власні картки, які погасили його сесії. Лишається `seen` (і `acked`): bundle, що вже приходили,
    /// не повернуться ні повідомленням, ні запитом. Відхиленим не стає: якщо він колись напише за новою карткою,
    /// це буде звичайний запит від незнайомого. `false`, якщо такого контакта (з карткою чи прийнятого) немає.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`].
    pub fn delete_contact(&mut self, peer: &NodeId) -> Result<bool, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let key = &peer.as_bytes()[..];
        let card = tx.execute("DELETE FROM contacts WHERE node_id = ?1", [key])?;
        let accepted = tx.execute("DELETE FROM accepted WHERE node_id = ?1", [key])?;
        if card + accepted == 0 {
            return Ok(false);
        }
        // Власні bundle до нього: ще не доставлені записи історії й попередні bundle повторно надісланих.
        tx.execute(
            "DELETE FROM bundles WHERE origin = 1 AND id IN \
             (SELECT bundle_id FROM outbox WHERE peer = ?1 AND delivered_at IS NULL \
              UNION SELECT r.bundle_id FROM outbox_resent r JOIN outbox o ON o.oid = r.oid \
              WHERE o.peer = ?1 AND o.delivered_at IS NULL)",
            [key],
        )?;
        tx.execute("DELETE FROM outbox WHERE peer = ?1", [key])?;
        tx.execute(
            "DELETE FROM own_cards WHERE sid IN (SELECT sid FROM sessions WHERE peer = ?1)",
            [key],
        )?;
        tx.execute("DELETE FROM sessions WHERE peer = ?1", [key])?;
        tx.execute("DELETE FROM inbox WHERE peer = ?1", [key])?;
        tx.execute("DELETE FROM inbox_gaps WHERE peer = ?1", [key])?;
        tx.execute("DELETE FROM conversations WHERE peer = ?1", [key])?;
        tx.execute("DELETE FROM contact_marks WHERE node_id = ?1", [key])?;
        tx.execute("DELETE FROM contact_labels WHERE node_id = ?1", [key])?;
        tx.execute("DELETE FROM fingerprints WHERE node_id = ?1", [key])?;
        tx.execute("DELETE FROM prophet WHERE contact_node_id = ?1", [key])?;
        tx.execute("DELETE FROM handoffs WHERE contact_node_id = ?1", [key])?;
        tx.execute(
            "DELETE FROM contact_stats WHERE contact_node_id = ?1",
            [key],
        )?;
        tx.commit()?;
        Ok(true)
    }

    fn send_in<E: From<StoreError>>(
        &mut self,
        sid: i64,
        now: u64,
        record: Option<&[u8]>,
        seal: impl FnOnce(&mut Session, u64) -> Result<Outgoing, E>,
    ) -> Result<Sent, E> {
        let limits = self.limits;
        let at = to_i64(now, "now")?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        let mut session = load_session(&tx, sid)?;
        session.expire_skipped(now);
        let peer = session.peer();
        let lamport = inbox::next_lamport(&tx, &peer)?;
        let outgoing = seal(&mut session, lamport)?;
        save_session(&tx, sid, &session, at)?;
        failpoint::hit("send:after_session");
        if !queue_own_in(&tx, &limits, &outgoing.bundle, outgoing.copies, at)? {
            return Err(StoreError::InvalidArgument("bundle").into());
        }
        inbox::note_sent(&tx, &peer, lamport)?;
        if let Some(body) = record {
            history::record_in(
                &tx,
                &limits,
                &peer,
                sid,
                outgoing.bundle.id(),
                lamport,
                at,
                body,
            )?;
        }
        failpoint::hit("send:before_commit");
        tx.commit().map_err(StoreError::from)?;
        failpoint::hit("send:after_commit");
        Ok(Sent {
            lamport,
            bundle_id: *outgoing.bundle.id(),
        })
    }
}

/// Прибирає прострочені ключі пропущених повідомлень у сесіях без руху: решта сесій робить це на
/// кожному записі. Витрачає не більше `budget` кроків.
pub(crate) fn expire_idle(conn: &Connection, now: u64, budget: i64) -> Result<(), StoreError> {
    let at = to_i64(now, "now")?;
    let mut statement = conn.prepare(
        "SELECT sid FROM sessions WHERE updated_at <= ?1 ORDER BY updated_at, sid LIMIT ?2",
    )?;
    let sids: Vec<i64> = statement
        .query_map(params![idle_cutoff(at)?, budget], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    for sid in sids {
        let mut session = load_session(conn, sid)?;
        session.expire_skipped(now);
        save_session(conn, sid, &session, at)?;
    }
    Ok(())
}

/// Сесія без запису від цієї межі може мати прострочені ключі.
pub(crate) fn idle_cutoff(now: i64) -> Result<i64, StoreError> {
    Ok(now.saturating_sub(to_i64(
        qrier_crypto::ratchet::SKIPPED_KEY_TTL_SECONDS,
        "ttl",
    )?))
}

fn tag_keys(conn: &Connection, sql: &str, limit: u32) -> Result<Vec<SessionTags>, StoreError> {
    let mut statement = conn.prepare(sql)?;
    let mut rows = statement.query([limit])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let state = Zeroizing::new(row.get::<_, Vec<u8>>(0)?);
        let session = Session::from_bytes(&state).map_err(|_| StoreError::Corrupt)?;
        out.push(SessionTags {
            peer: session.peer(),
            send_tag_key: TagKey::from_bytes(session.send_tag_key().as_bytes()),
            recv_tag_key: TagKey::from_bytes(session.recv_tag_key().as_bytes()),
            updated_at: u64::try_from(row.get::<_, i64>(1)?).map_err(|_| StoreError::Corrupt)?,
        });
    }
    Ok(out)
}
