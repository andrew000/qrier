//! Видані власні одноразові картки (ADR-0102, схема v7).
//!
//! Сховище пам'ятає про кожну картку лише номер, id її одноразового pre-key, строк і — після першого
//! повідомлення за нею — хто написав. Ключ першого контакту картки виводить вузол із номера й секрету карток,
//! що живе поза сховищем (`docs/plan-core.md`, вимога 18).
//!
//! - Номер ніколи не повторюється (лічильник `profile_meta.next_card`).
//! - Непогашених карток (ніхто ще не написав) не більше межі вузла: понад неї найдавніша витісняється разом зі
//!   своїм одноразовим pre-key. Той, хто її відсканував, першим написати вже не зможе.
//! - Погашена картка (`peer` є) тримається, доки за тегами сесії, яку створило її перше повідомлення, не прийде
//!   повідомлення, і ще вікно впізнавання після нього ([`Store::retire_card_of_session`]), або доки не мине строк
//!   ([`Store::sweep_cards`]): до першої відповіді відправник шле за тегами першого контакту, і ці листи можуть
//!   прийти пізніше за перший лист за тегами сесії. Сесія, а не відправник: за одночасного початку (ADR-0007)
//!   сесій дві, і перехід в одній нічого не каже про другу.

use qrier_crypto::{NodeId, PreKeyId, PreKeyPool, PreKeyPublic};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::session::{load_pool, save_pool};
use crate::store::to_i64;
use crate::{Store, StoreError};

/// Видана власна картка.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnCard {
    /// Номер картки: з нього вузол виводить її ключ першого контакту.
    pub index: u64,
    /// Id одноразового pre-key картки.
    pub prekey: PreKeyId,
    /// Строк дії картки (секунди Unix).
    pub expires_at: u64,
    /// Хто вже написав за карткою; `None` — непогашена.
    pub peer: Option<NodeId>,
    /// Сесія, яку створило перше повідомлення за карткою; `None` — непогашена.
    pub session: Option<i64>,
}

/// Рядок `own_cards`: номер, id pre-key, строк, хто написав, його сесія.
type Row = (i64, Vec<u8>, i64, Option<Vec<u8>>, Option<i64>);

fn index_of(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Corrupt)
}

fn prekey_of(bytes: &[u8]) -> Result<PreKeyId, StoreError> {
    let bytes: [u8; PreKeyId::LEN] = bytes.try_into().map_err(|_| StoreError::Corrupt)?;
    Ok(PreKeyId::from_bytes(bytes))
}

impl Store {
    /// Видає нову картку в одній транзакції: бере наступний номер, створює pre-key замиканням `prekey` (воно
    /// отримує пул і повертає публічну частину — одноразову чи запасну, коли одноразових забагато) і, якщо
    /// непогашених тепер більше за `max_open`, витісняє найдавніші разом з їхніми одноразовими pre-key.
    /// Повертає номер картки й pre-key.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`], якщо пулу немає, `max_open` нульовий чи час поза межами `i64`;
    /// помилка замикання; [`StoreError::Sql`], [`StoreError::Full`].
    pub fn issue_card(
        &mut self,
        now: u64,
        expires_at: u64,
        max_open: usize,
        prekey: impl FnOnce(&mut PreKeyPool) -> Result<PreKeyPublic, StoreError>,
    ) -> Result<(u64, PreKeyPublic), StoreError> {
        if max_open == 0 {
            return Err(StoreError::InvalidArgument("max_open"));
        }
        let (created_at, until) = (to_i64(now, "now")?, to_i64(expires_at, "expires_at")?);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Рядок `profile_meta` пише кожне відкриття сховища, тож він є.
        let next: i64 = tx
            .query_row(
                "SELECT next_card FROM profile_meta WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(StoreError::Corrupt)?;
        tx.execute(
            "UPDATE profile_meta SET next_card = ?1 WHERE id = 1",
            [next.checked_add(1).ok_or(StoreError::Corrupt)?],
        )?;
        let mut pool = load_pool(&tx)?.ok_or(StoreError::InvalidArgument("prekey_pool"))?;
        let public = prekey(&mut pool)?;
        tx.execute(
            "INSERT INTO own_cards (idx, prekey_id, created_at, expires_at, peer) VALUES (?1, ?2, ?3, ?4, NULL)",
            params![next, &public.id().as_bytes()[..], created_at, until],
        )?;
        let open: Vec<(i64, Vec<u8>)> = {
            let mut statement =
                tx.prepare("SELECT idx, prekey_id FROM own_cards WHERE peer IS NULL ORDER BY idx")?;
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<_, _>>()?
        };
        let excess = open.len().saturating_sub(max_open);
        for (idx, prekey_id) in &open[..excess] {
            pool.discard_one_time(prekey_of(prekey_id)?);
            tx.execute("DELETE FROM own_cards WHERE idx = ?1", [idx])?;
        }
        save_pool(&tx, &pool)?;
        tx.commit()?;
        Ok((index_of(next)?, public))
    }

    /// Картки, що ще діють (`expires_at > now`): за ними вузол упізнає перші повідомлення. Від найдавнішої.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn open_cards(&self, now: u64) -> Result<Vec<OwnCard>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT idx, prekey_id, expires_at, peer, sid FROM own_cards WHERE expires_at > ?1 ORDER BY idx",
        )?;
        let rows: Vec<Row> = statement
            .query_map([to_i64(now, "now")?], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?
            .collect::<Result<_, _>>()?;
        rows.into_iter()
            .map(|(idx, prekey, expires_at, peer, session)| {
                Ok(OwnCard {
                    index: index_of(idx)?,
                    prekey: prekey_of(&prekey)?,
                    expires_at: index_of(expires_at)?,
                    peer: peer
                        .map(|bytes| {
                            <[u8; 32]>::try_from(bytes.as_slice())
                                .map(NodeId::from_bytes)
                                .map_err(|_| StoreError::Corrupt)
                        })
                        .transpose()?,
                    session,
                })
            })
            .collect()
    }

    /// Позначає картку погашеною: за нею написав `peer`, і його перше повідомлення створило сесію `sid`. Уже
    /// погашену не чіпає.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::InvalidArgument`] за номера поза межами `i64`.
    pub fn bind_card(&mut self, index: u64, peer: &NodeId, sid: i64) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE own_cards SET peer = ?2, sid = ?3 WHERE idx = ?1 AND peer IS NULL",
            params![to_i64(index, "index")?, &peer.as_bytes()[..], sid],
        )?;
        Ok(())
    }

    /// Знімає картку, що створила сесію `sid`: за тегами цієї сесії вже прийшло повідомлення, тобто відправник
    /// отримав відповідь і нових листів за ключем першого контакту картки не писатиме. Але написані раніше ще
    /// можуть бути в дорозі: доставка в DTN не впорядкована. Тому картку не видаляють, а скорочують їй строк до
    /// `until` (якщо він раніший), і далі її прибирає [`Store::sweep_cards`]. Інші картки того самого відправника
    /// не чіпає: за одночасного початку (ADR-0007) в іншій сесії він може ще чекати відповіді. Повертає, скільки
    /// карток зачеплено.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::InvalidArgument`] за `until` поза межами `i64`.
    pub fn retire_card_of_session(&mut self, sid: i64, until: u64) -> Result<usize, StoreError> {
        Ok(self.conn.execute(
            "UPDATE own_cards SET expires_at = min(expires_at, ?2) WHERE sid = ?1",
            params![sid, to_i64(until, "until")?],
        )?)
    }

    /// Відзначає спробу написати за вже погашеною карткою `index` (знахідка №25, ADR-0102 ревізія 2): перше
    /// повідомлення за її ключем першого контакту прийшло з іншої сесії, а одноразовий pre-key вже витрачено.
    /// `true` лише першого разу для цієї картки: сповіщення одне на картку, скільки б таких листів не прийшло.
    /// Непогашену картку не чіпає.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::InvalidArgument`] за номера поза межами `i64`.
    pub fn note_card_reuse(&mut self, index: u64) -> Result<bool, StoreError> {
        Ok(self.conn.execute(
            "UPDATE own_cards SET reuse_noticed = 1 \
             WHERE idx = ?1 AND peer IS NOT NULL AND reuse_noticed = 0",
            [to_i64(index, "index")?],
        )? == 1)
    }

    /// Прибирає картки, строк яких минув (`expires_at <= now`), разом з одноразовими pre-key непогашених.
    /// Повертає, скільки прибрано.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn sweep_cards(&mut self, now: u64) -> Result<usize, StoreError> {
        let at = to_i64(now, "now")?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let unbound: Vec<Vec<u8>> = {
            let mut statement = tx.prepare(
                "SELECT prekey_id FROM own_cards WHERE expires_at <= ?1 AND peer IS NULL",
            )?;
            statement
                .query_map([at], |row| row.get(0))?
                .collect::<Result<_, _>>()?
        };
        if !unbound.is_empty()
            && let Some(mut pool) = load_pool(&tx)?
        {
            for prekey_id in &unbound {
                pool.discard_one_time(prekey_of(prekey_id)?);
            }
            save_pool(&tx, &pool)?;
        }
        let removed = tx.execute("DELETE FROM own_cards WHERE expires_at <= ?1", [at])?;
        tx.commit()?;
        Ok(removed)
    }
}
