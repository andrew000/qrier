//! Застосування `AckProof`.
//!
//! Записи про підтверджене зберігаються за `ack_commit`, бо релей, який отримав ACK раніше за
//! bundle, не знає його `bundle_id` (ADR-0021). Сам секрет потрібен фазі обміну ACK: він уже
//! опублікований і нічого більше не захищає.

use std::collections::BTreeSet;

use qrier_bundle::{AckProof, Bundle, MAX_TTL_SECONDS};
use qrier_crypto::AckSecret;
use qrier_crypto::tags::AckCommit;
use rusqlite::{Connection, TransactionBehavior, params};

use crate::accept::{remember_seen, trim_tombstones};
use crate::store::{Resolved, SEEN_RETENTION_SECONDS, to_i64};
use crate::{Store, StoreError, failpoint, handoff};

/// Скільки зберігається запис `acked`. Bundle із цим зобов'язанням не може надійти після стелі
/// `created_at + ttl + 30 діб`, тому ця тривалість закриває повторний прийом.
pub const ACK_RETENTION_SECONDS: u64 = MAX_TTL_SECONDS as u64 + SEEN_RETENTION_SECONDS;

/// Результат застосування `AckProof`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AckResult {
    /// `bundle_id` підтверджених власних bundle: відправник дізнався про доставку.
    pub own_acked: Vec<[u8; 32]>,
    /// Скільки bundle видалено загалом, разом із власними й варіантами.
    pub removed: u32,
}

/// Застосовує доказ усередині відкритої транзакції.
pub(crate) fn apply_in(
    conn: &Connection,
    limits: &Resolved,
    proof: &AckProof,
    now: i64,
) -> Result<AckResult, StoreError> {
    let commit = proof.commit();
    let secret = proof.to_bytes();
    let mut result = AckResult::default();

    // Bundle ACK має нульове зобов'язання: `from_bundle` це вимагає, а прообразу нульового значення
    // доказ не дає, тому окремо виключати такі bundle не потрібно.
    let mut select =
        conn.prepare("SELECT rid, id, origin, ack_commit FROM bundles WHERE ack_commit = ?1")?;
    let rows = select.query_map([&commit.as_bytes()[..]], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, Vec<u8>>(3)?,
        ))
    })?;
    let mut matched = Vec::new();
    for row in rows {
        matched.push(row?);
    }
    drop(select);

    for (rid, id, origin, stored) in matched {
        let stored: [u8; 16] = stored.try_into().map_err(|_| StoreError::Corrupt)?;
        // Індекс знайшов рядок, а звірка йде за сталий час над значенням із рядка (ADR-0021).
        if !AckSecret::verify(&secret, &AckCommit::from_bytes(stored)) {
            continue;
        }
        conn.execute("DELETE FROM bundles WHERE rid = ?1", [rid])?;
        result.removed += 1;
        if origin == 1 {
            result
                .own_acked
                .push(id.try_into().map_err(|_| StoreError::Corrupt)?);
        }
    }
    handoff::confirm_in(conn, &commit, now)?;
    failpoint::hit("ack:after_delete");

    conn.execute(
        "INSERT INTO acked (ack_commit, ack_secret, until) VALUES (?1, ?2, ?3) \
         ON CONFLICT (ack_commit) DO UPDATE SET until = max(until, excluded.until)",
        params![&commit.as_bytes()[..], &secret[..], retained_until(now)?],
    )?;
    trim_tombstones(conn, limits)?;
    result.own_acked.sort_unstable();
    Ok(result)
}

fn retained_until(now: i64) -> Result<i64, StoreError> {
    Ok(now.saturating_add(to_i64(ACK_RETENTION_SECONDS, "retention")?))
}

/// Скільки зобов'язань звіряє один запит до `acked`: далеко нижче межі змінних SQLite (32 766),
/// а пакет доказів лінка `High` (4 080) — щонайбільше дев'ять запитів.
const KNOWN_CHUNK: usize = 512;

/// Зобов'язання пакета, що вже є в `acked`, — індексованим запитом за первинним ключем.
fn known_commits(
    conn: &Connection,
    proofs: &[AckProof],
) -> Result<BTreeSet<[u8; AckCommit::LEN]>, StoreError> {
    let mut known = BTreeSet::new();
    for chunk in proofs.chunks(KNOWN_CHUNK) {
        let marks = vec!["?"; chunk.len()].join(", ");
        let mut select = conn.prepare(&format!(
            "SELECT ack_commit FROM acked WHERE ack_commit IN ({marks})"
        ))?;
        let rows = select.query_map(
            rusqlite::params_from_iter(
                chunk.iter().map(|proof| proof.commit().as_bytes().to_vec()),
            ),
            |row| row.get::<_, Vec<u8>>(0),
        )?;
        for row in rows {
            known.insert(row?.try_into().map_err(|_| StoreError::Corrupt)?);
        }
    }
    Ok(known)
}

/// Відомий доказ: лише продовжується `until`, як це зробив би `INSERT … ON CONFLICT` у [`apply_in`].
/// Пошук bundle і закриття передач нічого б не дали: поки зобов'язання є в `acked`, bundle з ним не
/// приймається (`is_acked`), а всі наявні видалено, коли доказ застосовано вперше. Обрізання лишається
/// на кожен доказ, як і в [`apply_in`], щоб стан за межі рядків був той самий. `false` — рядка вже
/// немає (його витіснило обрізання раніше в цьому пакеті), і доказ застосовується повністю.
fn refresh_in(
    conn: &Connection,
    limits: &Resolved,
    commit: &AckCommit,
    now: i64,
) -> Result<bool, StoreError> {
    let changed = conn.execute(
        "UPDATE acked SET until = max(until, ?1) WHERE ack_commit = ?2",
        params![retained_until(now)?, &commit.as_bytes()[..]],
    )?;
    if changed == 0 {
        return Ok(false);
    }
    trim_tombstones(conn, limits)?;
    Ok(true)
}

impl Store {
    /// Застосовує доказ доставки: видаляє всі bundle з цим `ack_commit`, зокрема варіанти, і
    /// записує підтвердження. Bundle зі своїм зобов'язанням не зачіпаються.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`] за `now` поза межами `i64`, [`StoreError::Sql`],
    /// [`StoreError::Full`].
    pub fn apply_ack(&mut self, proof: &AckProof, now: u64) -> Result<AckResult, StoreError> {
        self.apply_acks(core::slice::from_ref(proof), now)
    }

    /// ACK-bundle, адресований цьому вузлу: доказ застосовується, а тіло не зберігається, лишається лише
    /// `seen`, як для доставленого direct. Ретранслювати його нікому: адресат ACK — сам вузол
    /// (ADR-0063). Тіло, якщо воно вже лежало як чуже, видаляється.
    ///
    /// # Помилки
    ///
    /// [`StoreError::InvalidArgument`], якщо bundle не є ACK або `now` поза межами `i64`;
    /// [`StoreError::Sql`], [`StoreError::Full`].
    pub fn accept_own_ack(&mut self, bundle: &Bundle, now: u64) -> Result<AckResult, StoreError> {
        let proof =
            AckProof::from_bundle(bundle).map_err(|_| StoreError::InvalidArgument("ack"))?;
        let now = to_i64(now, "now")?;
        let limits = self.limits;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = apply_in(&tx, &limits, &proof, now)?;
        tx.execute("DELETE FROM bundles WHERE id = ?1", [&bundle.id()[..]])?;
        remember_seen(&tx, &limits, bundle, now)?;
        tx.commit()?;
        Ok(result)
    }

    /// Застосовує кілька доказів однією транзакцією: один fsync на повідомлення лінка замість
    /// одного на доказ (ADR-0029). Кінцевий стан такий самий, як після [`Self::apply_ack`] для
    /// кожного доказу по черзі з тим самим `now`. Системна помилка скасовує всі докази разом.
    ///
    /// Уже відомі докази (зобов'язання є в `acked` на початку пакета) знаходить один запит на пакет;
    /// для них лише продовжується `until` без пошуку bundle і закриття передач (знахідка №5).
    ///
    /// # Помилки
    ///
    /// Як [`Self::apply_ack`].
    pub fn apply_acks(&mut self, proofs: &[AckProof], now: u64) -> Result<AckResult, StoreError> {
        let now = to_i64(now, "now")?;
        let limits = self.limits;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let known = known_commits(&tx, proofs)?;
        let mut total = AckResult::default();
        for proof in proofs {
            let commit = proof.commit();
            let result =
                if known.contains(commit.as_bytes()) && refresh_in(&tx, &limits, &commit, now)? {
                    AckResult::default()
                } else {
                    apply_in(&tx, &limits, proof, now)?
                };
            total.own_acked.extend(result.own_acked);
            total.removed += result.removed;
            failpoint::hit("acks:between_items");
        }
        total.own_acked.sort_unstable();
        failpoint::hit("ack:before_commit");
        tx.commit()?;
        failpoint::hit("ack:after_commit");
        Ok(total)
    }

    /// Докази для фази обміну ACK, найновіші першими.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Sql`], [`StoreError::Corrupt`].
    pub fn acked_proofs(&self, limit: u32) -> Result<Vec<AckProof>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT ack_secret FROM acked ORDER BY until DESC, ack_commit LIMIT ?1")?;
        let rows = statement.query_map([limit], |row| row.get::<_, Vec<u8>>(0))?;
        let mut proofs = Vec::new();
        for row in rows {
            proofs.push(AckProof::from_bytes(&row?).map_err(|_| StoreError::Corrupt)?);
        }
        Ok(proofs)
    }
}
