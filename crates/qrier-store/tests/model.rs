//! Модельний тест (обов'язковий за рішенням власника, замість fuzz-цілі).
//!
//! `proptest` породжує послідовність операцій. Кожна виконується і в сховищі, і в еталонній моделі в
//! пам'яті, яка написана незалежно від коду сховища, а після кожного кроку повний стан порівнюється.
//! Падіння посеред транзакції виконує окремий процес через `abort`.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{
    KEY_A, KEY_B, NOW, Spec, TempDir, TestRng, Text, ack_bundle, bundle, deliver_first_text,
    initiate, label, node_keys, own_outgoing, proof, seal_text,
};
use proptest::prelude::*;
use qrier_bundle::{Bundle, Kind, SizeClass};
use qrier_crypto::ratchet::SKIPPED_KEY_TTL_SECONDS;
use qrier_crypto::{CryptoError, IdentityKeys, NodeId, Session, TagKey};
use qrier_store::{
    ACK_RETENTION_SECONDS, Accepted, AckResult, BundleRow, GapRow, InboxItem, InboxRow, Incoming,
    Limits, Outgoing, PEER_RETENTION_SECONDS, PROPHET_GAMMA_PER_HOUR, PeerRow, ProfileDir,
    SEEN_RETENTION_SECONDS, Snapshot, Store, StoreError, TOMBSTONE_PERCENT, TOMBSTONE_ROW_BYTES,
    TTL_CEILING_SECONDS,
};

const FILE_LEN: u64 = 1024 * 1024;
const WIDE: Limits = Limits {
    foreign_percent: 3,
    peer_divisor: 2,
    tombstone_rows: None,
};
const TIGHT: Limits = Limits {
    foreign_percent: 3,
    peer_divisor: 2,
    tombstone_rows: Some(12),
};
const TTLS: [u32; 4] = [3_600, 86_400, 7 * 86_400, 30 * 86_400];
const HOUR: i64 = 3_600;

// ---------------------------------------------------------------------------------------------
// Еталонна модель. Правила записано тут окремо, за docs/plan-store.md §8.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ModelBundle {
    id: Vec<u8>,
    commit: Vec<u8>,
    is_ack: bool,
    rid: i64,
    own: bool,
    priority: i64,
    copies: i64,
    size: i64,
    first_seen: i64,
    expires_at: i64,
    pid: i64,
}

impl ModelBundle {
    /// Менше значення витісняється раніше.
    const fn rank(&self) -> (i64, i64, i64, i64) {
        (-self.priority, self.copies, -self.size, self.first_seen)
    }
}

#[derive(Clone, Debug)]
struct ModelPeer {
    label: Option<Vec<u8>>,
    last_seen: i64,
}

#[derive(Clone, Debug)]
struct Model {
    bundles: Vec<ModelBundle>,
    seen: BTreeMap<Vec<u8>, i64>,
    acked: BTreeMap<Vec<u8>, (Vec<u8>, i64)>,
    peers: BTreeMap<i64, ModelPeer>,
    foreign_quota: i64,
    peer_quota: i64,
    limits: Limits,
    /// Отримане в порядку надходження: порядок показу виводиться окремо.
    inbox: Vec<InboxRow>,
    /// Найбільше відоме значення лічильника.
    clocks: BTreeMap<Vec<u8>, i64>,
    /// Дірки по одному значенню: значення → коли зникне.
    holes: BTreeMap<Vec<u8>, BTreeMap<i64, i64>>,
    /// Оцінки: контакт → `(p, час вниз до години)`.
    prophet: BTreeMap<Vec<u8>, (f64, i64)>,
    /// Сесія співрозмовника: `(init_id, peer, updated_at)`, якщо вже є.
    session: Option<(Vec<u8>, Vec<u8>, i64)>,
    /// Номери доставлених повідомлень співрозмовника.
    delivered: BTreeSet<usize>,
    /// Коли сесія запам'ятала ключ пропущеного повідомлення.
    skipped: BTreeMap<usize, i64>,
}

impl Model {
    fn new(limits: Limits) -> Self {
        let foreign = (FILE_LEN / 100 * u64::from(limits.foreign_percent)).cast_signed();
        let mut peers = BTreeMap::new();
        peers.insert(
            0,
            ModelPeer {
                label: None,
                last_seen: 0,
            },
        );
        Self {
            bundles: Vec::new(),
            seen: BTreeMap::new(),
            acked: BTreeMap::new(),
            peers,
            foreign_quota: foreign,
            peer_quota: foreign / i64::from(limits.peer_divisor),
            limits,
            inbox: Vec::new(),
            clocks: BTreeMap::new(),
            holes: BTreeMap::new(),
            prophet: BTreeMap::new(),
            session: None,
            delivered: BTreeSet::new(),
            skipped: BTreeMap::new(),
        }
    }

    fn next_lamport(&self, peer: &[u8]) -> i64 {
        self.clocks.get(peer).copied().unwrap_or(0) + 1
    }

    /// Правило `docs/plan-store.md`: дірка є там, де значення ще ніхто не надіслав і не отримав.
    fn received(&mut self, peer: &[u8], lamport: i64, now: i64) {
        let clock = self.clocks.get(peer).copied().unwrap_or(0);
        let holes = self.holes.entry(peer.to_vec()).or_default();
        for value in clock + 1..lamport {
            holes.insert(value, now + ACK_RETENTION_SECONDS.cast_signed());
        }
        holes.remove(&lamport);
        self.clocks.insert(peer.to_vec(), clock.max(lamport));
    }

    /// Дірки проміжками. Сусідні значення завжди мають той самий час: між дірками різного
    /// походження лежить отримане значення.
    fn ranges(&self) -> Vec<GapRow> {
        let mut out: Vec<GapRow> = Vec::new();
        for (peer, holes) in &self.holes {
            for (value, until) in holes {
                match out.last_mut() {
                    Some(last) if last.peer == *peer && last.last + 1 == *value => {
                        assert_eq!(last.until, *until, "сусідні дірки мають різний час");
                        last.last = *value;
                    }
                    _ => out.push(GapRow {
                        peer: peer.clone(),
                        first: *value,
                        last: *value,
                        until: *until,
                    }),
                }
            }
        }
        out
    }

    /// Доставка: `None`, якщо розшифрування має відмовити, і тоді стан не змінюється. Інакше
    /// повертає власні bundle, які підтвердив цей самий секрет.
    fn deliver(
        &mut self,
        index: usize,
        message: &Pending,
        peer: &[u8],
        now: i64,
    ) -> Option<Vec<[u8; 32]>> {
        if self.delivered.contains(&index) {
            return None;
        }
        if let Some(stored) = self.skipped.get(&index)
            && now - stored >= SKIPPED_KEY_TTL_SECONDS.cast_signed()
        {
            return None;
        }
        for earlier in 0..index {
            if !self.delivered.contains(&earlier) {
                self.skipped.entry(earlier).or_insert(now);
            }
        }
        self.delivered.insert(index);
        self.skipped.remove(&index);
        self.session = Some((message.init_id.clone(), peer.to_vec(), now));

        self.received(peer, message.lamport.cast_signed(), now);
        self.inbox.push(InboxRow {
            peer: peer.to_vec(),
            lamport: message.lamport.cast_signed(),
            sent_at: message.sent_at.cast_signed(),
            received_at: now,
            body: message.body.clone(),
        });

        let result = self.apply_ack(&proof(message.secret), now);
        self.queue_own(&ack_bundle(message.secret, now.cast_unsigned()), 1, now);

        self.bundles.retain(|b| b.id != message.bundle.id()[..]);
        let first_seen = now - now.rem_euclid(HOUR);
        self.seen.entry(message.bundle.id().to_vec()).or_insert(
            first_seen + i64::from(message.bundle.ttl()) + SEEN_RETENTION_SECONDS.cast_signed(),
        );
        self.trim_rows();
        Some(result.own_acked)
    }

    fn send(&mut self, sent: &Bundle, lamport: i64, peer: &[u8], now: i64) {
        assert!(self.queue_own(sent, 4, now));
        self.clocks.insert(peer.to_vec(), lamport);
        if let Some(session) = &mut self.session {
            session.2 = now;
        }
    }

    fn take(&mut self, position: usize) -> bool {
        let order = self.inbox_order();
        match order.get(position) {
            Some(index) => {
                self.inbox.remove(*index);
                true
            }
            None => false,
        }
    }

    /// Номери рядків у порядку показу: стійке сортування зберігає порядок надходження.
    fn inbox_order(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.inbox.len()).collect();
        order.sort_by_key(|index| {
            let row = &self.inbox[*index];
            (row.peer.clone(), row.lamport, row.sent_at)
        });
        order
    }

    fn held(&self, pid: i64) -> i64 {
        self.bundles
            .iter()
            .filter(|b| b.pid == pid && !b.own)
            .map(|b| b.size)
            .sum()
    }

    fn foreign(&self) -> i64 {
        self.bundles.iter().filter(|b| !b.own).map(|b| b.size).sum()
    }

    fn remove(&mut self, rid: i64) {
        self.bundles.retain(|b| b.rid != rid);
    }

    fn worst_of(&self, pid: i64) -> Option<&ModelBundle> {
        self.bundles
            .iter()
            .filter(|b| b.pid == pid && !b.own)
            .min_by_key(|b| (b.rank(), b.rid))
    }

    fn apply_ack(&mut self, proof: &qrier_bundle::AckProof, now: i64) -> AckResult {
        let commit = proof.commit().as_bytes().to_vec();
        let mut result = AckResult::default();
        let removed: Vec<ModelBundle> = self
            .bundles
            .iter()
            .filter(|b| b.commit == commit && !b.is_ack)
            .cloned()
            .collect();
        for victim in removed {
            self.remove(victim.rid);
            result.removed += 1;
            if victim.own {
                result.own_acked.push(victim.id.try_into().unwrap());
            }
        }
        result.own_acked.sort_unstable();
        let until = now + ACK_RETENTION_SECONDS.cast_signed();
        let previous = self.acked.get(&commit).map_or(i64::MIN, |entry| entry.1);
        self.acked
            .insert(commit, (proof.to_bytes().to_vec(), previous.max(until)));
        self.trim_rows();
        result
    }

    fn insert(&mut self, item: &Bundle, own: bool, priority: i64, copies: i64, pid: i64, now: i64) {
        let first_seen = now - now.rem_euclid(HOUR);
        let expires_at = first_seen + i64::from(item.ttl());
        let rid = self.bundles.iter().map(|b| b.rid).max().unwrap_or(0) + 1;
        self.bundles.push(ModelBundle {
            id: item.id().to_vec(),
            commit: item.ack_commit().as_bytes().to_vec(),
            is_ack: item.kind() == Kind::Ack,
            rid,
            own,
            priority,
            copies,
            size: item.size_class().bytes() as i64,
            first_seen,
            expires_at,
            pid,
        });
        self.seen.insert(
            item.id().to_vec(),
            expires_at + SEEN_RETENTION_SECONDS.cast_signed(),
        );
        self.trim_rows();
    }

    /// Спільна межа: найближчий `until` першим, за рівності `seen`.
    fn trim_rows(&mut self) {
        let limit = self
            .limits
            .tombstone_rows
            .unwrap_or(FILE_LEN / 100 * TOMBSTONE_PERCENT / TOMBSTONE_ROW_BYTES)
            as usize;
        while self.seen.len() + self.acked.len() > limit {
            let seen = self
                .seen
                .iter()
                .map(|(id, until)| (*until, id.clone()))
                .min();
            let acked = self
                .acked
                .iter()
                .map(|(commit, entry)| (entry.1, commit.clone()))
                .min();
            match (seen, acked) {
                (Some(seen), Some(acked)) if acked.0 < seen.0 => {
                    self.acked.remove(&acked.1);
                }
                (Some(seen), _) => {
                    self.seen.remove(&seen.1);
                }
                (None, Some(acked)) => {
                    self.acked.remove(&acked.1);
                }
                (None, None) => break,
            }
        }
    }

    fn known(&self, item: &Bundle) -> bool {
        self.seen.contains_key(&item.id()[..]) || self.bundles.iter().any(|b| b.id == item.id()[..])
    }

    fn accept(&mut self, item: &Bundle, peer: u8, priority: u8, copies: u8, now: i64) -> Accepted {
        if self.known(item) {
            return Accepted::Duplicate;
        }
        let is_ack = item.kind() == Kind::Ack;
        let commit = item.ack_commit().as_bytes().to_vec();
        if !is_ack && self.acked.contains_key(&commit) {
            return Accepted::AlreadyAcked;
        }
        let ttl = i64::from(item.ttl());
        let ceiling = item.created_at().cast_signed() + ttl + TTL_CEILING_SECONDS.cast_signed();
        let first_seen = now - now.rem_euclid(HOUR);
        if now > ceiling || first_seen + ttl <= now {
            return Accepted::TooOld;
        }
        let ack_result = is_ack
            .then(|| self.apply_ack(&qrier_bundle::AckProof::from_bundle(item).unwrap(), now));

        let peer_label = label(peer).0.to_vec();
        let found = self
            .peers
            .iter()
            .find(|(_, row)| row.label.as_deref() == Some(&peer_label[..]))
            .map(|(pid, _)| *pid);
        let pid = found.unwrap_or_else(|| self.peers.keys().max().unwrap() + 1);
        self.peers.insert(
            pid,
            ModelPeer {
                label: Some(peer_label),
                last_seen: now,
            },
        );

        let size = item.size_class().bytes() as i64;
        let priority = i64::from(priority);
        let copies = i64::from(copies.clamp(1, 16));
        let rank = (-priority, copies, -size, first_seen);
        let saved = self.bundles.clone();
        let outcome = self.make_room(pid, size, rank, now);
        let outcome = match outcome {
            Ok(evicted) => {
                self.insert(item, false, priority, copies, pid, now);
                Accepted::Stored { evicted }
            }
            Err(rejected) => {
                self.bundles = saved;
                rejected
            }
        };
        match ack_result {
            Some(result) => Accepted::Ack {
                result,
                stored: matches!(outcome, Accepted::Stored { .. }),
            },
            None => outcome,
        }
    }

    fn make_room(
        &mut self,
        pid: i64,
        size: i64,
        rank: (i64, i64, i64, i64),
        now: i64,
    ) -> Result<u32, Accepted> {
        let mut evicted = 0;
        while self.held(pid) + size > self.peer_quota {
            let Some(victim) = self.worst_of(pid).cloned() else {
                return Err(Accepted::PeerQuota);
            };
            if rank < victim.rank() {
                return Err(Accepted::PeerQuota);
            }
            self.remove(victim.rid);
            evicted += 1;
        }
        if self.foreign() + size <= self.foreign_quota {
            return Ok(evicted);
        }
        let expired: Vec<i64> = self
            .bundles
            .iter()
            .filter(|b| !b.own && b.expires_at <= now)
            .map(|b| b.rid)
            .collect();
        evicted += u32::try_from(expired.len()).unwrap();
        for rid in expired {
            self.remove(rid);
        }
        while self.foreign() + size > self.foreign_quota {
            let largest = self
                .peers
                .keys()
                .map(|candidate| {
                    let extra = if *candidate == pid { size } else { 0 };
                    (self.held(*candidate) + extra, -*candidate)
                })
                .max()
                .map(|(_, negated)| -negated)
                .unwrap();
            let Some(victim) = self.worst_of(largest).cloned() else {
                return Err(Accepted::NoRoom);
            };
            if largest == pid && rank < victim.rank() {
                return Err(Accepted::NoRoom);
            }
            self.remove(victim.rid);
            evicted += 1;
        }
        Ok(evicted)
    }

    fn queue_own(&mut self, item: &Bundle, copies: u8, now: i64) -> bool {
        if self.known(item) || self.acked.contains_key(&item.ack_commit().as_bytes()[..]) {
            return false;
        }
        self.insert(
            item,
            true,
            i64::from(item.priority()),
            i64::from(copies.clamp(1, 16)),
            0,
            now,
        );
        true
    }

    fn sweep(&mut self, now: i64, budget: u32) -> (Vec<[u8; 32]>, u32, bool) {
        let mut left = i64::from(budget);
        let mut own_expired = Vec::new();
        let mut expired: Vec<(i64, i64)> = self
            .bundles
            .iter()
            .filter(|b| b.expires_at <= now)
            .map(|b| (b.expires_at, b.rid))
            .collect();
        expired.sort_unstable();
        for (_, rid) in expired.into_iter().take(usize::try_from(left).unwrap()) {
            let victim = self.bundles.iter().find(|b| b.rid == rid).unwrap().clone();
            if victim.own {
                own_expired.push(victim.id.clone().try_into().unwrap());
            }
            self.remove(rid);
            left -= 1;
        }
        let mut seen: Vec<(i64, Vec<u8>)> = self
            .seen
            .iter()
            .filter(|(_, until)| **until <= now)
            .map(|(id, until)| (*until, id.clone()))
            .collect();
        seen.sort();
        for (_, id) in seen.into_iter().take(usize::try_from(left).unwrap()) {
            self.seen.remove(&id);
            left -= 1;
        }
        let mut acked: Vec<(i64, Vec<u8>)> = self
            .acked
            .iter()
            .filter(|(_, entry)| entry.1 <= now)
            .map(|(commit, entry)| (entry.1, commit.clone()))
            .collect();
        acked.sort();
        for (_, commit) in acked.into_iter().take(usize::try_from(left).unwrap()) {
            self.acked.remove(&commit);
            left -= 1;
        }
        let limit = now - PEER_RETENTION_SECONDS.cast_signed();
        let mut old: Vec<(i64, i64)> = self
            .peers
            .iter()
            .filter(|(pid, row)| **pid != 0 && row.last_seen < limit)
            .map(|(pid, row)| (row.last_seen, *pid))
            .collect();
        old.sort_unstable();
        for (_, pid) in old.into_iter().take(usize::try_from(left).unwrap()) {
            self.peers.remove(&pid);
            for item in &mut self.bundles {
                if item.pid == pid {
                    item.pid = 0;
                }
            }
            left -= 1;
        }
        let mut gaps = self.ranges();
        gaps.retain(|gap| gap.until <= now);
        gaps.sort_by_key(|gap| (gap.until, gap.peer.clone(), gap.first));
        for gap in gaps.into_iter().take(usize::try_from(left).unwrap()) {
            let holes = self.holes.get_mut(&gap.peer).unwrap();
            for value in gap.first..=gap.last {
                holes.remove(&value);
            }
            left -= 1;
        }
        let removed = u32::try_from(i64::from(budget) - left).unwrap();
        // Сесія без руху отримує оновлений стан, але рядків не видаляє.
        let idle_limit = now - SKIPPED_KEY_TTL_SECONDS.cast_signed();
        if left > 0
            && let Some(session) = &mut self.session
            && session.2 <= idle_limit
        {
            session.2 = now;
        }
        let more = self.bundles.iter().any(|b| b.expires_at <= now)
            || self.seen.values().any(|until| *until <= now)
            || self.acked.values().any(|entry| entry.1 <= now)
            || self
                .peers
                .iter()
                .any(|(pid, row)| *pid != 0 && row.last_seen < limit)
            || self.ranges().iter().any(|gap| gap.until <= now)
            || self.session.as_ref().is_some_and(|s| s.2 <= idle_limit);
        own_expired.sort_unstable();
        (own_expired, removed, more)
    }

    fn snapshot(&self) -> Snapshot {
        let mut bundles: Vec<BundleRow> = self
            .bundles
            .iter()
            .map(|b| BundleRow {
                id: b.id.clone(),
                origin: i64::from(b.own),
                priority: b.priority,
                copies_left: b.copies,
                size: b.size,
                first_seen: b.first_seen,
                expires_at: b.expires_at,
                source: self.peers[&b.pid].label.clone(),
                ack_commit: b.commit.clone(),
            })
            .collect();
        bundles.sort();
        Snapshot {
            bundles,
            seen: self
                .seen
                .iter()
                .map(|(id, until)| (id.clone(), *until))
                .collect(),
            acked: self
                .acked
                .iter()
                .map(|(commit, entry)| (commit.clone(), entry.0.clone(), entry.1))
                .collect(),
            peers: self
                .peers
                .iter()
                .map(|(pid, row)| PeerRow {
                    pid: *pid,
                    label: row.label.clone(),
                    last_seen: row.last_seen,
                    held_bytes: self.held(*pid),
                })
                .collect(),
            inbox: self
                .inbox_order()
                .into_iter()
                .map(|index| self.inbox[index].clone())
                .collect(),
            gaps: self.ranges(),
            clocks: self
                .clocks
                .iter()
                .map(|(peer, clock)| (peer.clone(), *clock))
                .collect(),
            prophet: self
                .prophet
                .iter()
                .map(|(contact, (p, at))| (contact.clone(), p.to_bits(), *at))
                .collect(),
            sessions: self.session.iter().cloned().collect(),
            // Модель не додає контактів і не приймає й не відхиляє запитів.
            contacts: Vec::new(),
            marks: Vec::new(),
            accepted: Vec::new(),
            declined: Vec::new(),
        }
    }
}

/// Повідомлення співрозмовника, ще не обов'язково доставлене.
#[derive(Clone, Debug)]
struct Pending {
    bundle: Bundle,
    init_id: Vec<u8>,
    lamport: u64,
    sent_at: u64,
    secret: u64,
    body: Vec<u8>,
}

// ---------------------------------------------------------------------------------------------
// Операції
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Step {
    /// Прийом. Спільний номер секрету робить bundle варіантом.
    Accept {
        peer: u8,
        class: u8,
        priority: u8,
        copies: u8,
        ttl: u8,
        secret: u8,
        old: bool,
    },
    /// Повторний прийом уже створеного bundle.
    Repeat { index: u16, peer: u8 },
    /// Власний bundle.
    Own { class: u8, ttl: u8, secret: u8 },
    /// Доказ доставки, зокрема для ще не баченого секрету.
    Ack { secret: u8 },
    /// Той самий доказ у вигляді bundle підтвердження.
    AckBundle { secret: u8, peer: u8 },
    /// Просування годинника.
    Advance { hours: u16 },
    /// Очищення.
    Sweep { budget: u16 },
    /// Закриття і повторне відкриття.
    Reopen,
    /// Співрозмовник пише наступне повідомлення. Спільний номер секрету робить чужі bundle варіантами.
    Write { secret: u8 },
    /// Кур'єр приносить повідомлення як звичайний bundle, ще до доставки.
    Carry { index: u16, peer: u8 },
    /// Доставка повідомлення за номером: у довільному порядку, зокрема повторна.
    Deliver { index: u16 },
    /// Власне повідомлення через сесію.
    Send,
    /// Вищий рівень забирає повідомлення.
    Take { position: u8 },
    /// Запис оцінки PRoPHET.
    Prophet { contact: u8, percent: u8 },
}

#[derive(Clone, Debug)]
enum Op {
    Plain(Step),
    /// Операція в окремому процесі, що падає в точці за номером.
    Crash(Step, u8),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        8 => (0u8..4, 0u8..3, 0u8..4, 0u8..20, 0u8..4, 0u8..24, proptest::bool::weighted(0.1)).prop_map(
            |(peer, class, priority, copies, ttl, secret, old)| Step::Accept {
                peer, class, priority, copies, ttl, secret, old,
            }
        ),
        1 => (any::<u16>(), 0u8..4).prop_map(|(index, peer)| Step::Repeat { index, peer }),
        2 => (0u8..2, 0u8..4, 0u8..24).prop_map(|(class, ttl, secret)| Step::Own { class, ttl, secret }),
        2 => (0u8..30).prop_map(|secret| Step::Ack { secret }),
        1 => (0u8..30, 0u8..4).prop_map(|(secret, peer)| Step::AckBundle { secret, peer }),
        2 => prop_oneof![1u16..3, 20u16..30, 160u16..200, 700u16..800, 1400u16..1500]
            .prop_map(|hours| Step::Advance { hours }),
        1 => prop_oneof![Just(1u16), Just(3u16), Just(10_000u16)].prop_map(|budget| Step::Sweep { budget }),
        1 => Just(Step::Reopen),
        3 => (0u8..30).prop_map(|secret| Step::Write { secret }),
        2 => (any::<u16>(), 0u8..4).prop_map(|(index, peer)| Step::Carry { index, peer }),
        4 => any::<u16>().prop_map(|index| Step::Deliver { index }),
        1 => Just(Step::Send),
        1 => (0u8..4).prop_map(|position| Step::Take { position }),
        1 => (0u8..4, 0u8..=100).prop_map(|(contact, percent)| Step::Prophet { contact, percent }),
    ]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        5 => step().prop_map(Op::Plain),
        1 => (step(), any::<u8>()).prop_map(|(step, point)| Op::Crash(step, point)),
    ]
}

const fn class_of(class: u8) -> SizeClass {
    match class {
        0 => SizeClass::K1,
        1 => SizeClass::K4,
        _ => SizeClass::K16,
    }
}

/// Стан одного прогону.
struct Run {
    temp: TempDir,
    dir: ProfileDir,
    store: Option<Store>,
    model: Model,
    limits: Limits,
    now: u64,
    created: Vec<Bundle>,
    counter: u64,
    other_before: Vec<u8>,
    other: PathBuf,
    /// Власні, про які сховище ще не повідомило: не можуть зникнути.
    own_live: BTreeSet<Vec<u8>>,
    /// Коли кожен `bundle_id` має бути забутий, якщо межа рядків не діє.
    seen_until: BTreeMap<Vec<u8>, i64>,
    check_seen: bool,
    /// Співрозмовник поза сховищем.
    peer_me: IdentityKeys,
    peer_session: Session,
    peer_rng: TestRng,
    peer_clock: u64,
    tag_key: TagKey,
    pending: Vec<Pending>,
    /// Доставлені повідомлення: зобов'язання → `(bundle_id, до коли має лежати запис acked)`.
    delivered_commits: BTreeMap<Vec<u8>, (Vec<u8>, i64)>,
    sends: u64,
    checks: u64,
}

impl Run {
    fn new(limits: Limits, check_seen: bool) -> Self {
        let temp = TempDir::new("model");
        let path = temp.path().join("profile");
        let mut rng = TestRng::new(b"model");
        let dir = ProfileDir::create_raw(&path, &KEY_A, FILE_LEN, &mut rng).unwrap();
        let keys = node_keys(b"model node");
        let mut peer_rng = TestRng::new(b"model peer");
        let peer_me = IdentityKeys::generate(&mut peer_rng);
        let peer_session = initiate(&peer_me, &keys.last_resort_card, &mut peer_rng);
        let other = dir
            .files()
            .iter()
            .find(|file| **file != dir.path_of(&KEY_A))
            .unwrap()
            .clone();
        let other_before = std::fs::read(&other).unwrap();
        let mut store = dir.open_store_raw(&KEY_A, limits, NOW).unwrap();
        store.set_identity(&keys.me).unwrap();
        store.set_prekey_pool(&keys.pool).unwrap();
        Self {
            peer_me,
            peer_session,
            peer_rng,
            peer_clock: 0,
            tag_key: keys.tag_key,
            pending: Vec::new(),
            delivered_commits: BTreeMap::new(),
            sends: 0,
            checks: 0,
            temp,
            dir,
            store: Some(store),
            model: Model::new(limits),
            limits,
            now: NOW,
            created: Vec::new(),
            counter: 0,
            other_before,
            other,
            own_live: BTreeSet::new(),
            seen_until: BTreeMap::new(),
            check_seen,
        }
    }

    fn store(&mut self) -> &mut Store {
        self.store.as_mut().unwrap()
    }

    fn make(&mut self, class: u8, ttl: u8, secret: u8, old: bool) -> Bundle {
        self.counter += 1;
        let created_at = if old {
            self.now.saturating_sub(70 * 86_400)
        } else {
            self.now
        };
        let item = bundle(Spec {
            seed: self.counter + 1_000,
            secret: u64::from(secret),
            class: class_of(class),
            created_at,
            ttl: TTLS[usize::from(ttl)],
            no_relay: false,
        });
        self.created.push(item.clone());
        item
    }

    /// Виконує один крок у моделі й повертає опис для сховища.
    fn resolve(&mut self, step: &Step) -> Resolved {
        match step {
            Step::Accept {
                peer,
                class,
                priority,
                copies,
                ttl,
                secret,
                old,
            } => {
                let item = self.make(*class, *ttl, *secret, *old);
                Resolved::Accept(item, *peer, *priority, *copies)
            }
            Step::Repeat { index, peer } => {
                if self.created.is_empty() {
                    return Resolved::Nothing;
                }
                let item = self.created[usize::from(*index) % self.created.len()].clone();
                Resolved::Accept(item, *peer, 2, 2)
            }
            Step::Own { class, ttl, secret } => {
                // Секрети власних не перетинаються з чужими варіантами навмисно не завжди.
                let item = self.make(*class, *ttl, *secret, false);
                Resolved::Own(item)
            }
            Step::Ack { secret } => Resolved::Ack(u64::from(*secret)),
            Step::AckBundle { secret, peer } => {
                let item = ack_bundle(u64::from(*secret), self.now);
                Resolved::Accept(item, *peer, 0, 1)
            }
            Step::Advance { hours } => {
                self.now += u64::from(*hours) * 3_600;
                Resolved::Nothing
            }
            Step::Sweep { budget } => Resolved::Sweep(u32::from(*budget)),
            Step::Reopen => Resolved::Reopen,
            Step::Write { secret } => {
                self.write(u64::from(*secret));
                Resolved::Nothing
            }
            Step::Carry { index, peer } => {
                if self.pending.is_empty() {
                    return Resolved::Nothing;
                }
                let item = self.pending[usize::from(*index) % self.pending.len()]
                    .bundle
                    .clone();
                Resolved::Accept(item, *peer, 3, 2)
            }
            Step::Deliver { index } => {
                if self.pending.is_empty() {
                    return Resolved::Nothing;
                }
                Resolved::Deliver(usize::from(*index) % self.pending.len())
            }
            Step::Send => {
                if self.model.session.is_some() {
                    self.sends += 1;
                    Resolved::Send(self.sends)
                } else {
                    Resolved::Nothing
                }
            }
            Step::Take { position } => Resolved::Take(usize::from(*position)),
            Step::Prophet { contact, percent } => {
                Resolved::Prophet(*contact, f64::from(*percent) / 100.0)
            }
        }
    }

    /// Співрозмовник пише наступне повідомлення. Значення лічильника йдуть підряд, тому пропуски в
    /// отриманому завжди відповідають справжнім повідомленням.
    fn write(&mut self, secret: u64) {
        self.peer_clock += 1;
        let lamport = self.peer_clock;
        let body = format!("message {lamport}").into_bytes();
        let sent_at = self.now;
        let item = seal_text(
            &mut self.peer_session,
            Text {
                lamport,
                sent_at,
                secret,
                body: &body,
            },
            self.now,
            &mut self.peer_rng,
        );
        self.created.push(item.clone());
        self.pending.push(Pending {
            bundle: item,
            init_id: self.peer_session.init_id().to_vec(),
            lamport,
            sent_at,
            secret,
            body,
        });
    }

    fn peer_node(&self) -> Vec<u8> {
        self.peer_me.node_id().as_bytes().to_vec()
    }

    fn apply_model(&mut self, resolved: &Resolved) -> ModelOutcome {
        let now = self.now.cast_signed();
        match resolved {
            Resolved::Deliver(index) => {
                let message = self.pending[*index].clone();
                let peer = self.peer_node();
                let own_acked = self.model.deliver(*index, &message, &peer, now);
                if let Some(ids) = &own_acked {
                    for id in ids {
                        self.own_live.remove(&id[..]);
                    }
                    self.delivered_commits.insert(
                        message.bundle.ack_commit().as_bytes().to_vec(),
                        (
                            message.bundle.id().to_vec(),
                            now + ACK_RETENTION_SECONDS.cast_signed(),
                        ),
                    );
                }
                ModelOutcome::Deliver(own_acked.is_some())
            }
            Resolved::Take(position) => ModelOutcome::Take(self.model.take(*position)),
            Resolved::Prophet(contact, p) => {
                let at = now - now.rem_euclid(HOUR);
                self.model.prophet.insert(contact_id(*contact), (*p, at));
                ModelOutcome::Nothing
            }
            Resolved::Send(_) => ModelOutcome::Nothing,
            Resolved::Accept(item, peer, priority, copies) => {
                ModelOutcome::Accept(self.model.accept(item, *peer, *priority, *copies, now))
            }
            Resolved::Own(item) => ModelOutcome::Own(self.model.queue_own(item, 3, now)),
            Resolved::Ack(secret) => ModelOutcome::Ack(self.model.apply_ack(&proof(*secret), now)),
            Resolved::Sweep(budget) => {
                let (own, removed, more) = self.model.sweep(now, *budget);
                ModelOutcome::Sweep(own, removed, more)
            }
            Resolved::Nothing | Resolved::Reopen => ModelOutcome::Nothing,
        }
    }

    fn track(&mut self, outcome: &ModelOutcome, resolved: &Resolved) {
        match outcome {
            ModelOutcome::Own(true) => {
                if let Resolved::Own(item) = resolved {
                    self.own_live.insert(item.id().to_vec());
                }
            }
            ModelOutcome::Ack(result) => {
                for id in &result.own_acked {
                    self.own_live.remove(&id[..]);
                }
            }
            ModelOutcome::Accept(Accepted::Ack { result, .. }) => {
                for id in &result.own_acked {
                    self.own_live.remove(&id[..]);
                }
            }
            ModelOutcome::Sweep(own, _, _) => {
                for id in own {
                    self.own_live.remove(&id[..]);
                }
            }
            _ => {}
        }
        // Усе, що увійшло до `seen`, має лишатися там до свого `until`.
        for (id, until) in &self.model.seen {
            self.seen_until.entry(id.clone()).or_insert(*until);
        }
    }

    fn run_plain(&mut self, step: &Step) {
        let resolved = self.resolve(step);
        self.run_resolved(&resolved);
    }

    /// Надсилання: значення лічильника передбачає модель, а шифрування виконує сесія сховища.
    fn run_send(&mut self, number: u64) {
        let now = self.now;
        let peer = self.peer_node();
        let expected = self.model.next_lamport(&peer);
        let sid = self.session_id();
        let mut sealed = None;
        let sent = self
            .store()
            .send(sid, now, |session, lamport| {
                let out = seal_own(session, lamport, now, number);
                sealed = Some(out.bundle.clone());
                Ok::<_, StoreError>(out)
            })
            .unwrap();
        assert_eq!(sent.lamport.cast_signed(), expected, "значення лічильника");
        let item = sealed.unwrap();
        assert_eq!(sent.bundle_id, *item.id());
        self.model.send(&item, expected, &peer, now.cast_signed());
        self.own_live.insert(item.id().to_vec());
        self.created.push(item);
    }

    fn session_id(&mut self) -> i64 {
        let node = self.peer_me.node_id();
        self.store().sessions_with(&node).unwrap()[0].0
    }

    fn run_resolved(&mut self, resolved: &Resolved) {
        if let Resolved::Send(number) = resolved {
            self.run_send(*number);
            return;
        }
        let expected = self.apply_model(resolved);
        let now = self.now;
        match resolved {
            Resolved::Deliver(index) => {
                let item = self.pending[*index].bundle.clone();
                let tag_key = TagKey::from_bytes(self.tag_key.as_bytes());
                let got = deliver_first_text(self.store(), &item, &tag_key, now);
                match (&got, &expected) {
                    (Ok(_), ModelOutcome::Deliver(true)) => {}
                    (
                        Err(StoreError::Crypto(CryptoError::Replay)),
                        ModelOutcome::Deliver(false),
                    ) => {}
                    _ => panic!("доставка {index}: {got:?}, модель {expected:?}"),
                }
            }
            Resolved::Take(position) => {
                let entries = self.store().inbox(1_000).unwrap();
                let got = match entries.get(*position) {
                    Some(entry) => self.store().take_inbox(entry.mid).unwrap(),
                    None => false,
                };
                assert_eq!(ModelOutcome::Take(got), expected, "забирання");
            }
            Resolved::Prophet(contact, p) => {
                let node = NodeId::from_bytes(contact_id(*contact).try_into().unwrap());
                self.store().set_prophet(&node, *p, now).unwrap();
            }
            Resolved::Send(_) => unreachable!(),
            Resolved::Accept(item, peer, priority, copies) => {
                let got = self
                    .store()
                    .accept(
                        &Incoming {
                            bundle: item,
                            priority: *priority,
                            copies: *copies,
                            source: label(*peer),
                        },
                        now,
                    )
                    .unwrap();
                assert_eq!(ModelOutcome::Accept(got), expected, "прийом");
            }
            Resolved::Own(item) => {
                let got = self.store().queue_own(item, 3, now).unwrap();
                assert_eq!(ModelOutcome::Own(got), expected, "власний");
            }
            Resolved::Ack(secret) => {
                let got = self.store().apply_ack(&proof(*secret), now).unwrap();
                assert_eq!(ModelOutcome::Ack(got), expected, "ACK");
            }
            Resolved::Sweep(budget) => {
                let got = self.store().sweep(now, *budget).unwrap();
                assert_eq!(
                    ModelOutcome::Sweep(got.own_expired, got.removed, got.more),
                    expected,
                    "очищення"
                );
            }
            Resolved::Reopen => self.reopen(),
            Resolved::Nothing => {}
        }
        self.track(&expected, resolved);
    }

    fn reopen(&mut self) {
        let now = self.now;
        self.store.take().unwrap().close(now).unwrap();
        self.reopen_after_close();
    }

    fn reopen_after_close(&mut self) {
        let mut rng = TestRng::new(b"reopen");
        self.dir = ProfileDir::open(&self.temp.path().join("profile"), &mut rng).unwrap();
        self.store = Some(
            self.dir
                .open_store_raw(&KEY_A, self.limits, self.now)
                .unwrap(),
        );
    }

    fn run_crash(&mut self, step: &Step, point: u8) {
        let resolved = self.resolve(step);
        if matches!(resolved, Resolved::Nothing | Resolved::Reopen) {
            return;
        }
        let points = resolved.points();
        if points.is_empty() {
            // Одна операція без точок падіння.
            self.run_resolved(&resolved);
            return;
        }
        let failpoint = points[usize::from(point) % points.len()];
        let before = self.store().snapshot().unwrap();
        let secrets_before = self.store().secret_snapshot().unwrap();
        let now = self.now;
        self.store.take().unwrap().close(now).unwrap();

        let op_dir = TempDir::new("op");
        let bundle_path = op_dir.path().join("bundle");
        let description = resolved.write(self, &bundle_path, now);
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "crash_child", "--nocapture"])
            .env("QRIER_TEST_OP", description)
            .env("QRIER_TEST_DIR", self.temp.path().join("profile"))
            .env("QRIER_TEST_BUNDLE", &bundle_path)
            .env("QRIER_TEST_TIGHT", (self.limits == TIGHT).to_string())
            .env("QRIER_STORE_FAILPOINT", failpoint)
            .output()
            .unwrap()
            .status;
        self.reopen_after_close();
        let after = self.store().snapshot().unwrap();
        let secrets_after = self.store().secret_snapshot().unwrap();

        let aborted = common::aborted(&status);
        if !aborted {
            assert!(status.success(), "дочірній процес завершився помилкою");
        }
        if aborted && !failpoint.ends_with("after_commit") {
            // Головний інваріант: стан після abort дорівнює стану до транзакції, зокрема секретний.
            assert_eq!(after, before, "падіння в {failpoint} змінило стан");
            assert_eq!(
                secrets_after, secrets_before,
                "падіння в {failpoint} змінило стан сесії або пул"
            );
        } else if let Resolved::Send(_) = resolved {
            let peer = self.peer_node();
            let lamport = self.model.next_lamport(&peer);
            let item = Bundle::from_bytes(&std::fs::read(&bundle_path).unwrap()).unwrap();
            self.model.send(&item, lamport, &peer, now.cast_signed());
            self.own_live.insert(item.id().to_vec());
            self.created.push(item);
        } else {
            let expected = self.apply_model(&resolved);
            self.track(&expected, &resolved);
        }
    }

    fn check(&mut self) {
        let snapshot = self.store().snapshot().unwrap();
        assert_eq!(snapshot, self.model.snapshot(), "стан розійшовся з моделлю");
        assert_eq!(self.store().check_invariants().unwrap(), None);

        // Квота ніколи не перевищена.
        let quota = self.store().foreign_quota().cast_signed();
        let peer_quota = self.store().peer_quota().cast_signed();
        let foreign: i64 = snapshot
            .bundles
            .iter()
            .filter(|b| b.origin == 0)
            .map(|b| b.size)
            .sum();
        assert!(
            foreign <= quota,
            "квота чужих перевищена: {foreign} > {quota}"
        );
        for peer in snapshot.peers.iter().filter(|peer| peer.pid != 0) {
            assert!(peer.held_bytes <= peer_quota, "квота peer перевищена");
        }

        // Власні невидані не витіснені.
        let present: BTreeSet<&Vec<u8>> = snapshot.bundles.iter().map(|b| &b.id).collect();
        for id in &self.own_live {
            assert!(
                present.contains(id),
                "власний bundle зник без ACK і без TTL"
            );
        }

        // Після acked тіла немає.
        let commits: BTreeSet<Vec<u8>> = snapshot.acked.iter().map(|a| a.0.clone()).collect();
        let zero = vec![0u8; 16];
        for row in &snapshot.bundles {
            if row.ack_commit != zero {
                assert!(
                    !commits.contains(&row.ack_commit),
                    "bundle лишився після запису acked"
                );
            }
        }

        // Після доставки тіла немає, а запис за `ack_commit` є, поки він не сплив і не витиснутий
        // межею рядків. Сам bundle міг знову прийти лише тоді, коли записи вже зникли.
        if self.check_seen {
            let now = self.now.cast_signed();
            let delivered: Vec<(Vec<u8>, Vec<u8>, i64)> = self
                .delivered_commits
                .iter()
                .map(|(commit, entry)| (commit.clone(), entry.0.clone(), entry.1))
                .collect();
            for (commit, id, until) in delivered {
                let present = commits.contains(&commit);
                assert!(
                    present || until <= now,
                    "після доставки немає запису за ack_commit"
                );
                if present {
                    let array: [u8; 32] = id.try_into().unwrap();
                    assert!(
                        self.store().bundle(&array).unwrap().is_none(),
                        "після доставки лишилося тіло"
                    );
                }
            }
        }
        self.check_conversation(&snapshot);
        self.check_prophet();

        // `seen` не забуває в межах 30 діб після TTL.
        if self.check_seen {
            let now = self.now.cast_signed();
            let live: Vec<Vec<u8>> = self
                .seen_until
                .iter()
                .filter(|(_, until)| **until > now)
                .map(|(id, _)| id.clone())
                .collect();
            for id in live {
                let array: [u8; 32] = id.try_into().unwrap();
                assert!(self.store().has_seen(&array).unwrap(), "seen забув bundle");
            }
        }

        // Сталий файл і незмінний другий файл.
        let active = self.dir.path_of(&KEY_A);
        assert_eq!(std::fs::metadata(&active).unwrap().len(), FILE_LEN);
        assert_eq!(std::fs::metadata(&self.other).unwrap().len(), FILE_LEN);
    }

    /// Порядок показу й дірки звіряються із запитом, який бачить вищий рівень.
    fn check_conversation(&mut self, snapshot: &Snapshot) {
        let node = self.peer_me.node_id();
        let shown = self.store().conversation(&node, 10_000).unwrap();
        let mut expected: Vec<(i64, Option<i64>)> = snapshot
            .inbox
            .iter()
            .map(|row| (row.lamport, None))
            .chain(snapshot.gaps.iter().map(|gap| (gap.first, Some(gap.last))))
            .collect();
        expected.sort_by_key(|item| item.0);
        let got: Vec<(i64, Option<i64>)> = shown
            .iter()
            .map(|item| match item {
                InboxItem::Message(entry) => (entry.lamport.cast_signed(), None),
                InboxItem::Waiting { first, last } => {
                    (first.cast_signed(), Some(last.cast_signed()))
                }
            })
            .collect();
        assert_eq!(got, expected, "порядок розмови");
        let mut previous = i64::MIN;
        for (value, last) in &got {
            assert!(*value >= previous, "порядок за lamport порушено");
            previous = last.unwrap_or(*value);
        }
    }

    /// Обмін віддає лише передані контакти, зі згасанням за `now`.
    fn check_prophet(&mut self) {
        self.checks += 1;
        let now = self.now;
        // Щоразу інша підмножина: номер 7 у таблиці не буває ніколи.
        let chosen: Vec<u8> = (0..4u8)
            .filter(|bit| self.checks >> bit & 1 == 1)
            .chain([7])
            .collect();
        let common: Vec<NodeId> = chosen
            .iter()
            .map(|byte| NodeId::from_bytes(contact_id(*byte).try_into().unwrap()))
            .collect();
        let got = self
            .store()
            .prophet_shared(&common, PROPHET_GAMMA_PER_HOUR, now)
            .unwrap();
        let expected: Vec<(Vec<u8>, f64)> = chosen
            .iter()
            .filter_map(|byte| {
                self.model.prophet.get(&contact_id(*byte)).map(|(p, at)| {
                    let hours = (now.cast_signed() - at).max(0) as f64 / HOUR as f64;
                    (contact_id(*byte), p * 0.98f64.powf(hours))
                })
            })
            .collect();
        assert_eq!(got.len(), expected.len(), "обмін віддав зайві контакти");
        for ((node, value), (id, modelled)) in got.iter().zip(&expected) {
            assert_eq!(&node.as_bytes()[..], &id[..]);
            assert!(
                (value - modelled).abs() < 1e-12,
                "згасання: {value} {modelled}"
            );
        }
    }

    fn finish(mut self) {
        // Тіла читаються і збігаються.
        for item in self.created.clone() {
            if let Some(read) = self.store().bundle(item.id()).unwrap() {
                assert_eq!(read.to_bytes(), item.to_bytes());
            }
        }
        let now = self.now;
        self.store.take().unwrap().close(now).unwrap();
        assert_eq!(std::fs::read(&self.other).unwrap(), self.other_before);
        assert!(self.dir.open_store_raw(&KEY_B, self.limits, now).is_err());
    }
}

#[derive(Clone, Debug)]
enum Resolved {
    Accept(Bundle, u8, u8, u8),
    Own(Bundle),
    Ack(u64),
    Sweep(u32),
    Reopen,
    Nothing,
    /// Номер повідомлення в `Run::pending`.
    Deliver(usize),
    /// Номер надсилання, з якого виводиться випадковість.
    Send(u64),
    Take(usize),
    Prophet(u8, f64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ModelOutcome {
    Accept(Accepted),
    Own(bool),
    Ack(AckResult),
    Sweep(Vec<[u8; 32]>, u32, bool),
    Deliver(bool),
    Take(bool),
    Nothing,
}

/// Ідентифікатор контакта для оцінок PRoPHET.
fn contact_id(number: u8) -> Vec<u8> {
    vec![number + 1; 32]
}

/// Власне повідомлення: детерміноване за номером, щоб дочірній процес зробив те саме.
fn seal_own(session: &mut Session, lamport: u64, now: u64, number: u64) -> Outgoing {
    let mut rng = TestRng::new(&number.to_le_bytes());
    own_outgoing(session, lamport, now, 2_000 + number, &mut rng)
}

impl Resolved {
    fn points(&self) -> &'static [&'static str] {
        match self {
            Self::Accept(..) => &[
                "accept:after_peer",
                "accept:after_evict",
                "accept:after_insert",
                "accept:before_commit",
                "accept:after_commit",
                "ack:after_delete",
            ],
            Self::Own(_) => &["own:before_commit", "own:after_commit"],
            Self::Ack(_) => &["ack:after_delete", "ack:before_commit", "ack:after_commit"],
            Self::Sweep(_) => &["sweep:before_commit", "sweep:after_commit"],
            Self::Deliver(_) => &[
                "deliver:after_session",
                "deliver:after_pool",
                "deliver:after_inbox",
                "deliver:after_ack",
                "deliver:before_commit",
                "deliver:after_commit",
            ],
            Self::Send(_) => &[
                "send:after_session",
                "send:before_commit",
                "send:after_commit",
            ],
            Self::Reopen | Self::Nothing | Self::Take(_) | Self::Prophet(..) => &[],
        }
    }

    /// Опис для дочірнього процесу.
    fn write(&self, run: &Run, bundle_path: &Path, now: u64) -> String {
        match self {
            Self::Deliver(index) => {
                std::fs::write(bundle_path, run.pending[*index].bundle.to_bytes()).unwrap();
                format!("deliver:{now}")
            }
            Self::Send(number) => format!("send:{now}:{number}"),
            Self::Accept(item, peer, priority, copies) => {
                std::fs::write(bundle_path, item.to_bytes()).unwrap();
                format!("accept:{now}:{peer}:{priority}:{copies}")
            }
            Self::Own(item) => {
                std::fs::write(bundle_path, item.to_bytes()).unwrap();
                format!("own:{now}")
            }
            Self::Ack(secret) => format!("ack:{now}:{secret}"),
            Self::Sweep(budget) => format!("sweep:{now}:{budget}"),
            Self::Reopen | Self::Nothing | Self::Take(_) | Self::Prophet(..) => unreachable!(),
        }
    }
}

/// Дочірній процес: виконує одну операцію й падає в точці зі змінної середовища.
#[test]
fn crash_child() {
    let Ok(description) = std::env::var("QRIER_TEST_OP") else {
        return;
    };
    let dir = PathBuf::from(std::env::var("QRIER_TEST_DIR").unwrap());
    let limits = if std::env::var("QRIER_TEST_TIGHT").unwrap() == "true" {
        TIGHT
    } else {
        WIDE
    };
    let fields: Vec<&str> = description.split(':').collect();
    let now: u64 = fields[1].parse().unwrap();
    let profile = ProfileDir::open(&dir, &mut TestRng::new(b"child")).unwrap();
    let mut store = profile.open_store_raw(&KEY_A, limits, now).unwrap();
    let read_bundle = || {
        let path = std::env::var("QRIER_TEST_BUNDLE").unwrap();
        Bundle::from_bytes(&std::fs::read(path).unwrap()).unwrap()
    };
    match fields[0] {
        "accept" => {
            let item = read_bundle();
            store
                .accept(
                    &Incoming {
                        bundle: &item,
                        priority: fields[3].parse().unwrap(),
                        copies: fields[4].parse().unwrap(),
                        source: label(fields[2].parse().unwrap()),
                    },
                    now,
                )
                .unwrap();
        }
        "own" => {
            store.queue_own(&read_bundle(), 3, now).unwrap();
        }
        "ack" => {
            store
                .apply_ack(&proof(fields[2].parse().unwrap()), now)
                .unwrap();
        }
        "sweep" => {
            store.sweep(now, fields[2].parse().unwrap()).unwrap();
        }
        "deliver" => {
            // Повтор дає помилку без змін: цей випадок передбачає модель.
            let tag_key = node_keys(b"model node").tag_key;
            let _ = deliver_first_text(&mut store, &read_bundle(), &tag_key, now);
        }
        "send" => {
            let peer_me = IdentityKeys::generate(&mut TestRng::new(b"model peer"));
            let sid = store.sessions_with(&peer_me.node_id()).unwrap()[0].0;
            let number: u64 = fields[2].parse().unwrap();
            let path = std::env::var("QRIER_TEST_BUNDLE").unwrap();
            store
                .send(sid, now, |session, lamport| {
                    let out = seal_own(session, lamport, now, number);
                    // До коміту: батько читає файл, лише якщо коміт відбувся.
                    std::fs::write(&path, out.bundle.to_bytes()).unwrap();
                    Ok::<_, StoreError>(out)
                })
                .unwrap();
        }
        other => panic!("невідома операція {other}"),
    }
    store.close(now).unwrap();
}

fn run(limits: Limits, check_seen: bool, ops: &[Op]) {
    let mut state = Run::new(limits, check_seen);
    for op in ops {
        match op {
            Op::Plain(step) => state.run_plain(step),
            Op::Crash(step, point) => state.run_crash(step, *point),
        }
        state.check();
    }
    state.finish();
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
        ..ProptestConfig::default()
    })]

    /// Межа рядків не діє: перевіряється ще й те, що `seen` не забуває.
    #[test]
    fn store_follows_the_model(ops in proptest::collection::vec(op(), 1..50)) {
        run(WIDE, true, &ops);
    }

    /// Малі межі `seen` і `acked`: рядки витісняються, модель звіряє порядок.
    #[test]
    fn store_follows_the_model_with_tight_row_limits(ops in proptest::collection::vec(op(), 1..50)) {
        run(TIGHT, false, &ops);
    }
}

/// Випадкові послідовності рідко роблять анонімний кошик найбільшим, поки в ньому лежить власний
/// bundle, тому цей шлях проходить через той самий засіб явно.
#[test]
fn model_covers_own_bundle_while_the_anonymous_bucket_pays() {
    let accept = |peer, secret| {
        Op::Plain(Step::Accept {
            peer,
            class: 1,
            priority: 0,
            copies: 15,
            ttl: 2,
            secret,
            old: false,
        })
    };
    let mut ops = vec![Op::Plain(Step::Own {
        class: 0,
        ttl: 2,
        secret: 100,
    })];
    for (index, peer) in [0u8, 0, 0, 1, 1, 1].into_iter().enumerate() {
        ops.push(accept(peer, u8::try_from(index).unwrap()));
    }
    ops.push(Op::Plain(Step::Advance { hours: 30 }));
    ops.push(Op::Plain(Step::Sweep { budget: 10_000 }));
    for secret in 10..13 {
        ops.push(accept(2, secret));
    }
    run(WIDE, true, &ops);
}

/// Випадкові послідовності рідко проходять повний шлях, тому він виконується явно: прийом, доставка
/// не за порядком, ACK, видалення тіла, повтор, падіння посеред доставки, забирання, очищення.
#[test]
fn model_covers_the_whole_way_from_acceptance_to_acknowledgement() {
    let write = |secret| Op::Plain(Step::Write { secret });
    let carry = |index| Op::Plain(Step::Carry { index, peer: 0 });
    let deliver = |index| Op::Plain(Step::Deliver { index });
    let mut ops = vec![write(1), write(2), write(3), write(4)];
    ops.extend([carry(3), carry(1), carry(0)]);
    // Варіант зі спільним секретом: ACK має видалити і його.
    ops.push(Op::Plain(Step::Accept {
        peer: 1,
        class: 0,
        priority: 0,
        copies: 4,
        ttl: 2,
        secret: 4,
        old: false,
    }));
    ops.extend([deliver(3), deliver(1), Op::Plain(Step::Send), deliver(1)]);
    for point in 0..6 {
        ops.push(Op::Crash(Step::Deliver { index: 0 }, point));
    }
    for point in 0..3 {
        ops.push(Op::Crash(Step::Send, point));
    }
    ops.extend([
        Op::Plain(Step::Take { position: 0 }),
        Op::Plain(Step::Reopen),
        carry(1),
        deliver(2),
        Op::Plain(Step::Prophet {
            contact: 1,
            percent: 50,
        }),
        Op::Plain(Step::Advance { hours: 800 }),
        Op::Plain(Step::Sweep { budget: 1 }),
        Op::Plain(Step::Sweep { budget: 10_000 }),
        Op::Plain(Step::Advance { hours: 800 }),
        Op::Plain(Step::Sweep { budget: 10_000 }),
        write(9),
        deliver(4),
    ]);
    run(WIDE, true, &ops);
}

#[test]
fn model_ops_reach_eviction_and_every_rejection() {
    // Перевірка самого тесту: сценарій без випадковості доходить до витіснення й відмов.
    let mut state = Run::new(WIDE, true);
    let mut outcomes = BTreeSet::new();
    let mut note = |outcome: &Accepted| {
        outcomes.insert(match outcome {
            Accepted::Stored { evicted: 0 } => "stored",
            Accepted::Stored { .. } => "evicted",
            Accepted::Duplicate => "duplicate",
            Accepted::AlreadyAcked => "acked",
            Accepted::TooOld => "old",
            Accepted::PeerQuota => "peer",
            Accepted::NoRoom => "room",
            Accepted::Invalid => "invalid",
            Accepted::Ack { .. } => "ack",
            _ => "other",
        });
    };
    for number in 0u8..80 {
        let item = state.make(1, 2, number, false);
        let now = state.now.cast_signed();
        let outcome = state.model.accept(&item, number % 3, 3, number % 8, now);
        note(&outcome);
        let got = state
            .store()
            .accept(
                &Incoming {
                    bundle: &item,
                    priority: 3,
                    copies: number % 8,
                    source: label(number % 3),
                },
                now.cast_unsigned(),
            )
            .unwrap();
        assert_eq!(got, outcome);
    }
    let first = state.created[0].clone();
    let now = state.now.cast_signed();
    note(&state.model.accept(&first, 0, 3, 1, now));
    let old = state.make(0, 0, 200, true);
    note(&state.model.accept(&old, 0, 3, 1, now));
    assert!(outcomes.contains("stored"), "{outcomes:?}");
    assert!(outcomes.contains("evicted"), "{outcomes:?}");
    assert!(outcomes.contains("duplicate"), "{outcomes:?}");
    assert!(outcomes.contains("old"), "{outcomes:?}");
    assert!(outcomes.contains("peer"), "{outcomes:?}");
}
