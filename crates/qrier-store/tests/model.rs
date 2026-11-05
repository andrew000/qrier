//! Модельний тест (обов'язковий за рішенням власника, замість fuzz-цілі).
//!
//! `proptest` породжує послідовність операцій. Кожна виконується і в сховищі, і в еталонній моделі в
//! пам'яті, яка написана незалежно від коду сховища, а після кожного кроку повний стан порівнюється.
//! Падіння посеред транзакції виконує окремий процес через `abort`.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{KEY_A, KEY_B, NOW, Spec, TempDir, TestRng, ack_bundle, bundle, label, proof};
use proptest::prelude::*;
use qrier_bundle::{Bundle, Kind, SizeClass};
use qrier_store::{
    ACK_RETENTION_SECONDS, Accepted, AckResult, BundleRow, Incoming, Limits,
    PEER_RETENTION_SECONDS, PeerRow, ProfileDir, SEEN_RETENTION_SECONDS, Snapshot, Store,
    TTL_CEILING_SECONDS,
};

const FILE_LEN: u64 = 1024 * 1024;
const WIDE: Limits = Limits {
    foreign_percent: 3,
    peer_divisor: 2,
    seen_rows: 100_000,
    acked_rows: 100_000,
};
const TIGHT: Limits = Limits {
    foreign_percent: 3,
    peer_divisor: 2,
    seen_rows: 12,
    acked_rows: 4,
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
        }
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
        let excess = self
            .acked
            .len()
            .saturating_sub(self.limits.acked_rows as usize);
        let mut order: Vec<(i64, Vec<u8>)> = self
            .acked
            .iter()
            .map(|(commit, entry)| (entry.1, commit.clone()))
            .collect();
        order.sort();
        for (_, commit) in order.into_iter().take(excess) {
            self.acked.remove(&commit);
        }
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
        let excess = self
            .seen
            .len()
            .saturating_sub(self.limits.seen_rows as usize);
        let mut order: Vec<(i64, Vec<u8>)> = self
            .seen
            .iter()
            .map(|(id, until)| (*until, id.clone()))
            .collect();
        order.sort();
        for (_, id) in order.into_iter().take(excess) {
            self.seen.remove(&id);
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
        let more = self.bundles.iter().any(|b| b.expires_at <= now)
            || self.seen.values().any(|until| *until <= now)
            || self.acked.values().any(|entry| entry.1 <= now)
            || self
                .peers
                .iter()
                .any(|(pid, row)| *pid != 0 && row.last_seen < limit);
        own_expired.sort_unstable();
        (
            own_expired,
            u32::try_from(i64::from(budget) - left).unwrap(),
            more,
        )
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
        }
    }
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
}

impl Run {
    fn new(limits: Limits, check_seen: bool) -> Self {
        let temp = TempDir::new("model");
        let path = temp.path().join("profile");
        let mut rng = TestRng::new(b"model");
        let dir = ProfileDir::create_raw(&path, &KEY_A, FILE_LEN, &mut rng).unwrap();
        let other = dir
            .files()
            .iter()
            .find(|file| **file != dir.path_of(&KEY_A))
            .unwrap()
            .clone();
        let other_before = std::fs::read(&other).unwrap();
        let store = dir.open_store_raw(&KEY_A, limits, NOW).unwrap();
        Self {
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
        }
    }

    fn apply_model(&mut self, resolved: &Resolved) -> ModelOutcome {
        let now = self.now.cast_signed();
        match resolved {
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
        let expected = self.apply_model(&resolved);
        let now = self.now;
        match &resolved {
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
        self.track(&expected, &resolved);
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
        let failpoint = points[usize::from(point) % points.len()];
        let before = self.store().snapshot().unwrap();
        let now = self.now;
        self.store.take().unwrap().close(now).unwrap();

        let op_dir = TempDir::new("op");
        let bundle_path = op_dir.path().join("bundle");
        let description = resolved.write(&bundle_path, now);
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

        let aborted = status.code().is_none();
        if !aborted {
            assert!(status.success(), "дочірній процес завершився помилкою");
        }
        if aborted && !failpoint.ends_with("after_commit") {
            // Головний інваріант: стан після abort дорівнює стану до транзакції.
            assert_eq!(after, before, "падіння в {failpoint} змінило стан");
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
        let commits: BTreeSet<&Vec<u8>> = snapshot.acked.iter().map(|a| &a.0).collect();
        let zero = vec![0u8; 16];
        for row in &snapshot.bundles {
            if row.ack_commit != zero {
                assert!(
                    !commits.contains(&row.ack_commit),
                    "bundle лишився після запису acked"
                );
            }
        }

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
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ModelOutcome {
    Accept(Accepted),
    Own(bool),
    Ack(AckResult),
    Sweep(Vec<[u8; 32]>, u32, bool),
    Nothing,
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
            Self::Reopen | Self::Nothing => &[],
        }
    }

    /// Опис для дочірнього процесу.
    fn write(&self, bundle_path: &Path, now: u64) -> String {
        match self {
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
            Self::Reopen | Self::Nothing => unreachable!(),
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
        failure_persistence: None,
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
