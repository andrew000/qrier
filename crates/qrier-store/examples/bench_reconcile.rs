//! Бенчмарк звіряння сховища: фільтр Блума за `dest_tag`, вибірка за фільтром адресата, обхід для
//! звіряння, прийом під квотою, ACK, відкриття, очищення, байти на рядок.
//!
//! Запуск: `just bench-store`. Методику наведено в `docs/research/store-reconcile.md`. Сам фільтр
//! належить майбутньому `qrier-sync`, тому тут є мінімальна копія за описом архітектури: 2 КіБ,
//! 10 хеш-функцій (ADR-0034), випадкова сіль, випадкові біти до 50 % одиниць. Вивід: рядки `#` з умовами і TSV.

use core::ops::ControlFlow;
use std::path::Path;
use std::time::Instant;

use qrier_bundle::{AckProof, Bundle, BundleParams, Flags, Kind, SizeClass};
use qrier_crypto::AckSecret;
use qrier_crypto::tags::DestTag;
use qrier_store::{Accepted, Incoming, Limits, PeerLabel, ProfileDir, Store};
use rand_core::Rng;

#[path = "../../qrier-crypto/src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

const KEY: [u8; 32] = [0x42; 32];
const NOW: u64 = 1_800_000_000;
const TTL: u32 = 7 * 86_400;
const PEERS: u8 = 50;
/// Найбільша кількість контактів класу 2 КіБ за 10 хеш-функцій (ADR-0034).
const CONTACTS: usize = 226;
const TAGS_PER_CONTACT: usize = 5;
const FIRST_CONTACT_TAGS: usize = 5;
const FILTER_BYTES: usize = 2_048;
const FILTER_HASHES: usize = 10;
/// Частка bundle, адресованих цьому вузлу, у тисячних.
const ADDRESSED_PER_MILLE: u64 = 10;
const SIZES: [u64; 3] = [1_000, 10_000, 50_000];
const MIB: u64 = 1024 * 1024;

/// Фільтр Блума за описом у `docs/ARCHITECTURE.md`.
struct Bloom {
    bits: Vec<u8>,
    salt: [u8; 32],
}

impl Bloom {
    fn new(bytes: usize, salt: [u8; 32]) -> Self {
        Self {
            bits: vec![0; bytes],
            salt,
        }
    }

    fn positions(&self, item: &[u8]) -> [usize; FILTER_HASHES] {
        let mut bytes = [0u8; FILTER_HASHES * 4];
        blake3::Hasher::new_keyed(&self.salt)
            .update(item)
            .finalize_xof()
            .fill(&mut bytes);
        let total = self.bits.len() * 8;
        core::array::from_fn(|index| {
            let word = u32::from_le_bytes([
                bytes[index * 4],
                bytes[index * 4 + 1],
                bytes[index * 4 + 2],
                bytes[index * 4 + 3],
            ]);
            word as usize % total
        })
    }

    fn insert(&mut self, item: &[u8]) {
        for position in self.positions(item) {
            self.bits[position / 8] |= 1 << (position % 8);
        }
    }

    fn contains(&self, item: &[u8]) -> bool {
        self.positions(item)
            .iter()
            .all(|position| self.bits[position / 8] & (1 << (position % 8)) != 0)
    }

    fn ones(&self) -> u32 {
        self.bits.iter().map(|byte| byte.count_ones()).sum()
    }

    /// Доповнює випадковими бітами до половини одиниць.
    fn fill_to_half(&mut self, rng: &mut TestRng) {
        let total = self.bits.len() * 8;
        while (self.ones() as usize) < total / 2 {
            let position = rng.next_u32() as usize % total;
            self.bits[position / 8] |= 1 << (position % 8);
        }
    }
}

fn percentile(sorted: &[f64], part: usize) -> f64 {
    sorted[(sorted.len() - 1) * part / 100]
}

/// Друкує рядок TSV: розмір, вимірювання, медіана і p95 у мікросекундах, кількість вибірок.
fn report(bundles: u64, name: &str, samples: &mut [f64]) {
    samples.sort_by(f64::total_cmp);
    println!(
        "{bundles}\t{name}\t{:.1}\t{:.1}\t{}",
        percentile(samples, 50),
        percentile(samples, 95),
        samples.len()
    );
}

fn micros(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1e6
}

fn measure(bundles: u64, name: &str, repeats: usize, mut action: impl FnMut()) {
    let mut samples = Vec::with_capacity(repeats);
    for _ in 0..repeats {
        let start = Instant::now();
        action();
        samples.push(micros(start));
    }
    report(bundles, name, &mut samples);
}

fn secret_of(number: u64) -> AckSecret {
    let hash = blake3::hash(&number.to_le_bytes());
    AckSecret::from_bytes(hash.as_bytes())
}

/// Класи 70/20/8/2 % для 1/4/16/64 КіБ.
fn class_for(value: u64) -> SizeClass {
    match value % 100 {
        0..=69 => SizeClass::K1,
        70..=89 => SizeClass::K4,
        90..=97 => SizeClass::K16,
        _ => SizeClass::K64,
    }
}

fn make_bundle(number: u64, tag: [u8; 16], rng: &mut TestRng) -> Bundle {
    let prepared = BundleParams {
        kind: Kind::Direct,
        flags: Flags::NONE,
        dest_tag: DestTag::from_bytes(tag),
        route_hint: None,
        ack_commit: Some(secret_of(number).commit()),
        created_at: NOW - rng.next_u64() % (6 * 86_400),
        ttl: TTL,
        priority: 3,
        size_class: class_for(rng.next_u64()),
    }
    .prepare(rng)
    .expect("параметри чинні");
    let mut payload = vec![0u8; prepared.payload_capacity()];
    rng.fill_bytes(&mut payload);
    prepared.seal(payload, rng).expect("довжина чинна")
}

fn random_tag(rng: &mut TestRng) -> [u8; 16] {
    let mut tag = [0u8; 16];
    rng.fill_bytes(&mut tag);
    tag
}

fn limits() -> Limits {
    Limits::default()
}

/// Наповнює сховище. Частина bundle адресована вузлу: їхні теги лежать у фільтрі адресата.
fn fill(store: &mut Store, count: u64, tags: &[[u8; 16]], start: u64, rng: &mut TestRng) -> u64 {
    let mut stored = 0;
    let mut number = start;
    while number < start + count {
        let end = (number + 64).min(start + count);
        let bundles: Vec<Bundle> = (number..end)
            .map(|index| {
                let tag = if rng.next_u64() % 1_000 < ADDRESSED_PER_MILLE {
                    tags[rng.next_u32() as usize % tags.len()]
                } else {
                    random_tag(rng)
                };
                make_bundle(index, tag, rng)
            })
            .collect();
        let items: Vec<Incoming<'_>> = bundles
            .iter()
            .map(|bundle| Incoming {
                bundle,
                priority: (rng.next_u32() % 4) as u8,
                copies: (rng.next_u32() % 16) as u8 + 1,
                source: PeerLabel([(rng.next_u32() % u32::from(PEERS)) as u8; 16]),
            })
            .collect();
        for outcome in store.accept_batch(&items, NOW).expect("прийом") {
            if matches!(outcome, Accepted::Stored { .. }) {
                stored += 1;
            }
        }
        number = end;
    }
    stored
}

fn relay_pass(store: &Store) -> usize {
    let mut seen = 0;
    store
        .for_each_relay(|_| {
            seen += 1;
            ControlFlow::Continue(())
        })
        .expect("обхід");
    seen
}

/// Адресат: вибірка збігів за фільтром у порядку пріоритету.
fn select(store: &Store, filter: &Bloom) -> Vec<i64> {
    let mut matched = Vec::new();
    store
        .for_each_tag(|entry| {
            if filter.contains(entry.dest_tag.as_bytes()) {
                matched.push(entry.rid);
            }
            ControlFlow::Continue(())
        })
        .expect("вибірка");
    matched
}

fn run_size(root: &Path, bundles: u64, seed: u64) {
    let mut rng = TestRng::new(&[seed.to_le_bytes(), bundles.to_le_bytes()].concat());
    // 50 000 bundle займають близько 203 МіБ, тому файл має бути більшим за типовий.
    let file_len = if bundles > 20_000 {
        512 * MIB
    } else {
        256 * MIB
    };
    let path = root.join(format!("n{bundles}"));
    let start = Instant::now();
    let dir = ProfileDir::create_raw(&path, &KEY, file_len, &mut rng).expect("створення");
    let created = micros(start);
    report(bundles, "create_files_with_random_tail", &mut [created]);

    let tag_count = CONTACTS * TAGS_PER_CONTACT + FIRST_CONTACT_TAGS;
    let mut tags = Vec::with_capacity(tag_count);
    for _ in 0..tag_count {
        tags.push(random_tag(&mut rng));
    }
    let mut store = dir.open_store_raw(&KEY, limits(), NOW).expect("відкриття");
    let start = Instant::now();
    let stored = fill(&mut store, bundles, &tags, 0, &mut rng);
    let filled = micros(start);
    #[allow(clippy::cast_precision_loss)] // Лише для звіту.
    report(
        bundles,
        "accept_batch64_per_bundle",
        &mut [filled / stored as f64],
    );
    println!(
        "# n={bundles} stored={stored} pages={} file_bytes={file_len}",
        store.page_count().expect("сторінки")
    );

    // Без скидання кешу ОС: «холодний» означає нове з'єднання і порожній кеш сторінок SQLite.
    store.close(NOW).expect("закриття");
    let mut opens = Vec::new();
    for _ in 0..20 {
        let start = Instant::now();
        let reopened = dir.open_store_raw(&KEY, limits(), NOW).expect("відкриття");
        opens.push(micros(start));
        reopened.close(NOW).expect("закриття");
    }
    report(bundles, "open", &mut opens);

    let mut cold = Vec::new();
    for _ in 0..10 {
        let fresh = dir.open_store_raw(&KEY, limits(), NOW).expect("відкриття");
        let start = Instant::now();
        assert_eq!(relay_pass(&fresh) as u64, stored);
        cold.push(micros(start));
        fresh.close(NOW).expect("закриття");
    }
    report(bundles, "for_each_relay_cold", &mut cold);

    let mut store = dir.open_store_raw(&KEY, limits(), NOW).expect("відкриття");
    measure(bundles, "for_each_relay_warm", 100, || {
        relay_pass(&store);
    });
    measure(bundles, "summary", 100, || {
        store.summary().expect("зведення");
    });

    // Bloom за `dest_tag` зі сховища: 16 бітів на елемент, як у малому звірянні.
    let bytes = usize::try_from(bundles * 2).expect("розмір");
    measure(bundles, "bloom_build_from_stored_dest_tags", 20, || {
        let mut filter = Bloom::new(bytes, [7; 32]);
        store
            .for_each_tag(|entry| {
                filter.insert(entry.dest_tag.as_bytes());
                ControlFlow::Continue(())
            })
            .expect("обхід");
    });

    // Вибірка за фільтром адресата: чесні збіги плюс хибні.
    let mut salt = [0u8; 32];
    rng.fill_bytes(&mut salt);
    let mut filter = Bloom::new(FILTER_BYTES, salt);
    for tag in &tags {
        filter.insert(tag);
    }
    let honest_ones = filter.ones();
    filter.fill_to_half(&mut rng);
    measure(bundles, "select_by_recipient_filter", 100, || {
        select(&store, &filter);
    });
    let matched = select(&store, &filter);
    let mut true_matches = 0u64;
    let mut seen_tags = std::collections::BTreeSet::new();
    seen_tags.extend(tags.iter().copied());
    store
        .for_each_tag(|entry| {
            if seen_tags.contains(entry.dest_tag.as_bytes()) {
                true_matches += 1;
            }
            ControlFlow::Continue(())
        })
        .expect("обхід");
    println!(
        "# n={bundles} filter_bits_set_by_tags={honest_ones} of {} matched={} true_matches={true_matches}",
        FILTER_BYTES * 8,
        matched.len()
    );
    let mut bodies = Vec::new();
    for rid in &matched {
        let start = Instant::now();
        store.bundle_by_rid(*rid).expect("читання").expect("тіло");
        bodies.push(micros(start));
    }
    report(bundles, "fetch_matched_body", &mut bodies);

    // ACK видаляє справжні bundle.
    let acks: Vec<AckProof> = (0..100)
        .map(|number| AckProof::from_secret(&secret_of(number * 3)))
        .collect();
    let mut samples = Vec::new();
    for proof in &acks {
        let start = Instant::now();
        store.apply_ack(proof, NOW).expect("ACK");
        samples.push(micros(start));
    }
    report(bundles, "apply_ack", &mut samples);
    store.close(NOW).expect("закриття");

    // Під квотою: квота менша за зайняте, тому кожен прийом витісняє.
    let used = stored * 4_096;
    let percent = u8::try_from((used * 100 / file_len).clamp(1, 75)).expect("відсоток");
    let tight = Limits {
        foreign_percent: percent,
        ..Limits::default()
    };
    let mut store = dir.open_store_raw(&KEY, tight, NOW).expect("відкриття");
    let mut number = 10 * bundles;
    // Перший прийом витісняє все зайве за раз: у вибірку він не входить.
    fill(&mut store, 64, &tags, number, &mut rng);
    number += 64;
    for (name, size, repeats) in [
        ("accept_under_quota_one", 1, 100u64),
        ("accept_under_quota_batch16", 16, 30),
        ("accept_under_quota_batch64", 64, 20),
    ] {
        let mut samples = Vec::new();
        for _ in 0..repeats {
            let batch: Vec<Bundle> = (number..number + size)
                .map(|index| make_bundle(index, random_tag(&mut rng), &mut rng))
                .collect();
            let items: Vec<Incoming<'_>> = batch
                .iter()
                .map(|bundle| Incoming {
                    bundle,
                    priority: 2,
                    copies: 8,
                    source: PeerLabel([(number % u64::from(PEERS)) as u8; 16]),
                })
                .collect();
            let start = Instant::now();
            store.accept_batch(&items, NOW).expect("прийом");
            samples.push(micros(start));
            number += size;
        }
        report(bundles, name, &mut samples);
    }

    // Очищення: усе вже прострочено.
    let later = NOW + u64::from(TTL) + 2 * 3_600;
    let mut samples = Vec::new();
    for _ in 0..5 {
        let start = Instant::now();
        store.sweep(later, 1_000).expect("очищення");
        samples.push(micros(start));
    }
    report(bundles, "sweep_budget_1000", &mut samples);
    store.close(NOW).expect("закриття");
    let _ = std::fs::remove_dir_all(&path);
}

/// Байти на рядок `seen` і `acked` для межі С10.
fn row_bytes(root: &Path, seed: u64) {
    const ROWS: u64 = 100_000;
    const CHURN_BATCH: u64 = 1_000;
    const CHURN_TURNS: u64 = 5;
    let mut rng = TestRng::new(&seed.to_le_bytes());
    let path = root.join("rows");
    let dir = ProfileDir::create_raw(&path, &KEY, 256 * MIB, &mut rng).expect("створення");
    let store = dir.open_store_raw(&KEY, limits(), NOW).expect("відкриття");
    for (name, sql) in [
        (
            "seen",
            format!(
                "INSERT INTO seen (id, until) WITH RECURSIVE n(i) AS \
                 (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {ROWS}) \
                 SELECT randomblob(32), 1800000000 + i FROM n;"
            ),
        ),
        (
            "acked",
            format!(
                "INSERT INTO acked (ack_commit, ack_secret, until) WITH RECURSIVE n(i) AS \
                 (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {ROWS}) \
                 SELECT randomblob(16), randomblob(32), 1800000000 + i FROM n;"
            ),
        ),
    ] {
        let before = store.page_count().expect("сторінки");
        store.execute_raw(&sql).expect("вставка");
        let after = store.page_count().expect("сторінки");
        println!(
            "# bytes_per_row {name}={}",
            (after - before) * qrier_store::PAGE_LEN / ROWS
        );
    }
    // Витіснення звільняє сторінки частково: рядки йдуть за `until`, а ключі випадкові, тому після
    // кількох обертів сторінки заповнені гірше, ніж після вставки. Файл не стискається, отже місце
    // визначає найбільша кількість сторінок.
    for batch in 1..=CHURN_TURNS * ROWS / CHURN_BATCH {
        let until = 1_900_000_000 + batch * CHURN_BATCH;
        store
            .execute_raw(&format!(
                "INSERT INTO seen (id, until) WITH RECURSIVE n(i) AS \
                 (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {CHURN_BATCH}) \
                 SELECT randomblob(32), {until} + i FROM n; \
                 INSERT INTO acked (ack_commit, ack_secret, until) WITH RECURSIVE n(i) AS \
                 (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {CHURN_BATCH}) \
                 SELECT randomblob(16), randomblob(32), {until} + i FROM n; \
                 DELETE FROM seen WHERE id IN (SELECT id FROM seen ORDER BY until LIMIT {CHURN_BATCH}); \
                 DELETE FROM acked WHERE ack_commit IN \
                 (SELECT ack_commit FROM acked ORDER BY until LIMIT {CHURN_BATCH});"
            ))
            .expect("покоління");
        if batch % (ROWS / CHURN_BATCH) == 0 {
            let pages = store.page_count().expect("сторінки");
            println!(
                "# bytes_per_row after_turn={} any={}",
                batch / (ROWS / CHURN_BATCH),
                pages * qrier_store::PAGE_LEN / (2 * ROWS)
            );
        }
    }
    store.close(NOW).expect("закриття");
    let _ = std::fs::remove_dir_all(&path);
}

/// Точка входу; публічна, бо приклад `qrier-ffi` `alloc_reconcile` запускає цей самий бенчмарк зі своїм аллокатором.
pub fn main() {
    let seed: u64 = std::env::args()
        .nth(1)
        .map_or(1, |value| value.parse().expect("seed"));
    let root = std::env::temp_dir().join(format!("qrier-bench-{}", std::process::id()));
    std::fs::create_dir_all(&root).expect("каталог");
    println!(
        "# commit={} tree={} seed={seed} peers={PEERS} addressed_per_mille={ADDRESSED_PER_MILLE}",
        std::env::var("QRIER_COMMIT").unwrap_or_else(|_| "unknown".to_string()),
        std::env::var("QRIER_TREE").unwrap_or_else(|_| "unknown".to_string()),
    );
    println!("# bundles\tmeasurement\tmedian_us\tp95_us\tsamples");
    // Другий аргумент `rows` лишає тільки вимір байтів на рядок.
    if std::env::args().nth(2).as_deref() != Some("rows") {
        for bundles in SIZES {
            run_size(&root, bundles, seed);
        }
    }
    row_bytes(&root, seed);
    let _ = std::fs::remove_dir_all(&root);
}
