//! Слід контактів: коли кожна пара вузлів була в радіусі. Будується окремо від протоколу, тому всі
//! стратегії одного зерна бачать однакові контакти.

use std::collections::{BTreeMap, BTreeSet};

use crate::draw::TestRng;
use crate::mobility::{Point, World};
use crate::scenario::{Mobility, Scenario};

/// Контакт пари: `a < b`, час у секундах від початку прогону, `end` не входить.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Contact {
    /// Початок.
    pub start: u64,
    /// Менший номер вузла.
    pub a: u32,
    /// Більший номер вузла.
    pub b: u32,
    /// Кінець: перший крок поза радіусом або кінець прогону.
    pub end: u64,
}

impl Contact {
    /// Тривалість, секунди.
    #[must_use]
    pub const fn duration(&self) -> u64 {
        self.end - self.start
    }
}

/// Слід і його опис.
#[derive(Clone, Debug)]
pub struct Trace {
    /// Контакти за часом початку, далі за парою.
    pub contacts: Vec<Contact>,
    /// Кластери моделі «дім/робота».
    pub clusters: Option<crate::mobility::Clusters>,
    /// Тегований SHA-256 сліду: записується в маніфест.
    pub hash: [u8; 32],
    /// Середня відносна швидкість пари `E[V*]`, м/с, за кроками сліду: лише для RWP, для V1.
    pub mean_relative_speed: Option<f64>,
    /// Тегований SHA-256 лише контактів між чесними вузлами (S5): збігається з `hash` сліду без спамерів, тож
    /// доводить, що порівняння з S1 парне.
    pub honest_hash: Option<[u8; 32]>,
}

/// Пари в радіусі: сітка з коміркою в радіус, тому сусід лежить у тій самій або суміжній комірці.
fn pairs_in_range(positions: &[Point], range: f64) -> BTreeSet<(u32, u32)> {
    let mut cells: BTreeMap<(i64, i64), Vec<u32>> = BTreeMap::new();
    for (node, point) in (0u32..).zip(positions) {
        // Координати в межах району, тому переповнення немає.
        #[allow(clippy::cast_possible_truncation)]
        let cell = (
            (point.x / range).floor() as i64,
            (point.y / range).floor() as i64,
        );
        cells.entry(cell).or_default().push(node);
    }
    let mut pairs = BTreeSet::new();
    for (&(cx, cy), members) in &cells {
        for dx in -1..=1 {
            for dy in -1..=1 {
                let Some(others) = cells.get(&(cx + dx, cy + dy)) else {
                    continue;
                };
                for &a in members {
                    for &b in others {
                        if a < b {
                            let (pa, pb) = (positions[a as usize], positions[b as usize]);
                            if (pa.x - pb.x).hypot(pa.y - pb.y) <= range {
                                pairs.insert((a, b));
                            }
                        }
                    }
                }
            }
        }
    }
    pairs
}

/// Будує слід: рух кроками `step_s`, контакт є відрізком кроків, на яких пара в радіусі.
#[must_use]
pub fn build(scenario: &Scenario, rng: &mut TestRng) -> Trace {
    build_with(scenario, rng, &mut crate::draw::stream(0, "spammers", 0))
}

/// Те саме, а спамери S5 рухаються від окремого генератора `spammers`: слід чесних вузлів від них не
/// залежить. Спамери мають номери від `scenario.nodes`.
#[must_use]
pub fn build_with(scenario: &Scenario, rng: &mut TestRng, spammers: &mut TestRng) -> Trace {
    if let Mobility::Script(script) = &scenario.mobility {
        let mut contacts: Vec<Contact> = script
            .contacts
            .iter()
            .map(|&[a, b, start, end]| {
                let (a, b) = (
                    u32::try_from(a.min(b)).unwrap_or(u32::MAX),
                    u32::try_from(a.max(b)).unwrap_or(u32::MAX),
                );
                Contact {
                    start,
                    a,
                    b,
                    end: end.min(scenario.run.duration_s),
                }
            })
            .collect();
        contacts.sort_unstable();
        return finish(contacts, None);
    }
    let mut world = World::new(scenario, rng);
    let mut spam_world = scenario.variants.spammers.and_then(|spam| {
        world
            .clusters()
            .map(|clusters| World::joining(scenario, clusters, spam.count, spammers))
    });
    // Межа островів S4 до злиття: пари з різних боків контакту не мають.
    #[allow(clippy::cast_precision_loss)]
    let wall = scenario.variants.islands.map(|islands| {
        (
            scenario.area.side_m,
            islands.merge_day * crate::scenario::DAY,
        )
    });
    let step = scenario.run.step_s;
    // Крок і тривалість у секундах точно подаються в f64.
    #[allow(clippy::cast_precision_loss)]
    let dt = step as f64;
    let range = scenario.radio.range_m;
    // Пара → (початок, останній крок у радіусі). Контакт закривається, коли пара поза радіусом довше за
    // гістерезис; кінцем вважається момент, коли вона вийшла з радіуса (РС9 (а), ADR-0056).
    let hysteresis = scenario.radio.hysteresis_s;
    let mut open: BTreeMap<(u32, u32), (u64, u64)> = BTreeMap::new();
    let mut contacts = Vec::new();
    let mut relative = (0.0_f64, 0_u64);
    let mut t = 0;
    loop {
        let mut positions = world.positions();
        if let Some(spam) = &spam_world {
            positions.extend(spam.positions());
        }
        let mut now = pairs_in_range(&positions, range);
        if let Some((side, merge)) = wall
            && t < merge
        {
            now.retain(|&(a, b)| {
                (positions[a as usize].x < side) == (positions[b as usize].x < side)
            });
        }
        let ended: Vec<(u32, u32)> = open
            .iter()
            .filter(|(pair, (_, last))| !now.contains(pair) && t - last > hysteresis)
            .map(|(pair, _)| *pair)
            .collect();
        for pair in ended {
            if let Some((start, last)) = open.remove(&pair) {
                contacts.push(Contact {
                    start,
                    a: pair.0,
                    b: pair.1,
                    end: last + step,
                });
            }
        }
        for pair in now {
            open.entry(pair).or_insert((t, t)).1 = t;
        }
        if let Some(velocities) = world.velocities() {
            for (i, a) in velocities.iter().enumerate() {
                for b in &velocities[i + 1..] {
                    relative.0 += (a.x - b.x).hypot(a.y - b.y);
                    relative.1 += 1;
                }
            }
        }
        t += step;
        if t >= scenario.run.duration_s {
            break;
        }
        world.advance(dt, rng);
        if let Some(spam) = &mut spam_world {
            spam.advance(dt, spammers);
        }
    }
    let end = scenario.run.duration_s;
    for ((a, b), (start, last)) in open {
        contacts.push(Contact {
            start,
            a,
            b,
            end: (last + step).min(end),
        });
    }
    contacts.sort_unstable();
    let honest_hash = spam_world.is_some().then(|| {
        let n = u32::try_from(scenario.nodes).unwrap_or(u32::MAX);
        let honest: Vec<Contact> = contacts
            .iter()
            .filter(|contact| contact.b < n)
            .copied()
            .collect();
        finish(honest, None).hash
    });
    let mut trace = finish(contacts, world.clusters().cloned());
    trace.honest_hash = honest_hash;
    // Кількість пар у межах 2^53: дійсне подання точне.
    #[allow(clippy::cast_precision_loss)]
    {
        trace.mean_relative_speed = (relative.1 > 0).then(|| relative.0 / relative.1 as f64);
    }
    trace
}

fn finish(contacts: Vec<Contact>, clusters: Option<crate::mobility::Clusters>) -> Trace {
    // Тегований SHA-256 (ADR-0001; до 2026-11-25 — BLAKE3 derive_key) над конкатенацією контактів.
    let mut bytes = Vec::new();
    for contact in &contacts {
        bytes.extend_from_slice(&contact.start.to_le_bytes());
        bytes.extend_from_slice(&contact.a.to_le_bytes());
        bytes.extend_from_slice(&contact.b.to_le_bytes());
        bytes.extend_from_slice(&contact.end.to_le_bytes());
    }
    Trace {
        contacts,
        clusters,
        hash: qrier_crypto::hash::tagged("qrier-sim 2026-11-25 contact trace v1", &[&bytes]),
        mean_relative_speed: None,
        honest_hash: None,
    }
}

/// Чи мала пара прямий контакт, що перетинає `[from, to)`.
#[must_use]
pub fn met_between(contacts: &[Contact], a: u32, b: u32, from: u64, to: u64) -> bool {
    let (a, b) = if a < b { (a, b) } else { (b, a) };
    contacts
        .iter()
        .any(|contact| contact.a == a && contact.b == b && contact.start < to && contact.end > from)
}
