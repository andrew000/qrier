//! Лічильники на одну сесію (`docs/plan-sync.md` §13, ADR-0044). Ротація `ephemeral_id` і нове
//! рукостискання їх обнуляють: це обмежує шкоду, але не усуває її (ADR-0027).

use std::collections::BTreeMap;

/// Скільки доказів приймається за сесію від чужого.
pub const STRANGER_PROOFS: u32 = 256;
/// Скільки доказів приймається за сесію від контакту.
pub const CONTACT_PROOFS: u32 = 4_096;
/// Скільки доказів без дії терпить сесія від чужого.
pub const STRANGER_IDLE_PROOFS: u32 = 64;
/// Скільки доказів без дії терпить сесія від контакту.
pub const CONTACT_IDLE_PROOFS: u32 = 1_024;

/// Скільки варіантів одного `ack_commit` приймається за сесію від чужого.
pub const STRANGER_VARIANTS: u32 = 2;
/// Скільки варіантів одного `ack_commit` приймається за сесію від контакту.
pub const CONTACT_VARIANTS: u32 = 8;
/// Скільки bundle одного `dest_tag` приймається за сесію від чужого.
pub const STRANGER_TAG_BUNDLES: u32 = 50;
/// Скільки bundle одного `dest_tag` приймається за сесію від контакту.
pub const CONTACT_TAG_BUNDLES: u32 = 500;
/// Скільки перших повідомлень іде до `Event::Mine` за сесію (ADR-0007).
pub const INITIATIONS: u32 = 8;
/// Скільки перевірок доказу роботи виконується за сесію на вузькому лінку.
pub const POW_CHECKS_LOW: u32 = 8;
/// Скільки перевірок доказу роботи виконується за сесію на широкому лінку.
pub const POW_CHECKS_HIGH: u32 = 64;

/// Що робити з новим повідомленням доказів.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Admitted {
    /// Скільки доказів застосувати.
    pub(crate) count: usize,
    /// Чи лічити порушення.
    pub(crate) violation: bool,
}

/// Лічильники доказів.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProofQuota {
    limit: u32,
    idle_limit: u32,
    seen: u32,
    idle: u32,
    idle_exhausted: bool,
}

impl ProofQuota {
    pub(crate) const fn new(contact: bool) -> Self {
        Self {
            limit: if contact {
                CONTACT_PROOFS
            } else {
                STRANGER_PROOFS
            },
            idle_limit: if contact {
                CONTACT_IDLE_PROOFS
            } else {
                STRANGER_IDLE_PROOFS
            },
            seen: 0,
            idle: 0,
            idle_exhausted: false,
        }
    }

    /// Рахує докази нового повідомлення. Понад межу вони відкидаються, а чесний вузол межі не
    /// перевищує, бо знає її заздалегідь.
    pub(crate) fn admit(&mut self, count: usize) -> Admitted {
        if self.idle_exhausted {
            return Admitted {
                count: 0,
                violation: false,
            };
        }
        let room = self.limit - self.seen;
        let wanted = u32::try_from(count).unwrap_or(u32::MAX);
        let taken = wanted.min(room);
        self.seen += taken;
        Admitted {
            count: taken as usize,
            violation: taken < wanted,
        }
    }

    /// Рахує докази, що нічого не видалили. Чесний ретранслятор теж надсилає такі докази, бо не
    /// знає чужого сховища, тому межа дає одне порушення на сесію, а решта доказів уже не застосовується.
    pub(crate) fn record(&mut self, applied: usize, removed: u32) -> bool {
        let applied = u32::try_from(applied).unwrap_or(u32::MAX);
        self.idle = self.idle.saturating_add(applied.saturating_sub(removed));
        if self.idle > self.idle_limit && !self.idle_exhausted {
            self.idle_exhausted = true;
            return true;
        }
        false
    }
}

/// Лічильники bundle, що приймаються.
#[derive(Debug)]
pub(crate) struct BundleQuota {
    variants_limit: u32,
    tag_limit: u32,
    pow_limit: u32,
    ack_bundle_limit: u32,
    ack_bundles: u32,
    variants: BTreeMap<[u8; 16], u32>,
    tags: BTreeMap<[u8; 16], u32>,
    pow: u32,
    initiations: u32,
}

impl BundleQuota {
    pub(crate) const fn new(contact: bool, pow_limit: u32) -> Self {
        Self {
            variants_limit: if contact {
                CONTACT_VARIANTS
            } else {
                STRANGER_VARIANTS
            },
            tag_limit: if contact {
                CONTACT_TAG_BUNDLES
            } else {
                STRANGER_TAG_BUNDLES
            },
            pow_limit,
            ack_bundle_limit: if contact {
                CONTACT_PROOFS
            } else {
                STRANGER_PROOFS
            },
            ack_bundles: 0,
            variants: BTreeMap::new(),
            tags: BTreeMap::new(),
            pow: 0,
            initiations: 0,
        }
    }

    /// Рахує bundle за заголовком: `false` означає межу варіантів або тега. Відхилений не лічиться,
    /// інакше порушення одного лічильника з'їдало б місце іншого. У bundle підтвердження зобов'язання
    /// немає, тому варіантів у нього теж немає.
    pub(crate) fn admit_header(
        &mut self,
        ack_commit: Option<&[u8; 16]>,
        dest_tag: Option<&[u8; 16]>,
    ) -> bool {
        let variants =
            ack_commit.map_or(0, |commit| self.variants.get(commit).copied().unwrap_or(0));
        let tags = dest_tag.map_or(0, |tag| self.tags.get(tag).copied().unwrap_or(0));
        if variants >= self.variants_limit || tags >= self.tag_limit {
            return false;
        }
        if let Some(commit) = ack_commit {
            self.variants.insert(*commit, variants + 1);
        }
        if let Some(tag) = dest_tag {
            self.tags.insert(*tag, tags + 1);
        }
        true
    }

    /// Чи можна прийняти ще один bundle підтвердження. Лічильник окремий від `Acks`: кур'єр надсилає
    /// їх незалежно від своїх доказів, а більшість нічого не видаляє, бо лише проходить через вузол.
    pub(crate) const fn admit_ack_bundle(&mut self) -> bool {
        if self.ack_bundles >= self.ack_bundle_limit {
            return false;
        }
        self.ack_bundles += 1;
        true
    }

    /// Чи можна виконати ще одну перевірку доказу роботи.
    pub(crate) const fn admit_pow(&mut self) -> bool {
        if self.pow >= self.pow_limit {
            return false;
        }
        self.pow += 1;
        true
    }

    /// Чи можна віддати ще одне перше повідомлення до `Event::Mine`.
    pub(crate) const fn admit_initiation(&mut self) -> bool {
        if self.initiations >= INITIATIONS {
            return false;
        }
        self.initiations += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proofs_beyond_the_limit_are_dropped_with_a_violation() {
        for (contact, limit) in [(false, STRANGER_PROOFS), (true, CONTACT_PROOFS)] {
            let mut quota = ProofQuota::new(contact);
            let exact = limit as usize - 1;
            assert_eq!(
                quota.admit(exact),
                Admitted {
                    count: exact,
                    violation: false
                }
            );
            assert_eq!(
                quota.admit(1),
                Admitted {
                    count: 1,
                    violation: false
                }
            );
            assert_eq!(
                quota.admit(1),
                Admitted {
                    count: 0,
                    violation: true
                }
            );
            let mut quota = ProofQuota::new(contact);
            assert_eq!(
                quota.admit(limit as usize + 5),
                Admitted {
                    count: limit as usize,
                    violation: true
                }
            );
        }
    }

    #[test]
    fn idle_limit_counts_once_and_stops_further_proofs() {
        for (contact, limit) in [(false, STRANGER_IDLE_PROOFS), (true, CONTACT_IDLE_PROOFS)] {
            let mut quota = ProofQuota::new(contact);
            assert!(!quota.record(limit as usize, 0));
            assert_eq!(quota.admit(1).count, 1);
            assert!(quota.record(1, 0));
            assert!(!quota.record(100, 0));
            assert_eq!(
                quota.admit(10),
                Admitted {
                    count: 0,
                    violation: false
                }
            );
        }
    }

    #[test]
    fn variants_of_one_commit_stop_at_the_limit_for_each_kind_of_peer() {
        for (contact, limit) in [(false, STRANGER_VARIANTS), (true, CONTACT_VARIANTS)] {
            let mut quota = BundleQuota::new(contact, 0);
            for index in 0..limit {
                assert!(quota.admit_header(Some(&[1; 16]), Some(&[index as u8; 16])));
            }
            assert!(!quota.admit_header(Some(&[1; 16]), Some(&[99; 16])));
            // Інше зобов'язання не зачеплено.
            assert!(quota.admit_header(Some(&[2; 16]), Some(&[98; 16])));
        }
    }

    #[test]
    fn bundles_of_one_tag_stop_at_the_limit_for_each_kind_of_peer() {
        for (contact, limit) in [(false, STRANGER_TAG_BUNDLES), (true, CONTACT_TAG_BUNDLES)] {
            let mut quota = BundleQuota::new(contact, 0);
            for index in 0..limit {
                let commit = [index.to_le_bytes()[0], index.to_le_bytes()[1], 0, 0];
                let commit: [u8; 16] = core::array::from_fn(|i| commit[i % 4]);
                assert!(quota.admit_header(Some(&commit), Some(&[1; 16])));
            }
            assert!(!quota.admit_header(Some(&[0xff; 16]), Some(&[1; 16])));
            assert!(quota.admit_header(Some(&[0xff; 16]), Some(&[2; 16])));
        }
    }

    #[test]
    fn a_refused_bundle_does_not_consume_the_other_counter() {
        let mut quota = BundleQuota::new(false, 0);
        for _ in 0..STRANGER_VARIANTS {
            assert!(quota.admit_header(Some(&[1; 16]), Some(&[1; 16])));
        }
        for _ in 0..100 {
            assert!(!quota.admit_header(Some(&[1; 16]), Some(&[1; 16])));
        }
        assert_eq!(quota.tags[&[1; 16]], STRANGER_VARIANTS);
        // Те саме в інший бік: межа тега не лічить варіант.
        let mut quota = BundleQuota::new(false, 0);
        for index in 0..STRANGER_TAG_BUNDLES {
            assert!(quota.admit_header(Some(&[index as u8; 16]), Some(&[1; 16])));
        }
        assert!(!quota.admit_header(Some(&[0xee; 16]), Some(&[1; 16])));
        assert!(!quota.variants.contains_key(&[0xee; 16]));
    }

    #[test]
    fn my_own_tag_has_no_limit() {
        let mut quota = BundleQuota::new(false, 0);
        for index in 0..=STRANGER_TAG_BUNDLES {
            let commit: [u8; 16] = core::array::from_fn(|i| index.to_le_bytes()[i % 4]);
            assert!(quota.admit_header(Some(&commit), None));
        }
        assert!(quota.tags.is_empty());
    }

    #[test]
    fn an_ack_bundle_has_no_variants() {
        let mut quota = BundleQuota::new(false, 0);
        for index in 0..STRANGER_TAG_BUNDLES {
            assert!(quota.admit_header(None, Some(&[1; 16])), "{index}");
        }
        assert!(quota.variants.is_empty());
    }

    #[test]
    fn ack_bundles_stop_at_the_limit_for_each_kind_of_peer() {
        for (contact, limit) in [(false, STRANGER_PROOFS), (true, CONTACT_PROOFS)] {
            let mut quota = BundleQuota::new(contact, 0);
            for _ in 0..limit {
                assert!(quota.admit_ack_bundle());
            }
            assert!(!quota.admit_ack_bundle());
        }
    }

    #[test]
    fn pow_and_initiation_counters_stop_exactly() {
        let mut quota = BundleQuota::new(false, POW_CHECKS_LOW);
        for _ in 0..POW_CHECKS_LOW {
            assert!(quota.admit_pow());
        }
        assert!(!quota.admit_pow());
        for _ in 0..INITIATIONS {
            assert!(quota.admit_initiation());
        }
        assert!(!quota.admit_initiation());
    }

    #[test]
    fn proofs_that_removed_something_are_not_idle() {
        let mut quota = ProofQuota::new(false);
        assert!(!quota.record(1_000, 1_000));
        assert!(!quota.record(STRANGER_IDLE_PROOFS as usize, 0));
        // Варіанти: один доказ видалив кілька bundle, це не робить інші докази дієвими назавжди.
        assert!(!quota.record(1, 5));
        assert!(quota.record(1, 0));
    }
}
