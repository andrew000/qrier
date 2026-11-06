//! Лічильники доказів на одну сесію (`docs/plan-sync.md` §13). Ротація `ephemeral_id` і нове
//! рукостискання їх обнуляють: це обмежує шкоду, але не усуває її (ADR-0027).

/// Скільки доказів приймається за сесію від чужого.
pub const STRANGER_PROOFS: u32 = 256;
/// Скільки доказів приймається за сесію від контакту.
pub const CONTACT_PROOFS: u32 = 4_096;
/// Скільки доказів без дії терпить сесія від чужого.
pub const STRANGER_IDLE_PROOFS: u32 = 64;
/// Скільки доказів без дії терпить сесія від контакту.
pub const CONTACT_IDLE_PROOFS: u32 = 1_024;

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
    fn proofs_that_removed_something_are_not_idle() {
        let mut quota = ProofQuota::new(false);
        assert!(!quota.record(1_000, 1_000));
        assert!(!quota.record(STRANGER_IDLE_PROOFS as usize, 0));
        // Варіанти: один доказ видалив кілька bundle, це не робить інші докази дієвими назавжди.
        assert!(!quota.record(1, 5));
        assert!(quota.record(1, 0));
    }
}
