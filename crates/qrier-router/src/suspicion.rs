//! Чи ACK-статистика контакта забороняє віддавати йому останню копію (ADR-0058). Значення є гіпотезою,
//! їх перевіряє сценарій S8: межа 24 години занижує частку й чесного контакта.

use qrier_store::ContactStats;

/// Правило підозри.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suspicion {
    /// Скільки передач має бути закрито, щоб судити про контакт.
    pub min_settled: u64,
    /// Найменша допустима частка підтверджених серед закритих, відсотки.
    pub min_percent: u64,
}

impl Default for Suspicion {
    fn default() -> Self {
        Self {
            min_settled: 20,
            min_percent: 10,
        }
    }
}

/// Чи контакт підозрілий: закрито досить передач, а частка підтверджених нижча за межу.
#[must_use]
pub const fn is_suspect(stats: &ContactStats, rule: &Suspicion) -> bool {
    let settled = stats.confirmed.saturating_add(stats.expired);
    settled >= rule.min_settled
        && stats.confirmed.saturating_mul(100) < settled.saturating_mul(rule.min_percent)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: Suspicion = Suspicion {
        min_settled: 20,
        min_percent: 10,
    };

    const fn stats(handed: u64, confirmed: u64, expired: u64) -> ContactStats {
        ContactStats {
            handed,
            confirmed,
            expired,
        }
    }

    #[test]
    fn too_few_settled_says_nothing() {
        assert!(!is_suspect(&stats(100, 0, 19), &RULE));
        assert!(is_suspect(&stats(100, 0, 20), &RULE));
    }

    #[test]
    fn open_hand_overs_do_not_count() {
        assert!(!is_suspect(&stats(1_000, 0, 0), &RULE));
    }

    #[test]
    fn share_boundary_is_exact() {
        assert!(!is_suspect(&stats(20, 2, 18), &RULE));
        assert!(is_suspect(&stats(21, 2, 19), &RULE));
    }

    #[test]
    fn confirmed_count_towards_the_settled() {
        assert!(!is_suspect(&stats(19, 10, 9), &RULE));
        assert!(!is_suspect(&stats(20, 19, 1), &RULE));
    }

    #[test]
    fn huge_counters_do_not_wrap() {
        assert!(is_suspect(&stats(u64::MAX, 0, u64::MAX), &RULE));
        assert!(is_suspect(&stats(u64::MAX, 1, u64::MAX), &RULE));
        assert!(!is_suspect(&stats(u64::MAX, u64::MAX, 0), &RULE));
    }

    #[test]
    fn defaults_are_the_decided_ones() {
        assert_eq!(Suspicion::default(), RULE);
    }
}
