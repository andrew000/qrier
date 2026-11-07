//! Коли прибирати сховище. TTL від «вперше побачив» і стелю вже забезпечує `qrier-store` (ADR-0028):
//! тут лише план виклику `Store::sweep`.

/// Параметри очищення. Значення є припущенням автора, симулятор їх не налаштовує окремо.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gc {
    /// Найменший проміжок між викликами, секунди. Записи peer і передач мають зникати за 24 години,
    /// тому проміжок малий порівняно з цією межею.
    pub interval: u64,
    /// Скільки рядків прибирати за раз.
    pub budget: u32,
}

impl Default for Gc {
    fn default() -> Self {
        Self {
            interval: 3_600,
            budget: 256,
        }
    }
}

/// Бюджет наступного очищення, якщо воно вже потрібне. Під час зустрічі очищення не виконується
/// (вимога 16 у `plan-core.md`). Годинник, що пішов назад, очищення не запускає.
#[must_use]
pub const fn gc_due(last_sweep: u64, now: u64, in_meeting: bool, params: &Gc) -> Option<u32> {
    if !in_meeting && now.saturating_sub(last_sweep) >= params.interval {
        Some(params.budget)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARAMS: Gc = Gc {
        interval: 100,
        budget: 7,
    };

    #[test]
    fn interval_boundary_is_exact() {
        assert_eq!(gc_due(1_000, 1_099, false, &PARAMS), None);
        assert_eq!(gc_due(1_000, 1_100, false, &PARAMS), Some(7));
    }

    #[test]
    fn no_sweep_during_a_meeting() {
        assert_eq!(gc_due(0, 1_000_000, true, &PARAMS), None);
    }

    #[test]
    fn clock_going_back_does_not_sweep() {
        assert_eq!(gc_due(1_000, 500, false, &PARAMS), None);
    }

    #[test]
    fn defaults_are_the_decided_ones() {
        assert_eq!(
            Gc::default(),
            Gc {
                interval: 3_600,
                budget: 256
            }
        );
    }
}
