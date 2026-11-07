//! Порядок усередині класу й пріоритету з урахуванням бюджету контакту (ADR-0053). Гіпотеза: симулятор
//! порівняє її з порядком за надходженням. Клас 64 KiB лишає правило сесії (ADR-0048).

use qrier_bundle::MAX_TTL_SECONDS;
use qrier_sync::LinkClass;

const HOUR: u64 = 3_600;
/// Молодші розряди відведено залишку TTL у годинах: найбільший TTL їх не переповнює.
const TTL_BITS: u32 = 12;
const TTL_MASK: u64 = (1 << TTL_BITS) - 1;

/// Менше значення йде раніше. На `Low` спершу менші класи, за рівності менший залишок TTL, бо вузький
/// контакт може скінчитися раніше; на `High` лише залишок TTL. Залишок оцінено за `created_at` із
/// заголовка: справжній відлік TTL іде від «вперше побачив» і в кандидата його немає.
#[must_use]
pub fn order_of(size: u32, created_at: u64, link: LinkClass, now: u64) -> u16 {
    let end = created_at.saturating_add(u64::from(MAX_TTL_SECONDS));
    let left = end.saturating_sub(now) / HOUR;
    let ttl = left.min(TTL_MASK);
    let rank = match link {
        LinkClass::Low { .. } => u64::from(size_rank(size)),
        LinkClass::High => 0,
    };
    u16::try_from(rank << TTL_BITS | ttl).unwrap_or(u16::MAX)
}

const fn size_rank(size: u32) -> u8 {
    if size <= 1_024 {
        0
    } else if size <= 4_096 {
        1
    } else if size <= 16_384 {
        2
    } else {
        3
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const LOW: LinkClass = LinkClass::Low {
        contact_bytes: 62_500,
    };

    #[test]
    fn narrow_link_sends_smaller_classes_first() {
        let order = |size| order_of(size, NOW, LOW, NOW);
        assert!(order(1_024) < order(4_096));
        assert!(order(4_096) < order(16_384));
        assert!(order(16_384) < order(65_536));
    }

    #[test]
    fn narrow_link_prefers_the_class_over_the_age() {
        let old_large = order_of(4_096, NOW - 6 * 86_400, LOW, NOW);
        let new_small = order_of(1_024, NOW, LOW, NOW);
        assert!(new_small < old_large);
    }

    #[test]
    fn within_a_class_the_shorter_ttl_goes_first() {
        for link in [LOW, LinkClass::High] {
            let older = order_of(1_024, NOW - 2 * 3_600, link, NOW);
            let newer = order_of(1_024, NOW - 3_600, link, NOW);
            assert!(older < newer);
        }
    }

    #[test]
    fn wide_link_ignores_the_class() {
        for size in [1_024, 4_096, 16_384, 65_536] {
            assert_eq!(
                order_of(size, NOW, LinkClass::High, NOW),
                order_of(1_024, NOW, LinkClass::High, NOW)
            );
        }
    }

    #[test]
    fn ttl_left_is_counted_in_hours_from_the_largest_ttl() {
        let hours = u16::try_from(MAX_TTL_SECONDS / 3_600).unwrap();
        assert_eq!(order_of(1_024, NOW, LinkClass::High, NOW), hours);
        assert_eq!(
            order_of(1_024, NOW - 3_600, LinkClass::High, NOW),
            hours - 1
        );
        assert_eq!(order_of(1_024, 0, LinkClass::High, NOW), 0);
    }

    /// Час із заголовка чужий: значення з майбутнього обмежене своїм полем і не чіпає клас.
    #[test]
    fn creation_time_from_the_future_stays_within_its_field() {
        let far = order_of(1_024, u64::MAX, LOW, NOW);
        assert_eq!(far, 0x0fff);
        assert!(far < order_of(4_096, 0, LOW, NOW));
    }

    #[test]
    fn largest_ttl_fits_its_field() {
        assert!(u64::from(MAX_TTL_SECONDS) / HOUR <= TTL_MASK);
    }

    #[test]
    fn class_ranks_are_exact() {
        for (size, rank) in [
            (1_024, 0),
            (1_025, 1),
            (4_096, 1),
            (4_097, 2),
            (16_384, 2),
            (16_385, 3),
            (65_536, 3),
        ] {
            assert_eq!(size_rank(size), rank, "{size}");
        }
    }
}
