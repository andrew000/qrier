//! Стартові копії й TTL за видом bundle (архітектура, «Spray-and-wait стартові параметри»).

use qrier_bundle::Kind;

const DAY: u32 = 86_400;

/// Скільки копій створює відправник. `None`: архітектура цього виду не задає, і на етапі 0 вузол таких
/// bundle не створює. ACK не має значення в архітектурі: 8 є припущенням (ADR-0052).
#[must_use]
pub const fn initial_copies(kind: Kind) -> Option<u8> {
    match kind {
        Kind::Direct | Kind::Ack => Some(8),
        Kind::Group => Some(16),
        Kind::Channel | Kind::PreKeyBundle | Kind::Control => None,
    }
}

/// TTL у секундах. `None`: архітектура цього виду не задає.
#[must_use]
pub const fn ttl_of(kind: Kind) -> Option<u32> {
    match kind {
        Kind::Direct | Kind::Group => Some(7 * DAY),
        Kind::Channel => Some(3 * DAY),
        Kind::Ack => Some(2 * DAY),
        Kind::PreKeyBundle | Kind::Control => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_follow_the_architecture() {
        assert_eq!(initial_copies(Kind::Direct), Some(8));
        assert_eq!(initial_copies(Kind::Group), Some(16));
        assert_eq!(initial_copies(Kind::Ack), Some(8));
        for kind in [Kind::Channel, Kind::PreKeyBundle, Kind::Control] {
            assert_eq!(initial_copies(kind), None);
        }
    }

    #[test]
    fn ttl_follows_the_architecture() {
        assert_eq!(ttl_of(Kind::Direct), Some(604_800));
        assert_eq!(ttl_of(Kind::Group), Some(604_800));
        assert_eq!(ttl_of(Kind::Channel), Some(259_200));
        assert_eq!(ttl_of(Kind::Ack), Some(172_800));
        for kind in [Kind::PreKeyBundle, Kind::Control] {
            assert_eq!(ttl_of(kind), None);
        }
    }

    #[test]
    fn no_kind_starts_above_the_store_limit() {
        for kind in [Kind::Direct, Kind::Group, Kind::Ack] {
            assert!(initial_copies(kind).unwrap() <= qrier_store::MAX_COPIES);
        }
    }
}
