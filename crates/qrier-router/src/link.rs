//! Вибір лінка. На етапі 0 є лише класи `High` і `Low`; повний порядок архітектури потребує транспортів.

use qrier_sync::{Framing, LinkCaps, LinkClass};

const fn rank(caps: &LinkCaps) -> (u8, u32, u32) {
    let (class, budget) = match caps.class {
        LinkClass::High => (1, u32::MAX),
        LinkClass::Low { contact_bytes } => (0, contact_bytes),
    };
    let mtu = match caps.framing {
        Framing::Stream => u32::MAX,
        Framing::Frames { mtu } => mtu as u32,
    };
    (class, budget, mtu)
}

/// Найкращий лінк: `High`, далі більший бюджет контакту, далі більший `mtu`. За повної рівності перший
/// у списку. Порожній список дає `None`.
#[must_use]
pub fn choose_link(links: &[LinkCaps]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for (index, caps) in links.iter().enumerate() {
        if best.is_none_or(|current| rank(caps) > rank(&links[current])) {
            best = Some(index);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn caps(class: LinkClass, framing: Framing) -> LinkCaps {
        LinkCaps {
            framing,
            class,
            transport_id: 0,
        }
    }

    const fn low(contact_bytes: u32, mtu: u16) -> LinkCaps {
        caps(LinkClass::Low { contact_bytes }, Framing::Frames { mtu })
    }

    const HIGH: LinkCaps = caps(LinkClass::High, Framing::Stream);

    #[test]
    fn empty_list_has_no_link() {
        assert_eq!(choose_link(&[]), None);
    }

    #[test]
    fn high_beats_any_low() {
        assert_eq!(choose_link(&[low(u32::MAX, u16::MAX), HIGH]), Some(1));
        assert_eq!(choose_link(&[HIGH, low(u32::MAX, u16::MAX)]), Some(0));
    }

    /// Клас вирішує сам: і бюджет, і `mtu` вузького лінка тут не гірші за широкий.
    #[test]
    fn high_beats_low_with_the_same_budget_and_a_larger_mtu() {
        let high = caps(LinkClass::High, Framing::Frames { mtu: 100 });
        assert_eq!(choose_link(&[low(u32::MAX, 900), high]), Some(1));
        assert_eq!(choose_link(&[high, low(u32::MAX, 900)]), Some(0));
    }

    #[test]
    fn larger_budget_goes_before_larger_mtu() {
        assert_eq!(choose_link(&[low(100, 900), low(200, 100)]), Some(1));
    }

    #[test]
    fn larger_mtu_breaks_the_tie_and_a_stream_beats_frames() {
        assert_eq!(choose_link(&[low(100, 100), low(100, 900)]), Some(1));
        let stream = caps(LinkClass::Low { contact_bytes: 100 }, Framing::Stream);
        assert_eq!(choose_link(&[low(100, u16::MAX), stream]), Some(1));
    }

    #[test]
    fn full_tie_keeps_the_first() {
        assert_eq!(choose_link(&[low(100, 100), low(100, 100)]), Some(0));
    }
}
