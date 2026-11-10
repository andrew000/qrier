//! Вибір наступного bundle і вартість повідомлень на лінку, без стану сесії (ADR-0043).

use std::collections::{BTreeSet, VecDeque};

use qrier_bundle::Frame;

use crate::framing::Framing;

/// Менші за це bundle вважаються дрібними: класи 1, 4 і 16 KiB (ADR-0048).
pub const LARGE_BUNDLE: u32 = 64 * 1024;
/// Найвищий локальний пріоритет, що вважається терміновим для правила великих bundle.
const URGENT_PRIORITY: u8 = 2;

const NOISE_TAG: usize = 16;
const LEN_PREFIX: usize = 2;
const CHUNK_HEADER: usize = crate::wire::CHUNK_HEADER_LEN;

/// Чому bundle стоїть у черзі: збіг фільтра йде першим, далі класи ретрансляції.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OfferClass {
    /// Збіг із фільтром адресата.
    Match,
    /// Ретрансляція для контактів.
    Contact,
    /// Решта ретрансляції.
    Rest,
}

/// Bundle, готовий до передачі.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer {
    /// Внутрішній номер у сховищі.
    pub rid: i64,
    /// Клас.
    pub class: OfferClass,
    /// Локальний пріоритет.
    pub priority: u8,
    /// Байтів класу.
    pub size: u32,
    /// Скільки копій передати; для збігу 0: це не копія, а bundle для адресата (ADR-0063).
    pub give: u8,
    /// Скільки копій лишиться після підтвердження; `None`, якщо лічильник не змінюється.
    pub keep: Option<u8>,
    /// Порядок усередині класу й пріоритету: менший раніше.
    pub order: u16,
}

/// Байти одного Noise-повідомлення на лінку.
pub(crate) fn message_cost(plain: usize, framing: Framing) -> u64 {
    let sealed = plain + NOISE_TAG;
    let wire = match framing {
        Framing::Stream => sealed + LEN_PREFIX,
        Framing::Frames { mtu } => {
            let payload = usize::from(mtu).saturating_sub(Frame::HEADER_LEN).max(1);
            sealed + Frame::HEADER_LEN * sealed.div_ceil(payload)
        }
    };
    wire as u64
}

/// Байти передачі bundle на лінку разом із заголовками частин.
pub(crate) fn transfer_cost(size: u32, framing: Framing, chunk_len: usize) -> u64 {
    let size = size as usize;
    let whole = size / chunk_len;
    let rest = size % chunk_len;
    let mut cost = whole as u64 * message_cost(chunk_len + CHUNK_HEADER, framing);
    if rest > 0 {
        cost += message_cost(rest + CHUNK_HEADER, framing);
    }
    cost
}

/// Найменший залишок контакту, за якого великий bundle ще починається: 1,5 вартості вгору.
pub(crate) const fn start_threshold(cost: u64) -> u64 {
    (cost * 3).div_ceil(2)
}

/// Скільки доказів уміщується в `room` байтів лінка, щонайбільше `limit`.
pub(crate) fn proofs_fitting(room: u64, limit: usize, framing: Framing) -> usize {
    (1..=limit)
        .rev()
        .find(|count| message_cost(2 + count * crate::wire::PROOF_LEN, framing) <= room)
        .unwrap_or(0)
}

/// Черга передачі: упорядкована за класом, далі за локальним пріоритетом, далі за порядком із
/// рішення політики, далі за порядком надходження.
#[derive(Debug, Default)]
pub(crate) struct Queue {
    items: VecDeque<Offer>,
    known: BTreeSet<i64>,
    foreign_refused: bool,
    deferred: u32,
}

impl Queue {
    /// Додає пропозиції. Bundle, що вже був у черзі, не додається вдруге: збіг фільтра йде раніше за
    /// ретрансляцію, бо команди виконуються за порядком.
    pub(crate) fn extend(&mut self, offers: impl IntoIterator<Item = Offer>) {
        for offer in offers {
            if self.foreign_refused && offer.class != OfferClass::Match {
                continue;
            }
            if self.known.insert(offer.rid) {
                self.items.push_back(offer);
            }
        }
        self.items
            .make_contiguous()
            .sort_by_key(|offer| (offer.class, offer.priority, offer.order));
    }

    /// Співрозмовник не має місця: ретрансляція цієї зустрічі втрачає сенс, а збіги фільтра лишаються.
    pub(crate) fn refuse_foreign(&mut self) {
        self.foreign_refused = true;
        self.items.retain(|offer| offer.class == OfferClass::Match);
    }

    pub(crate) fn clear(&mut self) {
        self.items.clear();
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Скільки великих bundle пропущено до кращого лінка.
    pub(crate) const fn deferred(&self) -> u32 {
        self.deferred
    }

    /// Наступний bundle. `remaining` є залишком контакту на `Low` і `None` на `High`: там правила
    /// великих bundle немає. `cost` дає вартість bundle на лінку.
    pub(crate) fn next(
        &mut self,
        remaining: Option<u64>,
        cost: impl Fn(u32) -> u64,
    ) -> Option<Offer> {
        let Some(remaining) = remaining else {
            return self.items.pop_front();
        };
        let urgent = self
            .items
            .iter()
            .any(|offer| offer.size < LARGE_BUNDLE && offer.priority <= URGENT_PRIORITY);
        let mut index = 0;
        while let Some(offer) = self.items.get(index).copied() {
            if offer.size < LARGE_BUNDLE {
                return self.items.remove(index);
            }
            if urgent {
                index += 1;
            } else if remaining >= start_threshold(cost(offer.size)) {
                return self.items.remove(index);
            } else {
                // Залишок лише зменшується, тож на цій зустрічі цей bundle вже не почнеться.
                self.items.remove(index);
                self.deferred += 1;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLE: Framing = Framing::Frames { mtu: 509 };
    const BLE_SMALL: Framing = Framing::Frames { mtu: 244 };
    const LOW_CHUNK: usize = 4_088;

    fn offer(rid: i64, class: OfferClass, priority: u8, size: u32) -> Offer {
        Offer {
            rid,
            class,
            priority,
            size,
            give: 1,
            keep: None,
            order: 0,
        }
    }

    fn cost(size: u32) -> u64 {
        transfer_cost(size, BLE, LOW_CHUNK)
    }

    #[test]
    fn transfer_costs_match_the_published_table() {
        assert_eq!(cost(1_024), 1_069);
        assert_eq!(cost(4_096), 4_214);
        assert_eq!(cost(16_384), 16_763);
        assert_eq!(cost(65_536), 66_959);

        assert_eq!(start_threshold(cost(65_536)), 100_439);
    }

    #[test]
    fn message_cost_follows_the_formula() {
        // wire(p) = p + 16 + 7 · ⌈(p + 16) / (mtu − 7)⌉
        assert_eq!(message_cost(2_091, BLE), 2_091 + 16 + 7 * 5);
        assert_eq!(message_cost(2_091, BLE_SMALL), 2_091 + 16 + 7 * 9);
        assert_eq!(message_cost(486, BLE), 486 + 16 + 7);
        assert_eq!(message_cost(487, BLE), 487 + 16 + 14);
        assert_eq!(message_cost(100, Framing::Stream), 118);
    }

    #[test]
    fn a_chunk_that_ends_exactly_on_the_boundary_adds_no_empty_message() {
        assert_eq!(
            transfer_cost(8_176, BLE, LOW_CHUNK),
            2 * message_cost(LOW_CHUNK + CHUNK_HEADER, BLE)
        );
        assert_eq!(
            transfer_cost(65_536, Framing::Stream, 65_511),
            message_cost(65_519, Framing::Stream) + message_cost(25 + 8, Framing::Stream)
        );
    }

    #[test]
    fn proofs_fill_the_room_exactly() {
        let one = message_cost(2 + 32, BLE);
        assert_eq!(proofs_fitting(one - 1, 255, BLE), 0);
        assert_eq!(proofs_fitting(one, 255, BLE), 1);
        let ten = message_cost(2 + 320, BLE);
        assert_eq!(proofs_fitting(ten, 255, BLE), 10);
        assert_eq!(proofs_fitting(ten - 1, 255, BLE), 9);
        assert_eq!(proofs_fitting(u64::MAX, 255, BLE), 255);
        assert_eq!(proofs_fitting(u64::MAX, 3, BLE), 3);
    }

    #[test]
    fn classes_come_before_priority_and_arrival_breaks_ties() {
        let mut queue = Queue::default();
        queue.extend([
            offer(1, OfferClass::Rest, 0, 1_024),
            offer(2, OfferClass::Match, 3, 1_024),
            offer(3, OfferClass::Contact, 1, 1_024),
            offer(4, OfferClass::Match, 1, 1_024),
            offer(5, OfferClass::Rest, 0, 1_024),
        ]);
        let order: Vec<i64> = core::iter::from_fn(|| queue.next(None, cost))
            .map(|o| o.rid)
            .collect();
        assert_eq!(order, [4, 2, 3, 1, 5]);
    }

    #[test]
    fn known_bundles_are_not_queued_twice() {
        let mut queue = Queue::default();
        queue.extend([offer(1, OfferClass::Match, 0, 1_024)]);
        queue.extend([offer(1, OfferClass::Rest, 0, 1_024)]);
        assert_eq!(queue.next(None, cost).unwrap().class, OfferClass::Match);
        assert!(queue.next(None, cost).is_none());
        // Навіть уже переданий.
        queue.extend([offer(1, OfferClass::Rest, 0, 1_024)]);
        assert!(queue.is_empty());
    }

    #[test]
    fn large_bundle_waits_for_urgent_small_ones_and_then_goes_first() {
        let mut queue = Queue::default();
        queue.extend([
            offer(1, OfferClass::Match, 0, 65_536),
            offer(2, OfferClass::Rest, 0, 1_024),
            offer(3, OfferClass::Rest, 2, 4_096),
            offer(4, OfferClass::Rest, 3, 1_024),
        ]);
        let room = Some(1_000_000);
        assert_eq!(queue.next(room, cost).unwrap().rid, 2);
        assert_eq!(queue.next(room, cost).unwrap().rid, 3);
        // Дрібний пріоритету 3 не заважає.
        assert_eq!(queue.next(room, cost).unwrap().rid, 1);
        assert_eq!(queue.next(room, cost).unwrap().rid, 4);
        assert_eq!(queue.deferred(), 0);
    }

    #[test]
    fn order_sorts_within_a_priority_and_not_across_it() {
        let item = |rid, priority, order| Offer {
            order,
            ..offer(rid, OfferClass::Rest, priority, 1_024)
        };
        let mut queue = Queue::default();
        queue.extend([item(1, 3, 9), item(2, 3, 1), item(3, 2, 200), item(4, 3, 5)]);
        let order: Vec<i64> = std::iter::from_fn(|| queue.next(None, |_| 0))
            .map(|offer| offer.rid)
            .collect();
        assert_eq!(order, [3, 2, 4, 1]);
    }

    #[test]
    fn large_bundle_does_not_count_as_urgent_for_itself() {
        let mut queue = Queue::default();
        queue.extend([offer(1, OfferClass::Match, 0, 65_536)]);
        assert_eq!(queue.next(Some(1_000_000), cost).unwrap().rid, 1);
    }

    /// Клас 16 KiB не має порога й залишку: він іде за звичайним порядком навіть за порожнього контакту.
    #[test]
    fn sixteen_kib_follows_the_order_of_priorities_without_a_threshold() {
        let mut queue = Queue::default();
        queue.extend([
            offer(1, OfferClass::Match, 3, 1_024),
            offer(2, OfferClass::Match, 1, 16_384),
            offer(3, OfferClass::Match, 0, 1_024),
        ]);
        assert_eq!(queue.next(Some(0), cost).unwrap().rid, 3);
        assert_eq!(queue.next(Some(0), cost).unwrap().rid, 2);
        assert_eq!(queue.next(Some(0), cost).unwrap().rid, 1);
        assert_eq!(queue.deferred(), 0);
    }

    /// Bundle 16 KiB пріоритетів 0–2 терміновий для правила так само, як менші.
    #[test]
    fn urgent_sixteen_kib_goes_before_the_largest_class() {
        let mut queue = Queue::default();
        queue.extend([
            offer(1, OfferClass::Match, 0, 65_536),
            offer(2, OfferClass::Rest, 2, 16_384),
        ]);
        let room = Some(1_000_000);
        assert_eq!(queue.next(room, cost).unwrap().rid, 2);
        assert_eq!(queue.next(room, cost).unwrap().rid, 1);
        assert_eq!(queue.deferred(), 0);
    }

    #[test]
    fn threshold_is_exact_for_the_largest_class() {
        let threshold = 100_439;
        let mut queue = Queue::default();
        queue.extend([offer(1, OfferClass::Match, 0, 65_536)]);
        assert_eq!(queue.next(Some(threshold), cost).unwrap().rid, 1);

        let mut queue = Queue::default();
        queue.extend([offer(1, OfferClass::Match, 0, 65_536)]);
        assert_eq!(queue.next(Some(threshold - 1), cost), None);
        assert_eq!(queue.deferred(), 1);
        assert!(queue.is_empty());
    }

    #[test]
    fn skipped_large_bundle_does_not_stop_what_follows() {
        let mut queue = Queue::default();
        queue.extend([
            offer(1, OfferClass::Match, 3, 65_536),
            offer(2, OfferClass::Rest, 3, 16_384),
            offer(3, OfferClass::Rest, 3, 1_024),
        ]);
        assert_eq!(queue.next(Some(30_000), cost).unwrap().rid, 2);
        assert_eq!(queue.deferred(), 1);
        assert_eq!(queue.next(Some(30_000), cost).unwrap().rid, 3);
    }

    #[test]
    fn high_link_has_no_rule() {
        let mut queue = Queue::default();
        queue.extend([
            offer(1, OfferClass::Match, 0, 65_536),
            offer(2, OfferClass::Match, 1, 1_024),
        ]);
        assert_eq!(queue.next(None, cost).unwrap().rid, 1);
        assert_eq!(queue.deferred(), 0);
    }

    #[test]
    fn refusal_keeps_matches_and_blocks_later_relay() {
        let mut queue = Queue::default();
        queue.extend([
            offer(1, OfferClass::Match, 0, 1_024),
            offer(2, OfferClass::Contact, 0, 1_024),
            offer(3, OfferClass::Rest, 0, 1_024),
        ]);
        queue.refuse_foreign();
        queue.extend([offer(4, OfferClass::Rest, 0, 1_024)]);
        queue.extend([offer(5, OfferClass::Match, 0, 1_024)]);
        let order: Vec<i64> = core::iter::from_fn(|| queue.next(None, cost))
            .map(|o| o.rid)
            .collect();
        assert_eq!(order, [1, 5]);
    }
}
