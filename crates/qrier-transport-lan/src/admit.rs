//! Допуск вхідного з'єднання одразу після `accept`, до читання байтів (рішення власника 2026-11-10).
//!
//! Noise XX завершує будь-який чужий вузол, і кожне рукостискання коштує гібридного KEM. Тому, крім
//! ліміту незавершених рукостискань, діють ще три межі: загальна кількість відкритих вхідних лінків,
//! відкритих лінків з однієї IP-адреси і нових з'єднань з однієї IP-адреси за хвилину. Це не
//! автентифікація, а ціна для атакувальника: вузол у тій самій LAN може займати місця з кількох адрес,
//! а з IPv6 адрес у нього багато, і тоді діє лише загальний ліміт.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Вікно, за яке лічаться нові з'єднання з однієї адреси.
pub const RATE_WINDOW: Duration = Duration::from_secs(60);
/// Скільки адрес пам'ятає лічильник частоти. Більше нових адрес за хвилину — відмова, поки старі не
/// вийдуть із вікна: пам'ять не росте від потоку адрес IPv6.
pub const MAX_TRACKED_ADDRS: usize = 1_024;

/// Межі допуску.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AdmitLimits {
    /// Відкритих вхідних лінків разом.
    pub(crate) open: usize,
    /// Відкритих вхідних лінків з однієї адреси.
    pub(crate) per_addr_open: usize,
    /// Нових з'єднань з однієї адреси за [`RATE_WINDOW`], разом із відхиленими.
    pub(crate) per_addr_per_window: usize,
}

/// Чому з'єднання не допущено.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Забагато нових з'єднань з цієї адреси за хвилину.
    Rate,
    /// З цієї адреси вже відкрито дозволену кількість лінків.
    AddrOpen,
    /// Відкрито дозволену кількість лінків разом.
    Open,
}

#[derive(Debug, Default)]
struct State {
    open: usize,
    open_by_addr: BTreeMap<IpAddr, usize>,
    recent: BTreeMap<IpAddr, VecDeque<Instant>>,
}

/// Спільний облік допуску: транспорт допускає, лінк звільняє місце, коли його знищено.
#[derive(Debug, Default)]
pub(crate) struct Admission(Mutex<State>);

impl Admission {
    /// Допускає з'єднання з `addr` у момент `now` або відмовляє. Кожна спроба лічиться в частоті,
    /// навіть відхилена: потік спроб не дає адресі знову отримати місце.
    pub(crate) fn admit(
        self: &Arc<Self>,
        addr: IpAddr,
        now: Instant,
        limits: AdmitLimits,
    ) -> Result<OpenSlot, Refusal> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.recent.contains_key(&addr) && state.recent.len() >= MAX_TRACKED_ADDRS {
            state.recent.retain(|_, times| {
                times
                    .back()
                    .is_some_and(|last| now.duration_since(*last) < RATE_WINDOW)
            });
            if state.recent.len() >= MAX_TRACKED_ADDRS {
                return Err(Refusal::Rate);
            }
        }
        let times = state.recent.entry(addr).or_default();
        while times
            .front()
            .is_some_and(|first| now.duration_since(*first) >= RATE_WINDOW)
        {
            times.pop_front();
        }
        times.push_back(now);
        if times.len() > limits.per_addr_per_window {
            return Err(Refusal::Rate);
        }
        if state.open_by_addr.get(&addr).copied().unwrap_or(0) >= limits.per_addr_open {
            return Err(Refusal::AddrOpen);
        }
        if state.open >= limits.open {
            return Err(Refusal::Open);
        }
        state.open += 1;
        *state.open_by_addr.entry(addr).or_default() += 1;
        Ok(OpenSlot {
            admission: Arc::clone(self),
            addr,
        })
    }

    /// Скільки вхідних лінків відкрито.
    pub(crate) fn open(&self) -> usize {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).open
    }
}

/// Місце відкритого вхідного лінка: звільняється, коли лінк знищено.
#[derive(Debug)]
pub(crate) struct OpenSlot {
    admission: Arc<Admission>,
    addr: IpAddr,
}

impl Drop for OpenSlot {
    fn drop(&mut self) {
        let mut state = self
            .admission
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.open = state.open.saturating_sub(1);
        if let Some(count) = state.open_by_addr.get_mut(&self.addr) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.open_by_addr.remove(&self.addr);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: AdmitLimits = AdmitLimits {
        open: 2,
        per_addr_open: 1,
        per_addr_per_window: 3,
    };

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 168, 1, last])
    }

    #[test]
    fn one_open_link_per_address_and_a_total_limit() {
        let admission = Arc::new(Admission::default());
        let now = Instant::now();
        let a = admission.admit(ip(1), now, LIMITS).unwrap();
        assert_eq!(
            admission.admit(ip(1), now, LIMITS).unwrap_err(),
            Refusal::AddrOpen
        );
        let _b = admission.admit(ip(2), now, LIMITS).unwrap();
        assert_eq!(
            admission.admit(ip(3), now, LIMITS).unwrap_err(),
            Refusal::Open
        );
        assert_eq!(admission.open(), 2);
        drop(a);
        assert_eq!(admission.open(), 1, "знищений лінк звільняє місце");
        assert!(
            admission.admit(ip(1), now, LIMITS).is_ok(),
            "і місце адреси теж"
        );
    }

    #[test]
    fn rate_counts_refused_attempts_and_forgets_after_the_window() {
        let admission = Arc::new(Admission::default());
        let start = Instant::now();
        for second in 0..3 {
            let slot = admission.admit(ip(1), start + Duration::from_secs(second), LIMITS);
            drop(slot.unwrap());
        }
        let fourth = start + Duration::from_secs(3);
        assert_eq!(
            admission.admit(ip(1), fourth, LIMITS).unwrap_err(),
            Refusal::Rate
        );
        assert!(
            admission.admit(ip(2), fourth, LIMITS).is_ok(),
            "інша адреса не зачеплена"
        );
        // На 61,5 с з вікна вийшли спроби 0 і 1 с: лишилися 2 і 3 с, нова — третя.
        let later = start + Duration::from_millis(61_500);
        drop(admission.admit(ip(1), later, LIMITS).unwrap());
        // Ще одна — четверта у вікні лише тому, що відхилену спробу на 3 с теж пораховано.
        assert_eq!(
            admission
                .admit(ip(1), later + Duration::from_millis(100), LIMITS)
                .unwrap_err(),
            Refusal::Rate
        );
    }

    #[test]
    fn tracked_addresses_are_bounded() {
        let admission = Arc::new(Admission::default());
        let limits = AdmitLimits {
            open: usize::MAX,
            per_addr_open: usize::MAX,
            per_addr_per_window: usize::MAX,
        };
        let now = Instant::now();
        let mut slots = Vec::new();
        for index in 0..MAX_TRACKED_ADDRS {
            let addr = IpAddr::from(std::net::Ipv6Addr::from(u128::try_from(index).unwrap() + 1));
            slots.push(admission.admit(addr, now, limits).unwrap());
        }
        let extra = IpAddr::from(std::net::Ipv6Addr::from(u128::MAX));
        assert_eq!(
            admission.admit(extra, now, limits).unwrap_err(),
            Refusal::Rate
        );
        assert!(
            admission.admit(extra, now + RATE_WINDOW, limits).is_ok(),
            "після вікна старі адреси забуто"
        );
    }
}
