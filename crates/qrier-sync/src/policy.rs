//! Рішення про ретрансляцію: що віддавати, скільки копій, який локальний пріоритет. Належить
//! `qrier-router`, тому тут лише трейт і найпростіша реалізація. Сесія трейта не бачить: його
//! викликає [`crate::execute`], де є і сховище, і таблиці викликача (ADR-0043).

use qrier_bundle::{Bundle, MAX_PRIORITY};
use qrier_crypto::PowParams;

/// Клас ретрансляції за таблицею передачі.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayClass {
    /// Для моїх контактів.
    Contact,
    /// Решта.
    Rest,
}

/// Що політика знає про кандидата на ретрансляцію.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayCandidate {
    /// `bundle_id`.
    pub id: [u8; 32],
    /// `created_at` із заголовка.
    pub created_at: u64,
    /// Локальний пріоритет.
    pub priority: u8,
    /// Байтів класу.
    pub size: u32,
    /// Лишилося копій.
    pub copies_left: u8,
    /// Чи співрозмовник є взаємно розкритим контактом.
    pub peer_is_contact: bool,
}

/// Рішення про ретрансляцію.
pub trait Policy {
    /// Клас кандидата; `None` означає не віддавати.
    fn rank(&self, candidate: &RelayCandidate) -> Option<RelayClass>;
    /// Скільки копій передати, коли лишилось `left`. Сам вузол завжди лишає собі хоча б одну.
    fn copies_to_give(&self, left: u8) -> u8;
    /// Локальний пріоритет отриманого bundle, від 0 до 3. Поле заголовка лише дорадче.
    fn priority_of(&self, bundle: &Bundle, from_contact: bool) -> u8;
    /// Параметри перевірки доказу роботи з локальних сталих (ADR-0011).
    fn pow_params(&self) -> PowParams;
}

/// Spray-and-wait [Ref 2] без оцінок: половина копій, усі кандидати в одному класі, пріоритет із
/// заголовка. Лише для тестів і симулятора, поки немає `qrier-router`.
#[derive(Clone, Copy, Debug)]
pub struct EvenSpray {
    /// Параметри перевірки доказу роботи.
    pub pow: PowParams,
}

impl Default for EvenSpray {
    /// Найменші параметри: остаточних значень ще немає (ADR-0011).
    fn default() -> Self {
        Self {
            pow: PowParams {
                mem_kib: 8,
                iterations: 1,
                difficulty_bits: 4,
            },
        }
    }
}

impl Policy for EvenSpray {
    fn rank(&self, candidate: &RelayCandidate) -> Option<RelayClass> {
        (candidate.copies_left > 1).then_some(RelayClass::Rest)
    }

    fn copies_to_give(&self, left: u8) -> u8 {
        left / 2
    }

    fn priority_of(&self, bundle: &Bundle, _from_contact: bool) -> u8 {
        bundle.priority().min(MAX_PRIORITY)
    }

    fn pow_params(&self) -> PowParams {
        self.pow
    }
}
