//! Рішення про ретрансляцію: що віддавати, скільки копій, який локальний пріоритет. Належить
//! `qrier-router`, тому тут лише трейт і найпростіша реалізація. Сесія трейта не бачить: його
//! викликає [`crate::execute`], де є і сховище, і таблиці викликача (ADR-0043).

use qrier_bundle::{Bundle, MAX_PRIORITY};
use qrier_crypto::PowParams;
use qrier_crypto::tags::RouteHint;

use crate::session::LinkClass;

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
    /// Підказка для контактів адресата: за нею політика впізнає свого контакта.
    pub route_hint: RouteHint,
    /// Чи це власний bundle вузла: такий лишається до ACK.
    pub own: bool,
    /// Клас лінка цієї зустрічі разом із оцінкою бюджету контакту.
    pub link: LinkClass,
}

/// Що зробити з кандидатом.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayDecision {
    /// Клас у черзі передачі.
    pub class: RelayClass,
    /// Скільки копій отримає співрозмовник; 0 означає не віддавати.
    pub give: u8,
    /// Скільки копій лишиться тут після квитанції. 0 означає передачу останньої копії: чужий bundle
    /// видаляється після квитанції (ADR-0049). Більше за наявне не лишається, а останню копію власного bundle `execute` не віддає.
    pub keep: u8,
    /// Порядок усередині класу й пріоритету: менший раніше.
    pub order: u16,
}

/// Рішення про ретрансляцію.
pub trait Policy {
    /// Рішення про кандидата; `None` означає не віддавати.
    fn decide(&self, candidate: &RelayCandidate) -> Option<RelayDecision>;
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
    fn decide(&self, candidate: &RelayCandidate) -> Option<RelayDecision> {
        let left = candidate.copies_left;
        (left > 1).then_some(RelayDecision {
            class: RelayClass::Rest,
            give: left / 2,
            keep: left - left / 2,
            order: 0,
        })
    }

    fn priority_of(&self, bundle: &Bundle, _from_contact: bool) -> u8 {
        bundle.priority().min(MAX_PRIORITY)
    }

    fn pow_params(&self) -> PowParams {
        self.pow
    }
}
