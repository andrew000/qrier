//! Рішення однієї зустрічі: реалізація [`Policy`] для `qrier-sync` (ADR-0049, ADR-0050).

use qrier_bundle::{Bundle, Kind, MAX_PRIORITY};
use qrier_crypto::{NodeId, PowParams};
use qrier_store::ContactStats;
use qrier_sync::{Policy, RelayCandidate, RelayClass, RelayDecision};

use crate::hints::Hints;
use crate::order::order_of;
use crate::prophet::{Estimates, peer_estimate};
use crate::suspicion::{Suspicion, is_suspect};

/// Binary spray: скільки віддати і скільки лишити. Сума завжди дорівнює `left`, тому кількість копій
/// bundle у мережі не росте. Binary spray дає найменшу очікувану затримку серед розподілів за однакових
/// вузлів [Ref 2].
#[must_use]
pub const fn split_copies(left: u8) -> (u8, u8) {
    let give = left / 2;
    (give, left - give)
}

/// Стратегія ретрансляції. Обрана — [`Strategy::SprayProphet`]; решта є базовими стратегіями для
/// порівняння в симуляторі (`docs/plan-router-sim.md` §7.5). Збіг фільтра адресата від стратегії не
/// залежить: його вирішує сесія.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Strategy {
    /// Binary spray, далі передача останньої копії контакту, що краще знає адресата (РС1 А, ADR-0049).
    #[default]
    SprayProphet,
    /// Лише адресату: ретрансляції немає. Нижня межа доставки.
    AddresseeOnly,
    /// Spray-and-wait без PRoPHET: остання копія чекає адресата.
    SprayWait,
    /// Як обрана, але остання копія передається із залишком, зокрема власна (РС1 Б): копій більшає.
    SprayProphetKeep,
    /// Epidemic: кожен співрозмовник отримує копію, а дарувальник лишає всі. Верхня межа доставки й
    /// overhead.
    Epidemic,
}

/// Рішення однієї зустрічі. Вузол створює значення на початку зустрічі й дописує те, що дізнається під
/// час неї: [`qrier_sync::Event::ProphetReceived`] приходить раніше за сканування ретрансляції (ADR-0051).
#[derive(Clone, Debug)]
pub struct MeetingPolicy {
    hints: Hints,
    own: Estimates,
    peer: Estimates,
    peer_suspect: bool,
    now: u64,
    pow: PowParams,
    strategy: Strategy,
}

impl MeetingPolicy {
    /// `own` є оцінками цього вузла вже зі згасанням.
    #[must_use]
    pub fn new(hints: Hints, own: Estimates, now: u64, pow: PowParams) -> Self {
        Self {
            hints,
            own,
            peer: Estimates::default(),
            peer_suspect: false,
            now,
            pow,
            strategy: Strategy::SprayProphet,
        }
    }

    /// Інша стратегія, ніж обрана: лише для порівняння в симуляторі.
    #[must_use]
    pub const fn with_strategy(mut self, strategy: Strategy) -> Self {
        self.strategy = strategy;
        self
    }

    /// Оцінки співрозмовника з лінка. Значення поза `[0, 1]` відкидаються: контакт із такою оцінкою не
    /// вважається тим, хто краще знає адресата.
    pub fn set_peer_estimates(&mut self, estimates: &[(NodeId, f32)]) {
        self.peer = estimates
            .iter()
            .filter_map(|(node, p)| Some((*node, peer_estimate(*p)?)))
            .collect();
    }

    /// Оновлені оцінки цього вузла: транзитивне оновлення йде раніше за сканування.
    pub fn set_own_estimates(&mut self, own: Estimates) {
        self.own = own;
    }

    /// ACK-статистика співрозмовника. `rule = None` вимикає правило: сценарій S8 порівнює обидва випадки.
    pub fn set_peer_stats(&mut self, stats: &ContactStats, rule: Option<&Suspicion>) {
        self.peer_suspect = rule.is_some_and(|rule| is_suspect(stats, rule));
    }

    /// Останню копію можна передати: співрозмовник є контактом без підозри, а адресата він знає краще.
    fn knows_better(&self, candidate: &RelayCandidate, destination: &NodeId) -> bool {
        candidate.peer_is_contact
            && !self.peer_suspect
            && self
                .peer
                .get(destination)
                .is_some_and(|peer| peer > self.own.get(destination).unwrap_or(0.0))
    }
}

impl Policy for MeetingPolicy {
    fn decide(&self, candidate: &RelayCandidate) -> Option<RelayDecision> {
        let destination = self
            .hints
            .contact_of(&candidate.route_hint, candidate.created_at);
        let class = if destination.is_some() {
            RelayClass::Contact
        } else {
            RelayClass::Rest
        };
        let order = order_of(
            candidate.size,
            candidate.created_at,
            candidate.link,
            self.now,
        );
        let left = candidate.copies_left;
        match self.strategy {
            Strategy::AddresseeOnly => return None,
            Strategy::Epidemic => {
                return Some(RelayDecision {
                    class,
                    give: 1,
                    keep: left,
                    order,
                });
            }
            Strategy::SprayProphet | Strategy::SprayWait | Strategy::SprayProphetKeep => {}
        }
        if left > 1 {
            let (give, keep) = split_copies(left);
            return Some(RelayDecision {
                class,
                give,
                keep,
                order,
            });
        }
        // Остання копія: власний bundle лишається до ACK, а чужий іде лише тому, хто краще знає адресата.
        // Лишається одна копія: `left` може бути лише 1, бо сховище тримає значення від 1.
        // Spray-and-wait без PRoPHET лишає останню копію для адресата; варіант із залишком віддає її,
        // лишаючи собі одну, тому й власна йде.
        let keep = match self.strategy {
            Strategy::SprayWait => return None,
            Strategy::SprayProphetKeep => 1,
            _ => 0,
        };
        let destination = destination?;
        (left == 1 && (!candidate.own || keep > 0) && self.knows_better(candidate, &destination))
            .then_some(RelayDecision {
                class,
                give: 1,
                keep,
                order,
            })
    }

    /// Таблиця пріоритетів архітектури. Значення заголовка лише дорадче: відправник може знизити
    /// пріоритет свого bundle, а підняти ні.
    fn priority_of(&self, bundle: &Bundle, from_contact: bool) -> u8 {
        let related = from_contact
            || self
                .hints
                .contact_of(&bundle.route_hint(), bundle.created_at())
                .is_some();
        let local = match bundle.kind() {
            Kind::Ack | Kind::Control | Kind::PreKeyBundle => 0,
            Kind::Direct if related => 1,
            Kind::Group if related => 2,
            Kind::Direct | Kind::Group | Kind::Channel => MAX_PRIORITY,
        };
        local.max(bundle.priority().min(MAX_PRIORITY))
    }

    fn pow_params(&self) -> PowParams {
        self.pow
    }
}
