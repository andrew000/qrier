//! Оцінки PRoPHET: рівняння 1 і 3 RFC 6693 [Ref 4]. Згасання (рівняння 2) застосовує сховище під час
//! читання (ADR-0032), значення параметрів обґрунтовує ADR-0052.

use std::collections::BTreeMap;

use qrier_crypto::NodeId;

/// Параметри оновлення.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Prophet {
    /// `P_encounter`: `P_init` архітектури.
    pub p_encounter: f64,
    /// `delta` RFC 6693, верхня межа оцінки за зустрічами `1 - delta`.
    pub delta: f64,
    /// `beta` RFC 6693, вага транзитивності.
    pub beta: f64,
    /// Найменший проміжок між оновленнями за зустрічами однієї пари, секунди. Без нього ротація
    /// `ephemeral_id` кожні 15 хвилин завищувала б оцінку.
    pub min_interval: u64,
}

impl Default for Prophet {
    fn default() -> Self {
        Self {
            p_encounter: 0.5,
            delta: 0.01,
            beta: 0.9,
            min_interval: 3_600,
        }
    }
}

/// Рівняння 1: нове значення оцінки контакта після зустрічі. `old` є значенням на цей момент, уже зі
/// згасанням; `since_last` є часом від попереднього оновлення цієї пари за зустрічами. Частіше за
/// [`Prophet::min_interval`] оцінка не змінюється.
#[must_use]
pub fn on_encounter(old: Option<f64>, since_last: Option<u64>, params: &Prophet) -> f64 {
    let old = old.unwrap_or(0.0);
    if since_last.is_some_and(|seconds| seconds < params.min_interval) {
        return old;
    }
    old + (1.0 - params.delta - old) * params.p_encounter
}

/// Рівняння 3: оцінка контакта через співрозмовника. `p_peer` є моєю оцінкою співрозмовника, а
/// `p_peer_dest` його оцінкою контакта, уже перевіреною [`peer_estimate`].
#[must_use]
pub fn on_transitive(old: Option<f64>, p_peer: f64, p_peer_dest: f64, params: &Prophet) -> f64 {
    old.unwrap_or(0.0).max(p_peer * p_peer_dest * params.beta)
}

/// Перевіряє чужу оцінку з лінка: значення поза `[0, 1]`, зокрема NaN, не приймаються.
#[must_use]
pub fn peer_estimate(p: f32) -> Option<f64> {
    (0.0..=1.0).contains(&p).then_some(f64::from(p))
}

/// Оцінки за контактами. Детермінований порядок: симулятор вимагає однакового результату для зерна.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Estimates(BTreeMap<[u8; 32], f64>);

impl Estimates {
    /// Оцінка контакта.
    #[must_use]
    pub fn get(&self, contact: &NodeId) -> Option<f64> {
        self.0.get(contact.as_bytes()).copied()
    }
}

impl FromIterator<(NodeId, f64)> for Estimates {
    fn from_iter<T: IntoIterator<Item = (NodeId, f64)>>(iter: T) -> Self {
        Self(
            iter.into_iter()
                .map(|(node, p)| (*node.as_bytes(), p))
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-12, "{a} проти {b}");
    }

    /// Значення порахував вручну за рівнянням 1 RFC 6693 розділу 2.1.2.
    #[test]
    fn encounter_follows_equation_one() {
        let params = Prophet::default();
        close(on_encounter(None, None, &params), 0.495);
        close(on_encounter(Some(0.495), Some(3_600), &params), 0.7425);
        close(on_encounter(Some(0.7425), None, &params), 0.86625);
    }

    #[test]
    fn parameters_are_the_decided_ones() {
        let params = Prophet::default();
        close(params.p_encounter, 0.5);
        close(params.delta, 0.01);
        close(params.beta, 0.9);
        assert_eq!(params.min_interval, 3_600);
    }

    #[test]
    fn encounter_within_the_interval_changes_nothing() {
        let params = Prophet::default();
        close(on_encounter(Some(0.4), Some(3_599), &params), 0.4);
        close(on_encounter(None, Some(0), &params), 0.0);
        assert!(on_encounter(Some(0.4), Some(3_600), &params) > 0.4);
    }

    /// Значення порахував вручну за рівнянням 3 RFC 6693 розділу 2.1.2.
    #[test]
    fn transitive_follows_equation_three() {
        let params = Prophet::default();
        close(on_transitive(Some(0.1), 0.5, 0.8, &params), 0.36);
        close(on_transitive(None, 0.5, 0.8, &params), 0.36);
        close(on_transitive(Some(0.5), 0.5, 0.8, &params), 0.5);
    }

    #[test]
    fn peer_estimate_takes_only_the_range() {
        assert_eq!(peer_estimate(0.0), Some(0.0));
        assert_eq!(peer_estimate(1.0), Some(1.0));
        assert_eq!(peer_estimate(0.5), Some(0.5));
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.001, 1.001] {
            assert_eq!(peer_estimate(bad), None);
        }
    }

    #[test]
    fn estimates_are_read_by_contact() {
        let node = NodeId::from_bytes([1; 32]);
        let estimates: Estimates = [(node, 0.25)].into_iter().collect();
        assert_eq!(estimates.get(&node), Some(0.25));
        assert_eq!(estimates.get(&NodeId::from_bytes([2; 32])), None);
    }
}
