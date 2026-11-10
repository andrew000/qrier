//! Випадковість симулятора: окремі відтворювані потоки за підключами зерна і розподіли поверх них.

use rand_core::TryRng;

pub use crate::test_rng::TestRng;

/// Потік для одного призначення в межах зерна: мобільність, трафік, окремий вузол.
#[must_use]
pub fn stream(seed: u64, purpose: &str, index: u64) -> TestRng {
    let mut key = Vec::with_capacity(16 + purpose.len());
    key.extend_from_slice(&seed.to_le_bytes());
    key.extend_from_slice(&index.to_le_bytes());
    key.extend_from_slice(purpose.as_bytes());
    TestRng::new(&key)
}

/// Наступні 64 біти.
pub fn next_u64(rng: &mut TestRng) -> u64 {
    let Ok(value) = rng.try_next_u64();
    value
}

/// Рівномірно в `[0, 1)`: 53 старші біти.
pub fn unit(rng: &mut TestRng) -> f64 {
    // 2^-53: точність f64; перетворення 53-бітового цілого точне.
    #[allow(clippy::cast_precision_loss)]
    let value = (next_u64(rng) >> 11) as f64;
    value * (1.0 / 9_007_199_254_740_992.0)
}

/// Рівномірно в `[low, high]`.
pub fn uniform(rng: &mut TestRng, low: f64, high: f64) -> f64 {
    low + (high - low) * unit(rng)
}

/// Рівномірне ціле в `[0, n)` без зміщення: відкидання хвоста.
///
/// # Паніка
///
/// Якщо `n == 0`.
pub fn below(rng: &mut TestRng, n: u64) -> u64 {
    assert!(n > 0, "порожній діапазон");
    let zone = u64::MAX - u64::MAX % n;
    loop {
        let value = next_u64(rng);
        if value < zone {
            return value % n;
        }
    }
}

/// Рівномірний індекс у `[0, n)`.
pub fn index(rng: &mut TestRng, n: usize) -> usize {
    // usize на підтримуваних платформах не ширший за u64.
    usize::try_from(below(rng, n as u64)).unwrap_or(0)
}

/// Подія з імовірністю `p`.
pub fn chance(rng: &mut TestRng, p: f64) -> bool {
    unit(rng) < p
}

/// Експоненційний проміжок із середнім `mean`.
pub fn exponential(rng: &mut TestRng, mean: f64) -> f64 {
    // 1 − unit лежить у (0, 1], тому логарифм скінченний.
    -mean * (1.0 - unit(rng)).ln()
}

/// Випадкове перемішування Фішера — Єйтса.
pub fn shuffle<T>(rng: &mut TestRng, items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let j = index(rng, i + 1);
        items.swap(i, j);
    }
}
