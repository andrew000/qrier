//! Детермінований RNG лише для тестів: SHA-256 у режимі лічильника над зерном.
//!
//! Файл не входить до публічного API. Юніт-тести підключають його через `cfg(test)`,
//! а інтеграційні тести, генератори KAT і приклади інших крейтів — через `#[path]`; тому він бере лише
//! публічний `qrier_crypto::hash::tagged` (у самому крейті — через `extern crate self as qrier_crypto`).

use core::convert::Infallible;
use rand_core::{TryCryptoRng, TryRng};

/// Відтворюваний потік байтів: блок `i` = `H_tag("qrier 2026-11-25 test rng v1", зерно ‖ i)`.
pub struct TestRng {
    key: [u8; 32],
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl TestRng {
    /// Створює потік із зерна.
    pub fn new(seed: &[u8]) -> Self {
        Self {
            key: qrier_crypto::hash::tagged("qrier 2026-11-25 test rng seed v1", &[seed]),
            counter: 0,
            block: [0; 32],
            used: 32,
        }
    }

    fn fill(&mut self, dst: &mut [u8]) {
        for byte in dst {
            if self.used == 32 {
                self.block = qrier_crypto::hash::tagged(
                    "qrier 2026-11-25 test rng v1",
                    &[&self.key, &self.counter.to_le_bytes()],
                );
                self.counter += 1;
                self.used = 0;
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
    }
}

impl TryRng for TestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        self.fill(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        self.fill(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for TestRng {}
