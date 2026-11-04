//! Детермінований RNG лише для тестів: XOF BLAKE3 із фіксованого зерна.
//!
//! Файл не входить до публічного API. Юніт-тести підключають його через `cfg(test)`,
//! а інтеграційні тести й генератор KAT через `#[path]`.

use core::convert::Infallible;
use rand_core::{TryCryptoRng, TryRng};

/// Відтворюваний потік байтів.
pub struct TestRng(blake3::OutputReader);

impl TestRng {
    /// Створює потік із зерна.
    pub fn new(seed: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key("qrier 2026-11-04 test rng v1");
        hasher.update(seed);
        Self(hasher.finalize_xof())
    }
}

impl TryRng for TestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        self.0.fill(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        self.0.fill(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for TestRng {}
