//! Спільне для інтеграційних тестів сховища.

#![allow(dead_code, unused_imports)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use qrier_bundle::{AckProof, Bundle, BundleParams, Flags, Kind, SizeClass};
use qrier_crypto::AckSecret;
use qrier_crypto::tags::DestTag;

#[path = "../../../qrier-crypto/src/test_rng.rs"]
pub mod test_rng;
pub use test_rng::TestRng;

pub const NOW: u64 = 1_800_000_000;
pub const KEY_A: [u8; 32] = [0xa1; 32];
pub const KEY_B: [u8; 32] = [0xb2; 32];

/// Тимчасовий каталог, що видаляється разом зі значенням.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qrier-store-{label}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Заповнює буфер відтворюваними байтами.
pub fn rand_fill(rng: &mut TestRng, out: &mut [u8]) {
    let Ok(()) = rand_core::TryRng::try_fill_bytes(rng, out);
}

/// Секрет ACK із номера: той самий номер дає той самий секрет.
pub fn secret(seed: u64) -> AckSecret {
    let mut bytes = [0u8; 32];
    rand_fill(&mut TestRng::new(&seed.to_le_bytes()), &mut bytes);
    AckSecret::from_bytes(&bytes)
}

/// Опис тестового bundle.
#[derive(Clone, Copy, Debug)]
pub struct Spec {
    /// Номер, з якого виводяться випадкові поля.
    pub seed: u64,
    /// Номер секрету ACK. Варіанти мають той самий номер.
    pub secret: u64,
    pub class: SizeClass,
    pub created_at: u64,
    pub ttl: u32,
    pub no_relay: bool,
}

impl Spec {
    pub const fn new(seed: u64, secret: u64) -> Self {
        Self {
            seed,
            secret,
            class: SizeClass::K1,
            created_at: NOW,
            ttl: 7 * 86_400,
            no_relay: false,
        }
    }
}

/// Будує чинний bundle `direct`.
pub fn bundle(spec: Spec) -> Bundle {
    let mut rng = TestRng::new(&spec.seed.to_le_bytes());
    let mut tag = [0u8; 16];
    rand_fill(&mut rng, &mut tag);
    let prepared = BundleParams {
        kind: Kind::Direct,
        flags: if spec.no_relay {
            Flags::NO_RELAY
        } else {
            Flags::NONE
        },
        dest_tag: DestTag::from_bytes(tag),
        route_hint: None,
        ack_commit: Some(secret(spec.secret).commit()),
        created_at: spec.created_at,
        ttl: spec.ttl,
        priority: 3,
        size_class: spec.class,
    }
    .prepare(&mut rng)
    .unwrap();
    let mut payload = vec![0u8; prepared.payload_capacity()];
    rand_fill(&mut rng, &mut payload);
    prepared.seal(payload, &mut rng).unwrap()
}

/// Доказ для секрету з цим номером.
pub fn proof(secret_seed: u64) -> AckProof {
    AckProof::from_secret(&secret(secret_seed))
}

/// Bundle підтвердження для секрету з цим номером.
pub fn ack_bundle(secret_seed: u64, created_at: u64) -> Bundle {
    let mut rng = TestRng::new(&secret_seed.to_le_bytes());
    let mut tag = [0u8; 16];
    rand_fill(&mut rng, &mut tag);
    proof(secret_seed)
        .to_bundle(DestTag::from_bytes(tag), created_at, 2 * 86_400, &mut rng)
        .unwrap()
}

/// Мітка peer із номера.
pub const fn label(number: u8) -> qrier_store::PeerLabel {
    qrier_store::PeerLabel([number; 16])
}
