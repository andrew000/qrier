//! Розбір ключів і ciphertext гібридного KEM, декапсуляція й інкапсуляція без паніки.

#![no_main]

mod common;

use std::sync::OnceLock;

use common::{TestRng, patched};
use libfuzzer_sys::fuzz_target;
use qrier_crypto::{HybridCiphertext, HybridKemPublicKey, HybridKemSecretKey};

static KEY: OnceLock<HybridKemSecretKey> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let key =
        KEY.get_or_init(|| HybridKemSecretKey::from_seed(&[7u8; HybridKemSecretKey::SEED_LEN]));

    if let Ok(public) = HybridKemPublicKey::from_bytes(data) {
        assert_eq!(&public.to_bytes()[..], data);
    }
    if let Ok(ciphertext) = HybridCiphertext::from_bytes(data) {
        assert_eq!(&ciphertext.to_bytes()[..], data);
        let _ = key.decapsulate(&ciphertext);
    }

    let public_bytes = patched(&key.public_key().to_bytes(), data);
    if let Ok(public) = HybridKemPublicKey::from_bytes(&public_bytes) {
        let mut rng = TestRng::new(data);
        if let Ok((ciphertext, _)) = public.encapsulate(&mut rng) {
            let _ = key.decapsulate(&ciphertext);
        }
    }
    let ciphertext_bytes = patched(&[0x5au8; HybridCiphertext::LEN], data);
    let ciphertext = HybridCiphertext::from_bytes(&ciphertext_bytes).unwrap();
    let _ = key.decapsulate(&ciphertext);
});
