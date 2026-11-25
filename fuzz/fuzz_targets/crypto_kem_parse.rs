//! Розбір ключів і ciphertext X-Wing і ключів з автентифікацією, декапсуляція й інкапсуляція без паніки;
//! перевірка відкритого ключа X25519 збігається з означенням: канонічне кодування і ненульовий обмін.

#![no_main]

mod common;

use std::sync::OnceLock;

use common::{TestRng, patched};
use libfuzzer_sys::fuzz_target;
use qrier_crypto::xwing::check_x25519_public;
use qrier_crypto::{AuthKemPublicKey, HybridCiphertext, HybridKemPublicKey, HybridKemSecretKey};
use x25519_dalek::{PublicKey, StaticSecret};

/// `p = 2^255 − 19`, little-endian: незалежне від крейта означення канонічності.
const P: [u8; 32] = {
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

static KEY: OnceLock<HybridKemSecretKey> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let key =
        KEY.get_or_init(|| HybridKemSecretKey::from_seed(&[7u8; HybridKemSecretKey::SEED_LEN]));

    if let Ok(public) = HybridKemPublicKey::from_bytes(data) {
        assert_eq!(&public.to_bytes()[..], data);
    }
    if let Ok(public) = AuthKemPublicKey::from_bytes(data) {
        assert_eq!(&public.to_bytes()[..], data);
    }
    if let Some(u) = data.first_chunk::<32>() {
        let canonical = u[31] & 0x80 == 0
            && u.iter()
                .rev()
                .zip(P.iter().rev())
                .find(|(a, b)| a != b)
                .is_some_and(|(a, b)| a < b);
        let contributory = StaticSecret::from([0x77; 32])
            .diffie_hellman(&PublicKey::from(*u))
            .was_contributory();
        assert_eq!(
            check_x25519_public(u).is_ok(),
            canonical && contributory,
            "{u:02x?}"
        );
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
