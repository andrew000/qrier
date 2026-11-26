//! Спільні допоміжні функції fuzz-цілей.

#![allow(dead_code)]

#[path = "../../../crates/qrier-crypto/src/test_rng.rs"]
mod test_rng;

use qrier_crypto::{
    FirstMessage, IdentityKeys, PreKeyBundle, PreKeyPool, SenderForm, Session, SessionConfig,
    TagKey,
};
pub use test_rng::TestRng;

pub const NOW: u64 = 1_800_000_000;
pub const AAD: &[u8] = b"fuzz";

/// Застосовує вхід як XOR-латку до чинних даних: перші два байти задають зміщення.
///
/// Випадкові байти майже ніколи не проходять розбір складних форматів, а латка лишає решту структури
/// чинною, тому фаззер доходить до глибоких перевірок.
pub fn patched(base: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    if let [high, low, patch @ ..] = data {
        let offset = usize::from(u16::from_le_bytes([*high, *low])) % base.len();
        for (index, byte) in patch.iter().enumerate() {
            out[(offset + index) % base.len()] ^= byte;
        }
    }
    out
}

/// Послідовне читання полів із входу; коли байти закінчуються, повертає нулі.
pub struct Input<'a>(pub &'a [u8]);

impl Input<'_> {
    pub fn byte(&mut self) -> u8 {
        match self.0.split_first() {
            Some((first, rest)) => {
                self.0 = rest;
                *first
            }
            None => 0,
        }
    }

    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.byte(), self.byte(), self.byte(), self.byte()])
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for slot in out {
            *slot = self.byte();
        }
    }

    pub fn rest(&self) -> &[u8] {
        self.0
    }
}

/// Чинна пара сесій із завершеним першим обміном і кількома кроками. Повертає стани.
pub struct Pair {
    pub alice: Vec<u8>,
    pub bob: Vec<u8>,
    pub k: u32,
}

pub fn established(k: u32, rounds: usize) -> Pair {
    let mut rng = TestRng::new(&k.to_le_bytes());
    let alice = IdentityKeys::generate(&mut rng);
    let bob = IdentityKeys::generate(&mut rng);
    let mut pool = PreKeyPool::new(&mut rng);
    let tag_key = TagKey::generate(&mut rng);
    let prekey = pool.generate_one_time(&mut rng).unwrap();
    let card = PreKeyBundle::create(
        &bob,
        &prekey,
        &tag_key,
        &TagKey::from_bytes(&[0x52; 32]),
        NOW + 1,
        &mut rng,
    )
    .unwrap()
    .verify(NOW)
    .unwrap();
    let config = SessionConfig {
        kem_every_k: k,
        ..SessionConfig::default()
    };
    let mut a =
        Session::initiate(&alice, &card, config, SenderForm::FullIdentity, &mut rng).unwrap();
    let wire = a.encrypt(b"hello", AAD, &mut rng).unwrap();
    let first = FirstMessage::open(&wire, &tag_key).unwrap();
    let mut b = Session::respond(&bob, &mut pool, &first, |_| None, AAD, config, NOW)
        .unwrap()
        .session;
    for _ in 0..rounds {
        let wire = b.encrypt(b"b", AAD, &mut rng).unwrap();
        a.decrypt(&wire, AAD, NOW).unwrap();
        let wire = a.encrypt(b"a", AAD, &mut rng).unwrap();
        b.decrypt(&wire, AAD, NOW).unwrap();
    }
    // B надіслав у відповідь, тому новий ланцюг від A йому дозволено.
    let wire = b.encrypt(b"b", AAD, &mut rng).unwrap();
    a.decrypt(&wire, AAD, NOW).unwrap();
    Pair {
        alice: a.to_bytes().to_vec(),
        bob: b.to_bytes().to_vec(),
        k,
    }
}
