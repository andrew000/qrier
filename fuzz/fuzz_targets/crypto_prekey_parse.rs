//! Розбір картки, зобов'язання й пулу. Перевірку проходить лише незмінена картка (версія 3: X-Wing і ключі
//! X25519 автентифікації, ключі X25519 перевіряються на малий порядок і канонічність під час розбору).

#![no_main]

mod common;

use std::sync::OnceLock;

use common::{NOW, TestRng, patched};
use libfuzzer_sys::fuzz_target;
use qrier_crypto::{ContactCommitment, IdentityKeys, PreKeyBundle, PreKeyPool, TagKey};

struct Fixture {
    card: Vec<u8>,
    pool: Vec<u8>,
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let fixture = FIXTURE.get_or_init(|| {
        let mut rng = TestRng::new(b"prekey fixture");
        let identity = IdentityKeys::generate(&mut rng);
        let mut pool = PreKeyPool::new(&mut rng);
        let prekey = pool.generate_one_time(&mut rng).unwrap();
        let tag_key = TagKey::generate(&mut rng);
        let route_key = TagKey::generate(&mut rng);
        let card =
            PreKeyBundle::create(&identity, &prekey, &tag_key, &route_key, NOW + 1, &mut rng)
                .unwrap();
        Fixture {
            card: card.to_bytes(),
            pool: pool.to_bytes().to_vec(),
        }
    });

    let _ = PreKeyBundle::from_bytes(data);
    if let Ok(commitment) = ContactCommitment::from_bytes(data) {
        assert_eq!(&commitment.to_bytes()[..], data);
    }
    if let Ok(pool) = PreKeyPool::from_bytes(data) {
        assert_eq!(&*pool.to_bytes(), data);
    }

    for original in [&fixture.card] {
        let card_bytes = patched(original, data);
        if let Ok(card) = PreKeyBundle::from_bytes(&card_bytes) {
            assert_eq!(card.to_bytes(), card_bytes, "одне написання");
            let commitment = card.commitment();
            assert!(commitment.matches(&card));
            if card.verify(NOW).is_ok() {
                assert_eq!(&card_bytes, original, "прийнято змінену картку");
            }
        }
    }
    let pool_bytes = patched(&fixture.pool, data);
    if let Ok(pool) = PreKeyPool::from_bytes(&pool_bytes) {
        assert_eq!(&*pool.to_bytes(), &pool_bytes[..]);
    }
});
