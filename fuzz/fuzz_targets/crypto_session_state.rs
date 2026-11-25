//! Розбір стану сесії і першого повідомлення. Без паніки, невдалий `respond` не змінює пул.

#![no_main]

mod common;

use std::sync::OnceLock;

use common::{AAD, NOW, TestRng, established, patched};
use libfuzzer_sys::fuzz_target;
use qrier_crypto::{
    FirstMessage, IdentityKeys, PreKeyBundle, PreKeyPool, SenderForm, Session, SessionConfig,
    TagKey,
};

struct Fixture {
    state: Vec<u8>,
    first_wire: Vec<u8>,
    tag_key: [u8; TagKey::LEN],
    bob_seed: [u8; IdentityKeys::SEED_LEN],
    pool: Vec<u8>,
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let fixture = FIXTURE.get_or_init(|| {
        let mut rng = TestRng::new(b"session fixture");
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
        let mut session = Session::initiate(
            &alice,
            &card,
            SessionConfig::default(),
            SenderForm::FullIdentity,
            &mut rng,
        )
        .unwrap();
        let first_wire = session.encrypt(b"hello", AAD, &mut rng).unwrap();
        Fixture {
            state: established(4, 2).bob,
            first_wire,
            tag_key: *tag_key.as_bytes(),
            bob_seed: *bob.to_seed(),
            pool: pool.to_bytes().to_vec(),
        }
    });
    let tag_key = TagKey::from_bytes(&fixture.tag_key);

    // Довільні байти і змінений чинний стан.
    for bytes in [data.to_vec(), patched(&fixture.state, data)] {
        if let Ok(mut session) = Session::from_bytes(&bytes) {
            assert_eq!(&*session.to_bytes(), &bytes[..]);
            let _ = session.decrypt(data, AAD, NOW);
        }
    }

    let _ = FirstMessage::open(data, &tag_key);

    // Змінене перше повідомлення: зовнішній шар майже завжди відкидає його.
    let wire = patched(&fixture.first_wire, data);
    if let Ok(first) = FirstMessage::open(&wire, &tag_key) {
        let bob = IdentityKeys::from_seed(&fixture.bob_seed);
        let mut pool = PreKeyPool::from_bytes(&fixture.pool).unwrap();
        let result = Session::respond(
            &bob,
            &mut pool,
            &first,
            |_| None,
            AAD,
            SessionConfig::default(),
            NOW,
        );
        if result.is_err() {
            assert_eq!(&*pool.to_bytes(), &fixture.pool[..], "невдача змінила пул");
        }
    }
});
