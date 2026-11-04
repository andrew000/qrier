//! Власні KAT конструкцій Qrier: комбайнер, гібридний підпис, Node ID, початок сесії, ratchet.
//!
//! Виявляють випадкову зміну формату, але не є незалежною перевіркою правильності:
//! файли створює `examples/gen_qrier_kats.rs` із цього самого коду.

use qrier_crypto::{
    ContactCommitment, FirstMessage, HybridCiphertext, HybridKemSecretKey, HybridSignature,
    IdentityKeys, IdentityPublic, PreKeyBundle, PreKeyPool, SenderForm, Session, SessionConfig,
    SigDomain, TagKey,
};
use serde_json::Value;

#[path = "../src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

fn cases(text: &str) -> Vec<Value> {
    let document: Value = serde_json::from_str(text).unwrap();
    let cases = document.as_array().unwrap().clone();
    assert_eq!(cases.len(), 3);
    cases
}

fn bytes(case: &Value, name: &str) -> Vec<u8> {
    hex::decode(case[name].as_str().unwrap()).unwrap()
}

#[test]
fn hybrid_kem() {
    for case in cases(include_str!("vectors/qrier-hybrid-kem-v1.json")) {
        let seed: [u8; HybridKemSecretKey::SEED_LEN] = bytes(&case, "key_seed").try_into().unwrap();
        let key = HybridKemSecretKey::from_seed(&seed);
        assert_eq!(
            &key.public_key().to_bytes()[..],
            &bytes(&case, "public_key")[..]
        );

        // Декапсуляція зафіксованого ciphertext не залежить від випадковості.
        let ciphertext = HybridCiphertext::from_bytes(&bytes(&case, "ciphertext")).unwrap();
        assert_eq!(
            &key.decapsulate(&ciphertext).unwrap().as_bytes()[..],
            &bytes(&case, "shared_secret")[..]
        );

        let rng_seed = case["rng_seed"].as_str().unwrap();
        let (fresh_ciphertext, secret) = key
            .public_key()
            .encapsulate(&mut TestRng::new(rng_seed.as_bytes()))
            .unwrap();
        assert_eq!(fresh_ciphertext, ciphertext);
        assert_eq!(&secret.as_bytes()[..], &bytes(&case, "shared_secret")[..]);
    }
}

#[test]
fn hybrid_signature() {
    for case in cases(include_str!("vectors/qrier-hybrid-sig-v1.json")) {
        let seed: [u8; IdentityKeys::SEED_LEN] = bytes(&case, "identity_seed").try_into().unwrap();
        let identity = IdentityKeys::from_seed(&seed);
        let domain = match case["domain"].as_str().unwrap() {
            "PreKeyBundle" => SigDomain::PreKeyBundle,
            "GroupOp" => SigDomain::GroupOp,
            "ChannelPost" => SigDomain::ChannelPost,
            other => panic!("невідомий домен {other}"),
        };
        let message = bytes(&case, "message");

        assert_eq!(
            &identity.public().to_bytes()[..],
            &bytes(&case, "public")[..]
        );
        assert_eq!(
            &identity.node_id().as_bytes()[..],
            &bytes(&case, "node_id")[..]
        );

        // Перевірка зафіксованого підпису через незалежно розібраний публічний ключ.
        let public = IdentityPublic::from_bytes(&bytes(&case, "public")).unwrap();
        let signature = HybridSignature::from_bytes(&bytes(&case, "signature")).unwrap();
        public.verify(domain, &message, &signature).unwrap();

        let rng_seed = case["rng_seed"].as_str().unwrap();
        let fresh = identity
            .sign(domain, &message, &mut TestRng::new(rng_seed.as_bytes()))
            .unwrap();
        assert_eq!(fresh, signature);
    }
}

/// Початок сесії і перший крок ratchet: стан відтворюється з зерен, а зафіксовані байти
/// приймаються незалежно від випадковості.
#[test]
fn session_init_and_first_ratchet_step() {
    let inits = cases(include_str!("vectors/qrier-session-init-v1.json"));
    let ratchets = cases(include_str!("vectors/qrier-ratchet-v1.json"));

    for (init, ratchet) in inits.iter().zip(&ratchets) {
        let alice_seed: [u8; IdentityKeys::SEED_LEN] =
            bytes(init, "alice_seed").try_into().unwrap();
        let bob_seed: [u8; IdentityKeys::SEED_LEN] = bytes(init, "bob_seed").try_into().unwrap();
        let tag_bytes: [u8; TagKey::LEN] = bytes(init, "tag_key").try_into().unwrap();
        let text = |case: &Value, name: &str| case[name].as_str().unwrap().to_owned();
        let number = |name: &str| init[name].as_u64().unwrap();

        let alice = IdentityKeys::from_seed(&alice_seed);
        let bob = IdentityKeys::from_seed(&bob_seed);
        let tag = TagKey::from_bytes(&tag_bytes);
        let aad = bytes(init, "aad");
        let now = number("now");
        let config = SessionConfig {
            kem_every_k: u32::try_from(number("kem_every_k")).unwrap(),
            ..SessionConfig::default()
        };
        let form = match init["sender_form"].as_str().unwrap() {
            "NodeIdOnly" => SenderForm::NodeIdOnly,
            "FullIdentity" => SenderForm::FullIdentity,
            other => panic!("невідома форма {other}"),
        };

        // Картка і зобов'язання.
        let pool_rng = text(init, "pool_rng");
        let mut pool = PreKeyPool::new(&mut TestRng::new(pool_rng.as_bytes()));
        let prekey = pool
            .generate_one_time(&mut TestRng::new(pool_rng.as_bytes()))
            .unwrap();
        let card = PreKeyBundle::create(
            &bob,
            &prekey,
            &tag,
            number("expires_at"),
            &mut TestRng::new(text(init, "card_rng").as_bytes()),
        )
        .unwrap();
        assert_eq!(card.to_bytes(), bytes(init, "card"));
        assert_eq!(
            &card.commitment().to_bytes()[..],
            &bytes(init, "commitment")[..]
        );
        let fixed_card = PreKeyBundle::from_bytes(&bytes(init, "card")).unwrap();
        assert!(
            ContactCommitment::from_bytes(&bytes(init, "commitment"))
                .unwrap()
                .matches(&fixed_card)
        );

        // Перше повідомлення A.
        let mut alice_rng = TestRng::new(text(init, "alice_rng").as_bytes());
        let mut alice_session = Session::initiate(
            &alice,
            &fixed_card.verify(now).unwrap(),
            config,
            form,
            &mut alice_rng,
        )
        .unwrap();
        let first_wire = bytes(init, "first_wire");
        assert_eq!(
            alice_session
                .encrypt(&bytes(init, "first_plaintext"), &aad, &mut alice_rng)
                .unwrap(),
            first_wire
        );
        assert_eq!(&alice_session.init_id()[..], &bytes(init, "init_id")[..]);

        // B приймає зафіксовані байти.
        let first = FirstMessage::open(&first_wire, &tag).unwrap();
        assert_eq!(&first.init_id()[..], &bytes(init, "init_id")[..]);
        let known = alice.public().clone();
        let responded =
            Session::respond(&bob, &mut pool, &first, |_| Some(known), &aad, config, now).unwrap();
        assert_eq!(
            &responded.plaintext[..],
            &bytes(init, "first_plaintext")[..]
        );
        assert_eq!(pool.one_time_count(), 0);
        let mut bob_session = responded.session;

        // Перша відповідь B: перший крок ratchet.
        let mut bob_rng = TestRng::new(text(ratchet, "bob_rng").as_bytes());
        let reply_wire = bytes(ratchet, "reply_wire");
        assert_eq!(
            bob_session
                .encrypt(&bytes(ratchet, "reply_plaintext"), &aad, &mut bob_rng)
                .unwrap(),
            reply_wire
        );
        assert_eq!(
            &alice_session.decrypt(&reply_wire, &aad, now).unwrap()[..],
            &bytes(ratchet, "reply_plaintext")[..]
        );

        // Наступний крок A.
        let second_wire = bytes(ratchet, "second_wire");
        assert_eq!(
            alice_session
                .encrypt(&bytes(ratchet, "second_plaintext"), &aad, &mut alice_rng)
                .unwrap(),
            second_wire
        );
        assert_eq!(
            &bob_session.decrypt(&second_wire, &aad, now).unwrap()[..],
            &bytes(ratchet, "second_plaintext")[..]
        );
    }
}
