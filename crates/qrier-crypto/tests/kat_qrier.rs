//! Власні KAT конструкцій Qrier: комбайнер, гібридний підпис, Node ID.
//!
//! Виявляють випадкову зміну формату, але не є незалежною перевіркою правильності:
//! файли створює `examples/gen_qrier_kats.rs` із цього самого коду.

use qrier_crypto::{
    HybridCiphertext, HybridKemSecretKey, HybridSignature, IdentityKeys, IdentityPublic, SigDomain,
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
