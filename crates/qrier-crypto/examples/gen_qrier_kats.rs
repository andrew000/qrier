//! Генерує власні KAT конструкцій Qrier у `tests/vectors/qrier-*.json`.
//!
//! Ці вектори фіксують формат і виявляють випадкові зміни. Вони не є незалежною перевіркою
//! правильності. Перезапуск потрібен лише за свідомої зміни формату, разом зі зміною версії
//! контексту KDF і записом в ADR.

use std::error::Error;
use std::fs;

use qrier_crypto::{
    FirstMessage, HybridKemSecretKey, IdentityKeys, PreKeyBundle, PreKeyPool, SenderForm, Session,
    SessionConfig, SigDomain, TagKey,
};
use serde_json::{Value, json};

#[path = "../src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

fn seed<const N: usize>(label: &str) -> [u8; N] {
    let mut out = [0u8; N];
    rand_core::Rng::fill_bytes(&mut TestRng::new(label.as_bytes()), &mut out);
    out
}

const NOW: u64 = 1_800_000_000;
const EXPIRES_AT: u64 = 1_900_000_000;
const AAD: &[u8] = b"qrier kat aad";

/// Один повний обмін: картка, перше повідомлення, перша відповідь, наступний крок ініціатора.
fn session_case(case: u32, k: u32, form: SenderForm) -> Result<(Value, Value), Box<dyn Error>> {
    let alice_seed: [u8; IdentityKeys::SEED_LEN] = seed(&format!("session alice {case}"));
    let bob_seed: [u8; IdentityKeys::SEED_LEN] = seed(&format!("session bob {case}"));
    let tag_key: [u8; TagKey::LEN] = seed(&format!("session tag {case}"));
    let pool_rng = format!("session pool {case}");
    let card_rng = format!("session card {case}");
    let alice_rng = format!("session alice rng {case}");
    let bob_rng = format!("session bob rng {case}");
    let first_plaintext = format!("перше повідомлення {case}");
    let reply_plaintext = format!("відповідь {case}");
    let second_plaintext = format!("другий крок {case}");

    let alice = IdentityKeys::from_seed(&alice_seed);
    let bob = IdentityKeys::from_seed(&bob_seed);
    let mut pool = PreKeyPool::new(&mut TestRng::new(pool_rng.as_bytes()));
    let prekey = pool.generate_one_time(&mut TestRng::new(pool_rng.as_bytes()))?;
    let tag = TagKey::from_bytes(&tag_key);
    let card = PreKeyBundle::create(
        &bob,
        &prekey,
        &tag,
        EXPIRES_AT,
        &mut TestRng::new(card_rng.as_bytes()),
    )?;

    let config = SessionConfig {
        kem_every_k: k,
        ..SessionConfig::default()
    };
    let mut alice_random = TestRng::new(alice_rng.as_bytes());
    let mut alice_session = Session::initiate(
        &alice,
        &card.clone().verify(NOW)?,
        config,
        form,
        &mut alice_random,
    )?;
    let first_wire = alice_session.encrypt(first_plaintext.as_bytes(), AAD, &mut alice_random)?;

    let first = FirstMessage::open(&first_wire, &tag)?;
    let known = alice.public().clone();
    let responded = Session::respond(&bob, &mut pool, &first, |_| Some(known), AAD, config, NOW)?;
    let mut bob_session = responded.session;
    let mut bob_random = TestRng::new(bob_rng.as_bytes());
    let reply_wire = bob_session.encrypt(reply_plaintext.as_bytes(), AAD, &mut bob_random)?;
    alice_session.decrypt(&reply_wire, AAD, NOW)?;
    let second_wire = alice_session.encrypt(second_plaintext.as_bytes(), AAD, &mut alice_random)?;

    let form_name = match form {
        SenderForm::NodeIdOnly => "NodeIdOnly",
        SenderForm::FullIdentity => "FullIdentity",
    };
    let init = json!({
        "case": case,
        "kem_every_k": k,
        "sender_form": form_name,
        "alice_seed": hex::encode(alice_seed),
        "bob_seed": hex::encode(bob_seed),
        "tag_key": hex::encode(tag_key),
        "pool_rng": pool_rng,
        "card_rng": card_rng,
        "alice_rng": alice_rng,
        "expires_at": EXPIRES_AT,
        "now": NOW,
        "aad": hex::encode(AAD),
        "first_plaintext": hex::encode(&first_plaintext),
        "card": hex::encode(card.to_bytes()),
        "commitment": hex::encode(card.commitment().to_bytes()),
        "init_id": hex::encode(alice_session.init_id()),
        "first_wire": hex::encode(&first_wire),
    });
    let ratchet = json!({
        "case": case,
        "bob_rng": bob_rng,
        "reply_plaintext": hex::encode(&reply_plaintext),
        "reply_wire": hex::encode(&reply_wire),
        "second_plaintext": hex::encode(&second_plaintext),
        "second_wire": hex::encode(&second_wire),
    });
    Ok((init, ratchet))
}

fn main() -> Result<(), Box<dyn Error>> {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors");

    let mut inits = Vec::new();
    let mut ratchets = Vec::new();
    for (case, k, form) in [
        (0, 4, SenderForm::FullIdentity),
        (1, 4, SenderForm::NodeIdOnly),
        (2, 1, SenderForm::NodeIdOnly),
    ] {
        let (init, ratchet) = session_case(case, k, form)?;
        inits.push(init);
        ratchets.push(ratchet);
    }
    fs::write(
        format!("{directory}/qrier-session-init-v1.json"),
        serde_json::to_string_pretty(&inits)? + "\n",
    )?;
    fs::write(
        format!("{directory}/qrier-ratchet-v1.json"),
        serde_json::to_string_pretty(&ratchets)? + "\n",
    )?;

    let mut kem = Vec::new();
    for case in 0..3 {
        let key_seed: [u8; HybridKemSecretKey::SEED_LEN] = seed(&format!("kem key {case}"));
        let rng_seed = format!("kem rng {case}");
        let key = HybridKemSecretKey::from_seed(&key_seed);
        let (ciphertext, secret) = key
            .public_key()
            .encapsulate(&mut TestRng::new(rng_seed.as_bytes()))?;
        kem.push(json!({
            "key_seed": hex::encode(key_seed),
            "rng_seed": rng_seed,
            "public_key": hex::encode(key.public_key().to_bytes()),
            "ciphertext": hex::encode(ciphertext.to_bytes()),
            "shared_secret": hex::encode(secret.as_bytes()),
        }));
    }
    fs::write(
        format!("{directory}/qrier-hybrid-kem-v1.json"),
        serde_json::to_string_pretty(&kem)? + "\n",
    )?;

    let mut signatures = Vec::new();
    for (case, domain, name) in [
        (0, SigDomain::PreKeyBundle, "PreKeyBundle"),
        (1, SigDomain::GroupOp, "GroupOp"),
        (2, SigDomain::ChannelPost, "ChannelPost"),
    ] {
        let identity_seed: [u8; IdentityKeys::SEED_LEN] = seed(&format!("identity {case}"));
        let rng_seed = format!("sig rng {case}");
        let message = format!("повідомлення {case}");
        let identity = IdentityKeys::from_seed(&identity_seed);
        let signature = identity.sign(
            domain,
            message.as_bytes(),
            &mut TestRng::new(rng_seed.as_bytes()),
        )?;
        signatures.push(json!({
            "identity_seed": hex::encode(identity_seed),
            "rng_seed": rng_seed,
            "domain": name,
            "message": hex::encode(&message),
            "node_id": hex::encode(identity.node_id().as_bytes()),
            "public": hex::encode(identity.public().to_bytes()),
            "signature": hex::encode(signature.to_bytes()),
        }));
    }
    fs::write(
        format!("{directory}/qrier-hybrid-sig-v1.json"),
        serde_json::to_string_pretty(&signatures)? + "\n",
    )?;
    Ok(())
}
