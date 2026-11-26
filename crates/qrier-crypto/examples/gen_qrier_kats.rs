//! Генерує власні KAT конструкцій Qrier у `tests/vectors/qrier-*.json`.
//!
//! Ці вектори фіксують формат і виявляють випадкові зміни. Вони не є незалежною перевіркою
//! правильності. Правило змін наведено в `tests/vectors/README.md`: до v0.1.0 вектори
//! перегенеруються без зміни версії контексту, після цього лише з новою версією і записом в ADR.

use std::error::Error;
use std::fs;

use qrier_crypto::pin_slots::{CLAIM_LEN, MIN_MEM_KIB};
use qrier_crypto::{
    AckSecret, DestTag, Epoch, FirstMessage, HybridKemSecretKey, IdentityKeys, PowParams,
    PreKeyBundle, PreKeyPool, RouteHint, SenderForm, SenderKeyChain, Session, SessionConfig,
    SigDomain, SlotFile, SlotParams, TagKey, pow_solve,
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
    let route_key: [u8; TagKey::LEN] = seed(&format!("session route {case}"));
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
        &TagKey::from_bytes(&route_key),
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
        "route_key": hex::encode(route_key),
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

fn hex_all<T: AsRef<[u8]>>(items: impl IntoIterator<Item = T>) -> Vec<String> {
    items.into_iter().map(hex::encode).collect()
}

fn tags_case(case: u32, unix_seconds: u64) -> Value {
    let key_bytes: [u8; TagKey::LEN] = seed(&format!("tags key {case}"));
    let ack_bytes: [u8; AckSecret::LEN] = seed(&format!("tags ack {case}"));
    let key = TagKey::from_bytes(&key_bytes);
    let epoch = Epoch::from_unix(unix_seconds);
    json!({
        "key": hex::encode(key_bytes),
        "unix_seconds": unix_seconds,
        "epoch": epoch.index(),
        "dest_tag": hex::encode(key.dest_tag(epoch).as_bytes()),
        "route_hint": hex::encode(key.route_hint(epoch).as_bytes()),
        "first_contact_tag": hex::encode(key.first_contact_tag(epoch).as_bytes()),
        "window": hex_all(key.window(epoch).iter().map(DestTag::as_bytes)),
        "route_hint_window": hex_all(key.route_hint_window(epoch).iter().map(RouteHint::as_bytes)),
        "ack_secret": hex::encode(ack_bytes),
        "ack_commit": hex::encode(AckSecret::from_bytes(&ack_bytes).commit().as_bytes()),
    })
}

fn sender_key_case(case: u32) -> Result<Value, Box<dyn Error>> {
    let rng_seed = format!("sender key {case}");
    let aad = format!("group {case}");
    let plaintexts = [
        format!("перше групове {case}"),
        format!("друге групове {case}"),
    ];
    let mut chain = SenderKeyChain::generate(&mut TestRng::new(rng_seed.as_bytes()));
    let distribution = chain.distribution().to_bytes();
    let wires = plaintexts
        .iter()
        .map(|plaintext| chain.encrypt(plaintext.as_bytes(), aad.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({
        "rng_seed": rng_seed,
        "aad": hex::encode(&aad),
        "distribution": hex::encode(&distribution[..]),
        "plaintexts": hex_all(&plaintexts),
        "wires": hex_all(&wires),
    }))
}

fn pow_case(case: u32) -> Result<Value, Box<dyn Error>> {
    let challenge: [u8; 32] = seed(&format!("pow challenge {case}"));
    let start = u64::from(case) * 1000;
    let params = PowParams {
        mem_kib: 8 + case * 8,
        iterations: 1 + case,
        difficulty_bits: 4,
    };
    let nonce = pow_solve(&challenge, params, start, 100_000)?;
    Ok(json!({
        "challenge": hex::encode(challenge),
        "start": start,
        "mem_kib": params.mem_kib,
        "iterations": params.iterations,
        "difficulty_bits": params.difficulty_bits,
        "nonce": hex::encode(nonce),
    }))
}

/// Крок випадку файлу слотів: з профілю, відкритого `by`, замінити інший профіль (`peer`) чи записати PIN
/// стирання (`nuke`) новим `pin`.
struct Step {
    by: &'static str,
    action: &'static str,
    pin: &'static str,
}

fn pin_slots_case(case: u32) -> Result<Value, Box<dyn Error>> {
    let pepper: [u8; 32] = seed(&format!("pin pepper {case}"));
    let rng_seed = format!("pin rng {case}");
    let params = SlotParams {
        mem_kib: MIN_MEM_KIB,
        iterations: 1,
        parallelism: 1,
    };
    let first = ["x pin 0", "x pin 1", "x pin 2", "x pin 3"][case as usize];
    let step = |by, action, pin| Step { by, action, pin };
    // Випадок 3 — заміни з обох боків: Y замінюється з X, потім X — з нового Y (ADR-0098).
    let steps: Vec<Step> = match case {
        0 => vec![],
        1 => vec![step(first, "peer", "y pin 1")],
        2 => vec![
            step(first, "peer", "y pin 2"),
            step("y pin 2", "nuke", "nuke pin 2"),
        ],
        _ => vec![
            step(first, "peer", "y pin 3a"),
            step(first, "peer", "y pin 3b"),
            step("y pin 3b", "nuke", "nuke pin 3"),
            step("y pin 3b", "peer", "x pin 3b"),
        ],
    };
    let dead: &[&str] = if case == 3 {
        &["x pin 3", "y pin 3a"]
    } else {
        &[]
    };

    let mut rng = TestRng::new(rng_seed.as_bytes());
    let (mut file, _) = SlotFile::create(first.as_bytes(), &pepper, params, &mut rng)?;
    let mut json_steps = Vec::new();
    for (number, Step { by, action, pin }) in steps.iter().enumerate() {
        let session = file.unlock(by.as_bytes(), &pepper)?;
        let claim: [u8; 32] = seed(&format!("pin claim {case} {number}"));
        let claim: [u8; CLAIM_LEN] = claim[..CLAIM_LEN].try_into()?;
        if *action == "peer" {
            file.replace_peer(&session, pin.as_bytes(), &pepper, &claim, &mut rng)?;
        } else {
            file.set_nuke(&session, pin.as_bytes(), &pepper, &mut rng)?;
        }
        json_steps.push(json!({
            "by": hex::encode(by),
            "action": action,
            "pin": hex::encode(pin),
            "claim": hex::encode(claim),
        }));
    }

    let mut pins = vec![first];
    pins.extend(steps.iter().map(|step| step.pin));
    let mut records = Vec::new();
    for pin in pins.into_iter().filter(|pin| !dead.contains(pin)) {
        let opened = file.unlock(pin.as_bytes(), &pepper)?;
        records.push(json!({
            "pin": hex::encode(pin),
            "kind": format!("{:?}", opened.kind()),
            "slot": opened.slot(),
            "profile_key": hex::encode(opened.profile_key().as_bytes()),
            "claim": hex::encode(opened.claim()),
        }));
    }
    Ok(json!({
        "rng_seed": rng_seed,
        "pepper": hex::encode(pepper),
        "mem_kib": params.mem_kib,
        "iterations": params.iterations,
        "parallelism": params.parallelism,
        "first": hex::encode(first),
        "steps": json_steps,
        "records": records,
        "dead": dead.iter().map(hex::encode).collect::<Vec<_>>(),
        "file": hex::encode(file.to_bytes()),
    }))
}

fn main() -> Result<(), Box<dyn Error>> {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors");

    // `qrier-pin-slots-v1.json`, `-v1-r2.json` і `-v2.json` заморожено: файли версій 1 і 2. Тест перевіряє,
    // що новий код не відкриває їх жодним PIN (ADR-0098, рішення власника 2026-11-25). Версія 3 — у `-v3.json`.
    let pin_slots = (0..4).map(pin_slots_case).collect::<Result<Vec<_>, _>>()?;
    fs::write(
        format!("{directory}/qrier-pin-slots-v3.json"),
        serde_json::to_string_pretty(&pin_slots)? + "\n",
    )?;

    let tags = vec![
        tags_case(0, 1_800_000_000),
        tags_case(1, 0),
        tags_case(2, 4_000_000_000),
    ];
    fs::write(
        format!("{directory}/qrier-tags-v1.json"),
        serde_json::to_string_pretty(&tags)? + "\n",
    )?;

    let sender_keys = (0..3).map(sender_key_case).collect::<Result<Vec<_>, _>>()?;
    fs::write(
        format!("{directory}/qrier-sender-key-v1.json"),
        serde_json::to_string_pretty(&sender_keys)? + "\n",
    )?;

    let pow = (0..3).map(pow_case).collect::<Result<Vec<_>, _>>()?;
    fs::write(
        format!("{directory}/qrier-pow-v1.json"),
        serde_json::to_string_pretty(&pow)? + "\n",
    )?;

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
