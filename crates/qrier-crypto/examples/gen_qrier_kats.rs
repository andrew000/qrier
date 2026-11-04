//! Генерує власні KAT конструкцій Qrier у `tests/vectors/qrier-*.json`.
//!
//! Ці вектори фіксують формат і виявляють випадкові зміни. Вони не є незалежною перевіркою
//! правильності. Перезапуск потрібен лише за свідомої зміни формату, разом зі зміною версії
//! контексту KDF і записом в ADR.

use std::error::Error;
use std::fs;

use qrier_crypto::{HybridKemSecretKey, IdentityKeys, SigDomain};
use serde_json::json;

#[path = "../src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

fn seed<const N: usize>(label: &str) -> [u8; N] {
    let mut out = [0u8; N];
    rand_core::Rng::fill_bytes(&mut TestRng::new(label.as_bytes()), &mut out);
    out
}

fn main() -> Result<(), Box<dyn Error>> {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors");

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
