//! X-Wing: 16 векторів (draft-connolly-cfrg-xwing-kem-11 додаток C — 3, draft-irtf-cfrg-concrete-hybrid-kems-04
//! B.2 MLKEM768-X25519 — 10, тести крейта `x-wing` 0.1.1 — 3) і нульовий секрет X25519 з обох боків (14
//! кодувань малого порядку, неканонічні кодування). Як витягнуто вектори — `docs/research/crypto-v2.md`,
//! розділ 1.1.

use qrier_crypto::CryptoError;
use qrier_crypto::xwing::{
    HybridCiphertext, HybridKemPublicKey, HybridKemSecretKey, check_x25519_public,
};
use serde_json::Value;
use x_wing::KeyExport;
use x25519_dalek::{PublicKey, StaticSecret};

fn load(name: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(format!(
        "{}/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

fn bytes(case: &Value, field: &str) -> Vec<u8> {
    hex::decode(case[field].as_str().unwrap()).unwrap()
}

/// (джерело, зерно, ek, випадковість інкапсуляції, ct, ss).
fn vectors() -> Vec<(&'static str, [Vec<u8>; 5])> {
    let mut out = Vec::new();
    for (file, source, names) in [
        (
            "xwing-draft-11.json",
            "draft-11",
            ["seed", "pk", "eseed", "ct", "ss"],
        ),
        (
            "concrete-hybrid-kems-04-mlkem768-x25519.json",
            "concrete-04",
            [
                "seed",
                "encapsulation_key",
                "randomness",
                "ciphertext",
                "shared_secret",
            ],
        ),
        (
            "x-wing-crate-0.1.1.json",
            "crate",
            ["seed", "pk", "eseed", "ct", "ss"],
        ),
    ] {
        for case in load(file) {
            out.push((source, names.map(|name| bytes(&case, name))));
        }
    }
    out
}

#[test]
fn sixteen_vectors_match() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 16);
    for (source, [seed, pk, eseed, ct, ss]) in vectors {
        let key = HybridKemSecretKey::from_seed(&seed[..].try_into().unwrap());
        assert_eq!(&key.public_key().to_bytes()[..], &pk[..], "{source}: ek");
        // Детермінована інкапсуляція — лише крейтом: обгортка бере випадковість із генератора.
        let ek = x_wing::EncapsulationKey::try_from(&pk[..]).unwrap();
        let eseed: [u8; 64] = eseed[..].try_into().unwrap();
        let (wire, secret) = ek.encapsulate_deterministic(&eseed.into());
        assert_eq!(&wire[..], &ct[..], "{source}: ct");
        assert_eq!(&secret[..], &ss[..], "{source}: ss відправника");
        assert_eq!(ek.to_bytes()[..], pk[..]);
        let ct = HybridCiphertext::from_bytes(&ct).unwrap();
        assert_eq!(
            &key.decapsulate(&ct).unwrap().as_bytes()[..],
            &ss[..],
            "{source}: ss одержувача"
        );
        HybridKemPublicKey::from_bytes(&pk).unwrap();
    }
}

const P: [u8; 32] = {
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

fn plus(base: [u8; 32], small: u8) -> [u8; 32] {
    let mut out = base;
    let mut carry = u16::from(small);
    for byte in &mut out {
        let sum = u16::from(*byte) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    out
}

/// 14 кодувань, які X25519 зводить до точки малого порядку: 5 канонічних u (0, 1, p − 1, дві точки
/// порядку 8), 2 неканонічні (p, p + 1) і всі 7 зі старшим бітом.
fn small_order() -> Vec<[u8; 32]> {
    let canonical: Vec<[u8; 32]> = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    ]
    .iter()
    .map(|hex| hex::decode(hex).unwrap().try_into().unwrap())
    .collect();
    let mut out = canonical;
    out.push(plus(P, 0));
    out.push(plus(P, 1));
    let high: Vec<[u8; 32]> = out
        .iter()
        .map(|u| {
            let mut v = *u;
            v[31] |= 0x80;
            v
        })
        .collect();
    out.extend(high);
    out
}

#[test]
fn all_fourteen_small_order_encodings_give_a_zero_secret_and_are_refused() {
    let all = small_order();
    assert_eq!(all.len(), 14);
    for u in &all {
        for scalar in [[1u8; 32], [0xa5; 32], [0xff; 32]] {
            let dh = StaticSecret::from(scalar).diffie_hellman(&PublicKey::from(*u));
            assert!(!dh.was_contributory(), "{u:02x?}");
        }
        assert_eq!(check_x25519_public(u), Err(CryptoError::InvalidKey));
    }
}

#[test]
fn non_canonical_encodings_are_refused_and_ordinary_keys_pass() {
    for k in 0..19u8 {
        assert_eq!(
            check_x25519_public(&plus(P, k)),
            Err(CryptoError::InvalidKey)
        );
    }
    for i in 0..=255u8 {
        let mut key = *PublicKey::from(&StaticSecret::from([i; 32])).as_bytes();
        assert_eq!(check_x25519_public(&key), Ok(()), "{i}");
        key[31] |= 0x80;
        assert_eq!(check_x25519_public(&key), Err(CryptoError::InvalidKey));
    }
}

/// Відправник: ключ X-Wing із `pk_X` малого порядку не розбирається.
#[test]
fn sender_refuses_a_key_with_a_small_order_x25519_part() {
    let key = HybridKemSecretKey::from_seed(&[5; 32]);
    let mut pk = key.public_key().to_bytes();
    for u in small_order() {
        pk[HybridKemPublicKey::LEN - 32..].copy_from_slice(&u);
        assert_eq!(
            HybridKemPublicKey::from_bytes(&pk).err(),
            Some(CryptoError::InvalidKey)
        );
    }
}

/// Одержувач: `ct_X` малого порядку — `KemFailure`.
#[test]
fn receiver_refuses_a_small_order_ct_x() {
    let key = HybridKemSecretKey::from_seed(&[3; 32]);
    let ek = x_wing::EncapsulationKey::try_from(&key.public_key().to_bytes()[..]).unwrap();
    let (good, _) = ek.encapsulate_deterministic(&[9u8; 64].into());
    for u in small_order() {
        let mut ct = good.to_vec();
        ct[HybridCiphertext::LEN - 32..].copy_from_slice(&u);
        assert_eq!(
            key.decapsulate(&HybridCiphertext::from_bytes(&ct).unwrap())
                .err(),
            Some(CryptoError::KemFailure)
        );
    }
}

/// Ключ ML-KEM із коефіцієнтом ≥ q (FIPS 203 §7.2) не розбирається.
#[test]
fn ml_kem_modulus_check() {
    let key = HybridKemSecretKey::from_seed(&[17; 32]);
    let mut pk = key.public_key().to_bytes();
    pk[0] = 0xff;
    pk[1] |= 0x0f;
    assert_eq!(
        HybridKemPublicKey::from_bytes(&pk).err(),
        Some(CryptoError::InvalidKey)
    );
}
