//! HKDF-SHA-256 і HMAC-SHA-256 крейтів `hkdf` 0.13.0 і `hmac` 0.13.0 на `sha2` 0.11.1 (той самий, що в
//! Cargo.lock) проти векторів RFC 5869 і RFC 4231; пропоновані формули `docs/research/crypto-v2.md`,
//! розділ 2.2, як виконуваний код.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn load(file: &str) -> Vec<Value> {
    let text =
        std::fs::read_to_string(format!("{}/vectors/{file}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn hkdf_sha256_rfc5869() {
    let cases = load("rfc5869-sha256.json");
    assert_eq!(cases.len(), 3);
    for c in cases {
        let s = |k: &str| unhex(c[k].as_str().unwrap());
        let salt = s("salt");
        let (prk, hk) =
            Hkdf::<Sha256>::extract(if salt.is_empty() { None } else { Some(&salt) }, &s("IKM"));
        assert_eq!(prk.to_vec(), s("PRK"));
        let mut okm = vec![0u8; c["L"].as_u64().unwrap() as usize];
        hk.expand(&s("info"), &mut okm).unwrap();
        assert_eq!(okm, s("OKM"));
    }
}

#[test]
fn hmac_sha256_rfc4231() {
    let cases = load("rfc4231-sha256.json");
    assert_eq!(cases.len(), 7);
    for c in cases {
        let s = |k: &str| unhex(c[k].as_str().unwrap());
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&s("key")).unwrap();
        mac.update(&s("data"));
        let tag = mac.finalize().into_bytes();
        let want = s("mac");
        assert_eq!(&tag[..want.len()], &want[..], "case {}", c["case"]);
    }
}

// ---------------------------------------------------------------------------------------------
// Пропоновані формули.

/// Відкритий хеш із доменним розділенням: перший блок SHA-256 (64 байти) — довжина мітки (1 байт),
/// мітка ASCII і нулі. Префікс рівно в один блок: стан після нього можна обчислити наперед, а різні
/// мітки дають різні перші блоки (довжина стоїть першою, тож «мітка + нулі» не збігається з довшою
/// міткою). Частини змінної довжини кодуються викликачем із довжиною.
fn tagged(label: &str, parts: &[&[u8]]) -> [u8; 32] {
    assert!(label.len() <= 63 && label.is_ascii());
    let mut block = [0u8; 64];
    block[0] = label.len() as u8;
    block[1..=label.len()].copy_from_slice(label.as_bytes());
    let mut h = Sha256::new();
    h.update(block);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// KDF_RK специфікації Double Ratchet [Signal, §5.2] з шифруванням заголовків (§4.2): HKDF, сіль —
/// корінь, вхід — вихід DH (у нас — DH ‖ секрет X-Wing на PQ-кроці), info — мітка застосунку;
/// 96 байтів: новий корінь, ключ ланцюга, наступний ключ заголовків.
fn kdf_rk(root: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(root), input);
    let mut out = [0u8; 96];
    hk.expand(b"qrier 2027 ratchet-root v1", &mut out).unwrap();
    (
        out[..32].try_into().unwrap(),
        out[32..64].try_into().unwrap(),
        out[64..].try_into().unwrap(),
    )
}

/// KDF_CK [Signal, §5.2]: HMAC-SHA-256 з ключем ланцюга, вхід 0x01 — ключ повідомлення, 0x02 —
/// наступний ключ ланцюга.
fn kdf_ck(chain: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let prf = |byte: u8| -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(chain).unwrap();
        mac.update(&[byte]);
        mac.finalize().into_bytes().into()
    };
    (prf(0x02), prf(0x01))
}

/// Тег адресата: HMAC-SHA-256 як PRF, обрізаний до 16 байтів.
fn dest_tag(key: &[u8; 32], epoch: u64) -> [u8; 16] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    mac.update(b"qrier 2027 dest-tag v1");
    mac.update(&epoch.to_le_bytes());
    mac.finalize().into_bytes()[..16].try_into().unwrap()
}

#[test]
fn tagged_hash_separates_labels_and_matches_a_midstate() {
    assert_ne!(
        tagged("qrier merkle-leaf", &[b"x"]),
        tagged("qrier merkle-node", &[b"x"])
    );
    // "ab" + 0 і "ab\0": довжина в першому байті розрізняє.
    assert_ne!(tagged("ab", &[b"\0c"]), tagged("ab\0", &[b"c"]));
    // Той самий результат, якщо перший блок подати окремо (стан після нього можна кешувати).
    let mut h = Sha256::new();
    let mut block = [0u8; 64];
    block[0] = 5;
    block[1..6].copy_from_slice(b"label");
    h.update(block);
    let cached = h.clone();
    let mut a = cached.clone();
    a.update(b"msg");
    assert_eq!(<[u8; 32]>::from(a.finalize()), tagged("label", &[b"msg"]));
}

#[test]
fn ratchet_kdfs_are_deterministic_and_separated() {
    let (root, chain, header) = kdf_rk(&[1; 32], &[2; 64]);
    assert!(root != chain && chain != header && root != header);
    let (next, message) = kdf_ck(&chain);
    assert_ne!(next, message);
    assert_ne!(kdf_rk(&[1; 32], &[3; 64]).0, root);
    assert_ne!(dest_tag(&[4; 32], 1), dest_tag(&[4; 32], 2));
}
