//! Вектори HMAC-SHA-256 (RFC 4231, 4.2–4.8) і HKDF-SHA-256 (RFC 5869, A.1–A.3) для `kdf::hmac` і
//! `kdf::hkdf`. JSON витягнуто з тексту RFC (`spikes/crypto-v2/vectors/parse_rfcs.py`; SHA-256 текстів RFC —
//! `docs/research/crypto-v2.md`, розділ 2.2).

use qrier_crypto::kdf;
use serde_json::Value;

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

#[test]
fn hmac_sha256_rfc4231() {
    let cases = load("rfc4231-sha256.json");
    assert_eq!(cases.len(), 7);
    for case in &cases {
        let tag = kdf::hmac(&bytes(case, "key"), &[&bytes(case, "data")]);
        let expected = bytes(case, "mac");
        assert_eq!(&tag[..expected.len()], &expected[..], "{}", case["case"]);
    }
}

#[test]
fn hkdf_sha256_rfc5869() {
    let cases = load("rfc5869-sha256.json");
    assert_eq!(cases.len(), 3);
    for case in &cases {
        let mut okm = vec![0u8; usize::try_from(case["L"].as_u64().unwrap()).unwrap()];
        kdf::hkdf(
            &bytes(case, "salt"),
            &[&bytes(case, "IKM")],
            &[&bytes(case, "info")],
            &mut okm,
        );
        assert_eq!(okm, bytes(case, "OKM"));
    }
}
