//! Офіційні вектори BLAKE3: хешування, ключове хешування, виведення ключа.
//!
//! `derive_key` перевіряється через обгортку `qrier_crypto::kdf::derive_key`, зокрема
//! розбиття входу на частини.

use qrier_crypto::kdf::derive_key;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/blake3-test-vectors.json")).unwrap()
}

/// Вхід вектора: байти 0, 1, …, 250, 0, 1, … заданої довжини.
fn input(length: u64) -> Vec<u8> {
    (0..length).map(|i| (i % 251) as u8).collect()
}

#[test]
fn official_vectors() {
    let vectors = vectors();
    let key: &[u8; 32] = vectors["key"]
        .as_str()
        .unwrap()
        .as_bytes()
        .try_into()
        .unwrap();
    let context = vectors["context_string"].as_str().unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() > 30);

    for case in cases {
        let data = input(case["input_len"].as_u64().unwrap());
        let prefix = |name: &str| case[name].as_str().unwrap()[..64].to_owned();

        assert_eq!(blake3::hash(&data).to_hex().as_str(), prefix("hash"));
        assert_eq!(
            blake3::keyed_hash(key, &data).to_hex().as_str(),
            prefix("keyed_hash")
        );

        let (left, right) = data.split_at(data.len() / 2);
        assert_eq!(
            hex::encode(*derive_key(context, &[&data])),
            prefix("derive_key")
        );
        assert_eq!(
            hex::encode(*derive_key(context, &[left, right])),
            prefix("derive_key"),
            "вхід, розбитий на частини"
        );
    }
}
