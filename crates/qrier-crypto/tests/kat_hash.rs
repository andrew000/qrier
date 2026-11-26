//! Тегований SHA-256 (`hash::tagged`, ADR-0001): вектори `qrier-tagged-hash-v1.json` пораховано незалежно,
//! крейтом `hashlib` Python, а не цим кодом. Мітки — ті, що вживає Qrier, і одна мітка BIP-340.

use qrier_crypto::hash::tagged;
use serde_json::Value;

#[test]
fn tagged_hash_matches_independent_vectors() {
    let document: Value =
        serde_json::from_str(include_str!("vectors/qrier-tagged-hash-v1.json")).unwrap();
    let cases = document["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for case in cases {
        let tag = case["tag"].as_str().unwrap();
        let message = hex::decode(case["message"].as_str().unwrap()).unwrap();
        let expected = hex::decode(case["hash"].as_str().unwrap()).unwrap();
        assert_eq!(&tagged(tag, &[&message])[..], &expected[..], "{tag}");
        // Розбиття повідомлення на частини не змінює хеша.
        let (left, right) = message.split_at(message.len() / 2);
        assert_eq!(&tagged(tag, &[left, right])[..], &expected[..], "{tag}");
    }
}
