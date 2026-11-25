//! Власні KAT формату: виведення ключів rekey, байти `Hello`, індекси фільтра. Файл створює
//! `examples/gen_sync_kats.rs` із цього самого коду, тому вони виявляють випадкову зміну, але не
//! доводять правильності. Незалежну перевірку KDF і шифру дає `tests/noise.rs`, а тут той самий KDF
//! перераховано окремо ще й прямо крейтами `hkdf`, `hmac` і `sha2`.

use qrier_crypto::{HybridCiphertext, HybridKemSecretKey};
use qrier_sync::{Filter, Hello, Message, RECIPIENT_HASHES, derive_link_keys};
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/qrier-sync-v1.json");

fn document() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

fn bytes(case: &Value, name: &str) -> Vec<u8> {
    hex::decode(case[name].as_str().unwrap()).unwrap()
}

fn independent(context: &str, hash: &[u8], ss: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(hash), ss)
        .expand(context.as_bytes(), &mut out)
        .unwrap();
    out
}

#[test]
fn rekey_keys_match_the_vectors_and_the_published_derivation() {
    let document = document();
    let cases = document["rekey"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for case in cases {
        let hash: [u8; 32] = bytes(case, "handshake_hash").try_into().unwrap();
        let seed: [u8; HybridKemSecretKey::SEED_LEN] = bytes(case, "kem_seed").try_into().unwrap();
        let secret = HybridKemSecretKey::from_seed(&seed);
        let ct = HybridCiphertext::from_bytes(&bytes(case, "ct")).unwrap();
        let ss = secret.decapsulate(&ct).unwrap();
        assert_eq!(&ss.as_bytes()[..], &bytes(case, "ss")[..]);

        let keys = derive_link_keys(&hash, &ss);
        assert_eq!(&keys.initiator[..], &bytes(case, "k_i")[..]);
        assert_eq!(&keys.responder[..], &bytes(case, "k_r")[..]);
        assert_eq!(&keys.binding[..], &bytes(case, "binding")[..]);

        assert_eq!(
            *keys.initiator,
            independent("qrier 2026-11-25 link-i2r v1", &hash, ss.as_bytes())
        );
        assert_eq!(
            *keys.responder,
            independent("qrier 2026-11-25 link-r2i v1", &hash, ss.as_bytes())
        );
        assert_eq!(
            *keys.binding,
            independent("qrier 2026-11-25 link-binding v1", &hash, ss.as_bytes())
        );
    }
}

#[test]
fn hello_bytes_and_filter_bits_match_the_vectors() {
    let document = document();
    let cases = document["hello"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let plain = bytes(case, "plain");
        let message = Message::decode(&plain).unwrap();
        assert_eq!(message.encode().unwrap(), plain);
        let Message::Hello(hello) = message else {
            panic!("не Hello");
        };
        let Hello {
            count_log2,
            newest_hour,
            oldest_hour,
            filter_salt,
            filter,
        } = hello;
        assert_eq!(
            (count_log2, newest_hour, oldest_hour),
            (7, 500_009, 500_001)
        );
        assert_eq!(filter.len(), 2048);
        let parsed = Filter::parse(filter_salt, filter, RECIPIENT_HASHES).unwrap();
        for tag in case["tags"].as_array().unwrap() {
            let tag = hex::decode(tag.as_str().unwrap()).unwrap();
            assert!(parsed.contains(&tag));
        }
    }
}

#[test]
fn fixed_offsets_of_the_first_hello_are_as_published() {
    let document = document();
    let plain = bytes(&document["hello"][0], "plain");
    assert_eq!(plain.len(), 2_091);
    assert_eq!(plain[0], 0x10);
    assert_eq!(plain[1], 0);
    assert_eq!(plain[2], 7);
    assert_eq!(&plain[3..7], &500_009u32.to_le_bytes());
    assert_eq!(&plain[7..11], &500_001u32.to_le_bytes());
}

#[test]
fn tag_window_of_a_fixed_key_is_stable() {
    let document = document();
    let window: Vec<String> = document["window_of_key_07"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tag| tag.as_str().unwrap().to_string())
        .collect();
    let key = qrier_crypto::TagKey::from_bytes(&[7; 32]);
    let now = qrier_crypto::Epoch::from_unix(1_800_000_000);
    let got: Vec<String> = key
        .window(now)
        .iter()
        .map(|tag| hex::encode(tag.as_bytes()))
        .collect();
    assert_eq!(got, window);
    assert_eq!(window.len(), 5);
}
