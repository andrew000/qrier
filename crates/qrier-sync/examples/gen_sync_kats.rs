//! Створює власні KAT `tests/vectors/qrier-sync-v1.json` із цього самого коду. Вони виявляють випадкову
//! зміну формату, але не є незалежною перевіркою: незалежні перевірки лежать у `tests/noise.rs`.
//!
//! Запуск: `cargo run -p qrier-sync --example gen_sync_kats > crates/qrier-sync/tests/vectors/qrier-sync-v1.json`

#![allow(clippy::print_stdout)]

use qrier_crypto::{HybridKemSecretKey, TagKey};
use qrier_sync::{Filter, FilterClass, Hello, Message, RECIPIENT_HASHES, derive_link_keys};

#[path = "../../qrier-crypto/src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn rekey_case(index: u8) -> String {
    let mut rng = TestRng::new(&[b'r', b'e', b'k', b'e', b'y', index]);
    let handshake_hash = [index; 32];
    let mut seed = [0u8; HybridKemSecretKey::SEED_LEN];
    rand_core::Rng::fill_bytes(&mut rng, &mut seed);
    let secret = HybridKemSecretKey::from_seed(&seed);
    let (ct, ss) = secret.public_key().encapsulate(&mut rng).unwrap();
    let keys = derive_link_keys(&handshake_hash, &ss);
    format!(
        "{{\"handshake_hash\":\"{}\",\"kem_seed\":\"{}\",\"ct\":\"{}\",\"ss\":\"{}\",\"k_i\":\"{}\",\"k_r\":\"{}\",\"binding\":\"{}\"}}",
        hex(&handshake_hash),
        hex(&seed),
        hex(&ct.to_bytes()),
        hex(ss.as_bytes()),
        hex(&*keys.initiator),
        hex(&*keys.responder),
        hex(&*keys.binding),
    )
}

fn hello_case(index: u8, contacts: usize) -> String {
    let mut rng = TestRng::new(&[b'h', b'e', b'l', b'l', b'o', index]);
    let class = FilterClass::for_contacts(contacts);
    let tags: Vec<[u8; 16]> = (0..(contacts + 1) * 5)
        .map(|_| {
            let mut tag = [0u8; 16];
            rand_core::Rng::fill_bytes(&mut rng, &mut tag);
            tag
        })
        .collect();
    let (filter, attempts) = Filter::build(
        class.bytes(),
        RECIPIENT_HASHES,
        tags.iter().map(<[u8; 16]>::as_slice),
        &mut rng,
    )
    .unwrap();
    let plain = Message::Hello(Hello {
        count_log2: 7,
        newest_hour: 500_009,
        oldest_hour: 500_001,
        filter_salt: filter.salt(),
        filter: filter.bits(),
    })
    .encode()
    .unwrap();
    let tag_list: Vec<String> = tags.iter().map(|tag| format!("\"{}\"", hex(tag))).collect();
    format!(
        "{{\"contacts\":{contacts},\"attempts\":{attempts},\"tags\":[{}],\"plain\":\"{}\"}}",
        tag_list.join(","),
        hex(&plain),
    )
}

fn tags_case() -> String {
    let key = TagKey::from_bytes(&[7; 32]);
    let window: Vec<String> = key
        .window(qrier_crypto::Epoch::from_unix(1_800_000_000))
        .iter()
        .map(|tag| format!("\"{}\"", hex(tag.as_bytes())))
        .collect();
    format!("[{}]", window.join(","))
}

fn main() {
    let rekey: Vec<String> = (1..=3).map(rekey_case).collect();
    let hello = [hello_case(1, 0), hello_case(2, 2)];
    println!(
        "{{\"rekey\":[{}],\"hello\":[{}],\"window_of_key_07\":{}}}",
        rekey.join(","),
        hello.join(","),
        tags_case(),
    );
}
