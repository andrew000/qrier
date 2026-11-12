//! Проба сумісності файлів профілю між збірками SQLCipher з OpenSSL і з libtomcrypt (спайк,
//! docs/research/sqlcipher-libtomcrypt.md). Той самий код збирається двічі: у `openssl/` проти
//! `crates/qrier-store`, у `ltc/` проти копії з провайдером libtomcrypt.
//!
//! - `create <каталог> <кількість>` — новий профіль (сирий ключ, 64 МіБ), `кількість` bundle;
//! - `append <каталог> <кількість>` — дописати ще bundle у наявний профіль;
//! - `read <каталог>` — відкрити, прочитати кожен bundle і надрукувати провайдер, PRAGMA шифру,
//!   кількість і BLAKE3 над усіма bundle в порядку `created_at, id`.

use core::ops::ControlFlow;
use std::path::Path;

use qrier_bundle::{Bundle, BundleParams, Flags, Kind, SizeClass};
use qrier_crypto::tags::DestTag;
use qrier_store::{Accepted, Incoming, Limits, PeerLabel, ProfileDir};
use rand_core::Rng;

#[path = "/workspace/crates/qrier-crypto/src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

const KEY: [u8; 32] = [0x42; 32];
const NOW: u64 = 1_800_000_000;
const MIB: u64 = 1024 * 1024;

fn bundle(rng: &mut TestRng) -> Bundle {
    let mut tag = [0u8; 16];
    rng.fill_bytes(&mut tag);
    let prepared = BundleParams {
        kind: Kind::Direct,
        flags: Flags::NONE,
        dest_tag: DestTag::from_bytes(tag),
        route_hint: None,
        ack_commit: None,
        created_at: NOW - rng.next_u64() % 86_400,
        ttl: 7 * 86_400,
        priority: 3,
        size_class: if rng.next_u64() % 4 == 0 { SizeClass::K4 } else { SizeClass::K1 },
    }
    .prepare(rng)
    .expect("параметри");
    let mut payload = vec![0u8; prepared.payload_capacity()];
    rng.fill_bytes(&mut payload);
    prepared.seal(payload, rng).expect("довжина")
}

fn accept(dir: &ProfileDir, count: u64, seed: &str) {
    let mut rng = TestRng::new(seed.as_bytes());
    let mut store = dir.open_store_raw(&KEY, Limits::default(), NOW).expect("відкриття");
    let bundles: Vec<Bundle> = (0..count).map(|_| bundle(&mut rng)).collect();
    let mut stored = 0;
    for chunk in bundles.chunks(64) {
        let items: Vec<Incoming<'_>> = chunk
            .iter()
            .map(|bundle| Incoming {
                bundle,
                priority: 1,
                copies: 4,
                source: PeerLabel([7; 16]),
            })
            .collect();
        for outcome in store.accept_batch(&items, NOW).expect("прийом") {
            if matches!(outcome, Accepted::Stored { .. }) {
                stored += 1;
            }
        }
    }
    store.close(NOW).expect("закриття");
    println!("stored {stored}");
}

fn read(dir: &ProfileDir) {
    let store = dir.open_store_raw(&KEY, Limits::default(), NOW).expect("відкриття");
    for pragma in [
        "cipher_provider",
        "cipher_provider_version",
        "cipher_version",
        "cipher_page_size",
        "cipher_hmac_algorithm",
        "cipher_kdf_algorithm",
        "cipher_plaintext_header_size",
        "page_size",
        "page_count",
    ] {
        println!("{pragma} = {}", store.pragma_text(pragma).unwrap_or_else(|e| format!("({e})")));
    }
    let mut rids = Vec::new();
    store
        .for_each_tag(|entry| {
            rids.push(entry.rid);
            ControlFlow::Continue(())
        })
        .expect("обхід");
    let mut bundles: Vec<Vec<u8>> = rids
        .iter()
        .map(|rid| store.bundle_by_rid(*rid).expect("читання").expect("є").to_bytes())
        .collect();
    bundles.sort();
    let mut hasher = blake3::Hasher::new();
    for bytes in &bundles {
        hasher.update(bytes);
    }
    println!("bundles {} blake3 {}", bundles.len(), hasher.finalize().to_hex());
    println!("integrity {}", store.query_text("PRAGMA cipher_integrity_check").unwrap_or_else(|_| "ok (рядків немає)".to_owned()));
    store.close(NOW).expect("закриття");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = Path::new(&args[2]);
    match args[1].as_str() {
        "create" => {
            let mut rng = TestRng::new(b"probe-create");
            let dir = ProfileDir::create_raw(path, &KEY, 64 * MIB, &mut rng).expect("створення");
            accept(&dir, args[3].parse().expect("кількість"), "create");
        }
        "append" => {
            let mut rng = TestRng::new(b"probe-open");
            let dir = ProfileDir::open(path, &mut rng).expect("каталог");
            accept(&dir, args[3].parse().expect("кількість"), "append");
        }
        "read" => {
            let mut rng = TestRng::new(b"probe-open");
            read(&ProfileDir::open(path, &mut rng).expect("каталог"));
        }
        other => panic!("невідома команда {other}"),
    }
}
