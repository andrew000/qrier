//! Генерує вектори відбитка `tests/vectors/fingerprint-v1.tsv`: `node_id`, 17 байтів Argon2id із чинними
//! параметрами й дванадцять слів. Запуск — у контейнері `dev`:
//! `cargo run --release -p qrier-core --example gen_fingerprint_kats`.
//!
//! Слова цих векторів звірено незалежно: окремий скрипт на Python брав біти з файла і слова зі списку
//! `data/bip39-english.txt` (`tests/vectors/README.md`). Argon2id перевіряє вектор RFC 9106 у `qrier-crypto`.

use std::error::Error;
use std::fmt::Write as _;
use std::fs;

use qrier_core::fingerprint::Fingerprint;
use qrier_crypto::NodeId;
use qrier_crypto::fingerprint::fingerprint_bits;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut counting = [0u8; 32];
    for (index, byte) in counting.iter_mut().enumerate() {
        *byte = u8::try_from(index)? + 1;
    }
    let mut out = String::from("# node_id\tfp (Argon2id, 17 байтів)\tслова\n");
    for node in [[0u8; 32], [0xff; 32], counting, [0x5a; 32]] {
        let node = NodeId::from_bytes(node);
        let bits = fingerprint_bits(&node)?;
        let words = Fingerprint::from_bits(&bits).to_string();
        writeln!(out, "{}\t{}\t{words}", hex(node.as_bytes()), hex(&bits))?;
    }
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/fingerprint-v1.tsv"
    );
    fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors"))?;
    fs::write(path, out)?;
    Ok(())
}
