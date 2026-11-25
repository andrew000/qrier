//! KAT відбитка (ADR-0075): `tests/vectors/fingerprint-v1.tsv` — `node_id`, вихід Argon2id із чинними
//! параметрами (64 МіБ, t = 3, p = 1) і дванадцять слів. Слова звірено незалежно від коду (`tests/vectors/README.md`).

use qrier_core::fingerprint::{self, Fingerprint};
use qrier_crypto::NodeId;
use qrier_crypto::fingerprint::fingerprint_bits;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn fingerprints_match_the_vectors() {
    let mut count = 0;
    for line in include_str!("vectors/fingerprint-v1.tsv").lines() {
        if line.starts_with('#') {
            continue;
        }
        let [node, bits, words] = line.split('\t').collect::<Vec<_>>()[..] else {
            panic!("рядок вектора: {line}");
        };
        let node = NodeId::from_bytes(unhex(node).try_into().unwrap());
        let bits: [u8; 17] = unhex(bits).try_into().unwrap();
        assert_eq!(fingerprint_bits(&node).unwrap(), bits);
        let expected = Fingerprint::parse(words).unwrap();
        assert_eq!(Fingerprint::from_bits(&bits), expected);
        assert_eq!(Fingerprint::from_bits(&bits).to_string(), words);
        assert_eq!(fingerprint::compute(&node).unwrap(), expected);
        count += 1;
    }
    assert_eq!(count, 4);
}
