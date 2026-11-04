//! Вектори AEAD: RFC 8439 §2.8.2 і draft-irtf-cfrg-xchacha-03 A.3.1.

use qrier_crypto::CryptoError;
use qrier_crypto::aead::{open, seal, xopen, xseal};

const PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
const AAD: &str = "50515253c0c1c2c3c4c5c6c7";
const KEY: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";

fn bytes(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap()
}

fn key() -> [u8; 32] {
    bytes(KEY).try_into().unwrap()
}

#[test]
fn rfc8439_section_2_8_2() {
    let nonce: [u8; 12] = bytes("070000004041424344454647").try_into().unwrap();
    let expected = bytes(concat!(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36",
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc",
        "3ff4def08e4b7a9de576d26586cec64b6116",
        "1ae10b594f09e26a7e902ecbd0600691",
    ));
    let wire = seal(&key(), &nonce, &bytes(AAD), PLAINTEXT).unwrap();
    assert_eq!(wire, expected);
    assert_eq!(
        &open(&key(), &nonce, &bytes(AAD), &wire).unwrap()[..],
        PLAINTEXT
    );
}

#[test]
fn xchacha_draft_a_3_1() {
    let nonce: [u8; 24] = bytes("404142434445464748494a4b4c4d4e4f5051525354555657")
        .try_into()
        .unwrap();
    let expected = bytes(concat!(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
        "21f9664c97637da9768812f615c68b13b52e",
        "c0875924c1c7987947deafd8780acf49",
    ));
    let wire = xseal(&key(), &nonce, &bytes(AAD), PLAINTEXT).unwrap();
    assert_eq!(wire, expected);
    assert_eq!(
        &xopen(&key(), &nonce, &bytes(AAD), &wire).unwrap()[..],
        PLAINTEXT
    );

    let mut bad = wire;
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        xopen(&key(), &nonce, &bytes(AAD), &bad),
        Err(CryptoError::Aead)
    );
}
