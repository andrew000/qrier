//! Вектори Ed25519: RFC 8032 §7.1.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::Value;

#[test]
fn rfc8032_section_7_1() {
    let cases: Value = serde_json::from_str(include_str!("vectors/rfc8032-ed25519.json")).unwrap();
    let cases = cases.as_array().unwrap();
    assert_eq!(cases.len(), 5);

    for case in cases {
        let bytes = |name: &str| hex::decode(case[name].as_str().unwrap()).unwrap();
        let name = &case["test"];

        let secret: [u8; 32] = bytes("secret").try_into().unwrap();
        let key = SigningKey::from_bytes(&secret);
        assert_eq!(
            &key.verifying_key().to_bytes()[..],
            &bytes("public")[..],
            "{name}"
        );

        let message = bytes("message");
        let signature = key.sign(&message);
        assert_eq!(&signature.to_bytes()[..], &bytes("signature")[..], "{name}");

        // Під час перевірки в `sig` використовується саме verify_strict.
        let public: [u8; 32] = bytes("public").try_into().unwrap();
        let public = VerifyingKey::from_bytes(&public).unwrap();
        let expected: [u8; 64] = bytes("signature").try_into().unwrap();
        public
            .verify_strict(&message, &Signature::from_bytes(&expected))
            .unwrap();

        let mut other = message.clone();
        other.push(0);
        assert!(
            public
                .verify_strict(&other, &Signature::from_bytes(&expected))
                .is_err(),
            "{name}"
        );
    }
}
