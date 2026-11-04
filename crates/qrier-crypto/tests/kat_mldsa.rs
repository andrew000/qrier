//! Вектори NIST ACVP для ML-DSA-65: генерація, підпис, перевірка (лише режим pure).
//!
//! Файли фільтрує `examples/filter_acvp.rs`; джерела описано в `tests/vectors/README.md`.
//! Розгорнутий формат `sk` застарілий у `ml-dsa`, але саме його подає ACVP.

#![allow(deprecated)]

use ml_dsa::signature::Keypair as _;
use ml_dsa::{B32, MlDsa65, Seed, Signature, SigningKey, VerifyingKey};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes};
use serde_json::Value;

fn document(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap_or("")).unwrap()
}

fn verifying_key(data: &[u8]) -> VerifyingKey<MlDsa65> {
    VerifyingKey::decode(&EncodedVerifyingKey::<MlDsa65>::try_from(data).unwrap())
}

#[test]
fn key_generation() {
    let document = document(include_str!("vectors/acvp/ML-DSA-keyGen-FIPS204.json"));
    let mut count = 0;
    for group in document["testGroups"].as_array().unwrap() {
        assert_eq!(group["parameterSet"], "ML-DSA-65");
        for test in group["tests"].as_array().unwrap() {
            let seed = Seed::try_from(&bytes(&test["seed"])[..]).unwrap();
            let key = SigningKey::<MlDsa65>::from_seed(&seed);
            assert_eq!(
                &key.verifying_key().encode()[..],
                &bytes(&test["pk"])[..],
                "tcId {}",
                test["tcId"]
            );
            assert_eq!(
                &key.expanded_key().to_expanded()[..],
                &bytes(&test["sk"])[..],
                "tcId {}",
                test["tcId"]
            );
            count += 1;
        }
    }
    assert!(count >= 25, "знайдено {count}");
}

#[test]
fn signature_generation() {
    let document = document(include_str!("vectors/acvp/ML-DSA-sigGen-FIPS204.json"));
    let mut covered = [false; 4];
    for group in document["testGroups"].as_array().unwrap() {
        assert_eq!(group["parameterSet"], "ML-DSA-65");
        let deterministic = group["deterministic"].as_bool().unwrap();
        let external = group["signatureInterface"] == "external";
        covered[usize::from(deterministic) * 2 + usize::from(external)] = true;

        for test in group["tests"].as_array().unwrap() {
            let sk = ExpandedSigningKeyBytes::<MlDsa65>::try_from(&bytes(&test["sk"])[..]).unwrap();
            let sk = ExpandedSigningKey::<MlDsa65>::from_expanded(&sk);
            let message = bytes(&test["message"]);
            let context = bytes(&test["context"]);
            let rnd = if deterministic {
                B32::default()
            } else {
                B32::try_from(&bytes(&test["rnd"])[..]).unwrap()
            };

            let signature = if external {
                // FIPS 204, алгоритм 2: M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M.
                let prefix = [0u8, u8::try_from(context.len()).unwrap()];
                sk.sign_internal(&[&prefix, &context, &message], &rnd)
            } else {
                sk.sign_internal(&[&message], &rnd)
            };
            assert_eq!(
                &signature.encode()[..],
                &bytes(&test["signature"])[..],
                "tcId {}",
                test["tcId"]
            );
            if deterministic && external {
                let direct = sk.sign_deterministic(&message, &context).unwrap();
                assert_eq!(direct.encode(), signature.encode());
            }
        }
    }
    assert!(covered.iter().all(|&flag| flag), "покриття {covered:?}");
}

#[test]
fn signature_verification() {
    let document = document(include_str!("vectors/acvp/ML-DSA-sigVer-FIPS204.json"));
    let (mut accepted, mut rejected) = (0, 0);
    for group in document["testGroups"].as_array().unwrap() {
        assert_eq!(group["parameterSet"], "ML-DSA-65");
        let external = group["signatureInterface"] == "external";
        for test in group["tests"].as_array().unwrap() {
            let key = verifying_key(&bytes(&test["pk"]));
            let message = bytes(&test["message"]);
            let context = bytes(&test["context"]);
            let encoded = EncodedSignature::<MlDsa65>::try_from(&bytes(&test["signature"])[..]);
            let result = encoded
                .ok()
                .and_then(|encoded| Signature::<MlDsa65>::decode(&encoded))
                .is_some_and(|signature| {
                    if external {
                        key.verify_with_context(&message, &context, &signature)
                    } else {
                        key.verify_internal(&message, &signature)
                    }
                });
            let expected = test["testPassed"].as_bool().unwrap();
            assert_eq!(
                result, expected,
                "tcId {} ({})",
                test["tcId"], test["reason"]
            );
            if expected {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
    }
    assert!(
        accepted > 0 && rejected > 0,
        "покриття {accepted}/{rejected}"
    );
}
