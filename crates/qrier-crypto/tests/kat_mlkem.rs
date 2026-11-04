//! Вектори NIST ACVP для ML-KEM-768: генерація, інкапсуляція, декапсуляція, перевірки ключів.
//!
//! Файли фільтрує `examples/filter_acvp.rs`; джерела описано в `tests/vectors/README.md`.
//! Розгорнутий формат `dk` застарілий у `ml-kem`, але саме його подає ACVP.

#![allow(deprecated)]

use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey,
    ExpandedKeyEncoding, Key, KeyExport, MlKem768, Seed,
};
use serde_json::Value;

fn document(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn encapsulation_key(data: &[u8]) -> Option<EncapsulationKey<MlKem768>> {
    let key = Key::<EncapsulationKey<MlKem768>>::try_from(data).ok()?;
    EncapsulationKey::<MlKem768>::new(&key).ok()
}

fn expanded(data: &[u8]) -> Option<DecapsulationKey<MlKem768>> {
    let key = ExpandedDecapsulationKey::<MlKem768>::try_from(data).ok()?;
    DecapsulationKey::<MlKem768>::from_expanded(&key).ok()
}

#[test]
fn key_generation() {
    let document = document(include_str!("vectors/acvp/ML-KEM-keyGen-FIPS203.json"));
    let mut count = 0;
    for group in document["testGroups"].as_array().unwrap() {
        assert_eq!(group["parameterSet"], "ML-KEM-768");
        for test in group["tests"].as_array().unwrap() {
            let mut seed = bytes(&test["d"]);
            seed.extend_from_slice(&bytes(&test["z"]));
            let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::try_from(&seed[..]).unwrap());
            assert_eq!(
                &dk.encapsulation_key().to_bytes()[..],
                &bytes(&test["ek"])[..],
                "tcId {}",
                test["tcId"]
            );
            assert_eq!(
                &dk.to_expanded_bytes()[..],
                &bytes(&test["dk"])[..],
                "tcId {}",
                test["tcId"]
            );
            count += 1;
        }
    }
    assert!(count >= 25, "знайдено {count}");
}

#[test]
fn encapsulation_decapsulation_and_key_checks() {
    let document = document(include_str!("vectors/acvp/ML-KEM-encapDecap-FIPS203.json"));
    let mut counts = [0usize; 4];
    for group in document["testGroups"].as_array().unwrap() {
        assert_eq!(group["parameterSet"], "ML-KEM-768");
        let function = group["function"].as_str().unwrap();
        for test in group["tests"].as_array().unwrap() {
            let id = &test["tcId"];
            match function {
                "encapsulation" => {
                    let ek = encapsulation_key(&bytes(&test["ek"])).unwrap();
                    let m = ml_kem::B32::try_from(&bytes(&test["m"])[..]).unwrap();
                    let (c, k) = ek.encapsulate_deterministic(&m);
                    assert_eq!(&c[..], &bytes(&test["c"])[..], "tcId {id}");
                    assert_eq!(&k[..], &bytes(&test["k"])[..], "tcId {id}");
                    counts[0] += 1;
                }
                "decapsulation" => {
                    let dk = expanded(&bytes(&test["dk"])).unwrap();
                    let c = Ciphertext::<MlKem768>::try_from(&bytes(&test["c"])[..]).unwrap();
                    assert_eq!(&dk.decapsulate(&c)[..], &bytes(&test["k"])[..], "tcId {id}");
                    counts[1] += 1;
                }
                "encapsulationKeyCheck" => {
                    let accepted = encapsulation_key(&bytes(&test["ek"])).is_some();
                    assert_eq!(accepted, test["testPassed"].as_bool().unwrap(), "tcId {id}");
                    counts[2] += 1;
                }
                "decapsulationKeyCheck" => {
                    let accepted = expanded(&bytes(&test["dk"])).is_some();
                    assert_eq!(accepted, test["testPassed"].as_bool().unwrap(), "tcId {id}");
                    counts[3] += 1;
                }
                other => panic!("невідома функція {other}"),
            }
        }
    }
    assert!(counts.iter().all(|&count| count > 0), "покриття {counts:?}");
}
