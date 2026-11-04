//! Власні KAT формату: зафіксовані байти розбираються, а ті самі кроки відтворюють їх.
//!
//! Виявляють випадкову зміну формату, але не є незалежною перевіркою правильності: файл створює
//! `examples/gen_bundle_kats.rs` із цього самого коду.

use qrier_bundle::{
    AckProof, Body, Bundle, BundleParams, Envelope, Flags, Kind, SizeClass, pad, unpad,
};
use qrier_crypto::tags::{AckCommit, DestTag, RouteHint};
use qrier_crypto::{AckSecret, PowParams};
use rand_core::Rng as _;
use serde_json::Value;

#[path = "../../qrier-crypto/src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

const NOW: u64 = 1_800_000_000;

fn document() -> Value {
    serde_json::from_str(include_str!("vectors/qrier-bundle-v1.json")).unwrap()
}

fn hex_of(value: &Value, name: &str) -> Vec<u8> {
    hex::decode(value[name].as_str().unwrap()).unwrap()
}

fn bytes<const N: usize>(label: &str) -> [u8; N] {
    let mut out = [0u8; N];
    TestRng::new(label.as_bytes()).fill_bytes(&mut out);
    out
}

fn payload(label: &str, class: SizeClass) -> Vec<u8> {
    let mut out = vec![0u8; class.payload_capacity()];
    TestRng::new(label.as_bytes()).fill_bytes(&mut out);
    out
}

fn fixed(name: &str) -> (Value, Bundle) {
    let document = document();
    let case = document["bundles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap()
        .clone();
    let bundle = Bundle::from_bytes(&hex_of(&case, "bundle")).unwrap();
    assert_eq!(&bundle.id()[..], &hex_of(&case, "id")[..]);
    assert_eq!(&bundle.aad()[..], &hex_of(&case, "aad")[..]);
    assert_eq!(bundle.to_bytes(), hex_of(&case, "bundle"));
    (case, bundle)
}

fn rng_of(case: &Value) -> TestRng {
    TestRng::new(case["rng_seed"].as_str().unwrap().as_bytes())
}

#[test]
fn direct_bundle() {
    let (case, bundle) = fixed("direct");
    assert_eq!(bundle.kind(), Kind::Direct);
    assert_eq!(bundle.flags(), Flags::NONE);
    assert_eq!(bundle.size_class(), SizeClass::K1);
    assert_eq!(bundle.created_at(), NOW);
    assert_eq!(bundle.ttl(), 604_800);
    assert_eq!(bundle.priority(), 1);
    assert_eq!(bundle.hops(), 0);

    let mut rng = rng_of(&case);
    let rebuilt = BundleParams {
        kind: Kind::Direct,
        flags: Flags::NONE,
        dest_tag: DestTag::from_bytes(bytes("direct tag")),
        route_hint: Some(RouteHint::from_bytes(bytes("direct hint"))),
        ack_commit: Some(AckCommit::from_bytes(bytes("direct commit"))),
        created_at: NOW,
        ttl: 604_800,
        priority: 1,
        size_class: SizeClass::K1,
    }
    .prepare(&mut rng)
    .unwrap()
    .seal(payload("direct payload", SizeClass::K1), &mut rng)
    .unwrap();
    assert_eq!(rebuilt, bundle);
}

#[test]
fn group_bundle_without_hint_or_commit() {
    let (case, bundle) = fixed("group");
    assert_eq!(bundle.kind(), Kind::Group);
    assert!(bundle.flags().no_relay());
    assert_eq!(bundle.size_class(), SizeClass::K4);
    assert_eq!(bundle.priority(), 3);

    let mut rng = rng_of(&case);
    let rebuilt = BundleParams {
        kind: Kind::Group,
        flags: Flags::NO_RELAY,
        dest_tag: DestTag::from_bytes(bytes("group tag")),
        route_hint: None,
        ack_commit: None,
        created_at: NOW,
        ttl: 86_400,
        priority: 3,
        size_class: SizeClass::K4,
    }
    .prepare(&mut rng)
    .unwrap()
    .seal(payload("group payload", SizeClass::K4), &mut rng)
    .unwrap();
    assert_eq!(rebuilt, bundle);
}

#[test]
fn channel_bundle_with_proof_of_work() {
    let document = document();
    let params = &document["pow"];
    let pow = PowParams {
        mem_kib: u32::try_from(params["mem_kib"].as_u64().unwrap()).unwrap(),
        iterations: u32::try_from(params["iterations"].as_u64().unwrap()).unwrap(),
        difficulty_bits: u8::try_from(params["difficulty_bits"].as_u64().unwrap()).unwrap(),
    };
    let (case, bundle) = fixed("channel");
    assert_eq!(bundle.kind(), Kind::Channel);
    bundle.verify_pow(pow).unwrap();

    let mut rng = rng_of(&case);
    let rebuilt = BundleParams {
        kind: Kind::Channel,
        flags: Flags::NONE,
        dest_tag: DestTag::from_bytes(bytes("channel tag")),
        route_hint: None,
        ack_commit: None,
        created_at: NOW,
        ttl: 2_592_000,
        priority: 2,
        size_class: SizeClass::K1,
    }
    .prepare(&mut rng)
    .unwrap()
    .seal_with_pow(payload("channel payload", SizeClass::K1), pow, 0, 100_000)
    .unwrap();
    assert_eq!(rebuilt, bundle);
}

#[test]
fn ack_bundle_and_proof() {
    let (case, ack) = fixed("ack");
    assert_eq!(ack.kind(), Kind::Ack);
    let document = document();
    let proof = AckProof::from_bundle(&ack).unwrap();
    assert_eq!(
        &proof.to_bytes()[..],
        &hex::decode(document["ack_proof"].as_str().unwrap()).unwrap()[..]
    );
    let (_, direct) = fixed("direct");
    assert_eq!(&proof.bundle_id, direct.id());

    let rebuilt = proof
        .to_bundle(
            DestTag::from_bytes(bytes("ack tag")),
            NOW,
            604_800,
            &mut rng_of(&case),
        )
        .unwrap();
    assert_eq!(rebuilt, ack);
}

#[test]
fn envelope_and_padding() {
    let document = document();
    let envelope = &document["envelope"];
    let parsed = Envelope::from_bytes(&hex_of(envelope, "bytes")).unwrap();
    let Body::Opaque(data) = &parsed.body;
    assert_eq!(&data[..], &hex_of(envelope, "body")[..]);
    assert_eq!(
        &Envelope::opaque(
            AckSecret::from_bytes(&bytes("direct secret")),
            &hex_of(envelope, "body")
        )
        .to_bytes()
        .unwrap()[..],
        &hex_of(envelope, "bytes")[..]
    );

    let padding = &document["padding"];
    let capacity = usize::try_from(padding["capacity"].as_u64().unwrap()).unwrap();
    let padded = pad(&hex_of(padding, "data"), capacity).unwrap();
    assert_eq!(&padded[..], &hex_of(padding, "bytes")[..]);
    assert_eq!(unpad(&padded).unwrap(), &hex_of(padding, "data")[..]);
}
