//! Власні KAT формату: зафіксовані байти розбираються, а ті самі кроки відтворюють їх.
//!
//! Виявляють випадкову зміну формату, але не є незалежною перевіркою правильності: файл створює
//! `examples/gen_bundle_kats.rs` із цього самого коду.

use qrier_bundle::{
    AckProof, Body, Bundle, BundleParams, CHUNK_LEN, Envelope, FileTree, Flags, Frame, Kind,
    SizeClass, merkle, pad, unpad,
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
    assert_eq!(proof.to_bytes(), bytes::<32>("direct secret"));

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
    let Body::Opaque(data) = &parsed.body else {
        panic!("очікувалося непрозоре тіло");
    };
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

#[test]
fn frame_encoding() {
    let document = document();
    let bytes = hex::decode(document["frame"].as_str().unwrap()).unwrap();
    let (frame, rest) = Frame::decode(&bytes).unwrap();
    assert!(rest.is_empty());
    assert_eq!(frame.stream_id, 0x0102);
    assert_eq!(frame.seq, 0);
    assert_eq!(frame.flags, Frame::FIRST | Frame::LAST);
    assert_eq!(frame.data, b"frame data");
    let mut encoded = Vec::new();
    frame.encode(&mut encoded).unwrap();
    assert_eq!(encoded, bytes);
}

fn merkle_document() -> Value {
    serde_json::from_str(include_str!("vectors/qrier-merkle-v1.json")).unwrap()
}

fn hash_of(value: &Value) -> merkle::Hash {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn merkle_tree_vectors() {
    let document = merkle_document();
    let trees = document["trees"].as_array().unwrap();
    assert_eq!(trees.len(), 7);
    for tree in trees {
        let count = usize::try_from(tree["count"].as_u64().unwrap()).unwrap();
        let leaves: Vec<merkle::Hash> = tree["leaf_hashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(hash_of)
            .collect();
        assert_eq!(leaves.len(), count);
        for (index, leaf) in leaves.iter().enumerate() {
            assert_eq!(*leaf, merkle::leaf_hash(format!("leaf {index}").as_bytes()));
        }
        let root = hash_of(&tree["root"]);
        assert_eq!(merkle::root(&leaves), Some(root));
        for (index, expected) in tree["proofs"].as_array().unwrap().iter().enumerate() {
            let expected: Vec<merkle::Hash> =
                expected.as_array().unwrap().iter().map(hash_of).collect();
            assert_eq!(merkle::proof(&leaves, index).unwrap(), expected);
            assert_eq!(
                merkle::root_from_proof(&leaves[index], index, count, &expected),
                Some(root)
            );
        }
    }
}

#[test]
fn file_cid_and_chunk_envelope() {
    let document = merkle_document();
    let case = &document["file"];
    let len = usize::try_from(case["len"].as_u64().unwrap()).unwrap();
    assert_eq!(len, 2 * CHUNK_LEN + 16);
    let mut file = vec![0u8; len];
    TestRng::new(case["rng_seed"].as_str().unwrap().as_bytes()).fill_bytes(&mut file);

    let tree = FileTree::new(&file).unwrap();
    assert_eq!(&tree.cid().0[..], &hex_of(case, "cid")[..]);
    assert_eq!(
        u64::from(tree.chunk_count()),
        case["chunk_count"].as_u64().unwrap()
    );

    let envelope_bytes = hex_of(case, "last_chunk_envelope");
    let envelope = Envelope::from_bytes(&envelope_bytes).unwrap();
    assert_eq!(envelope.ack_secret.as_bytes(), &bytes::<32>("chunk secret"));
    let Body::Chunk(info, data) = &envelope.body else {
        panic!("очікувався фрагмент");
    };
    let (expected_info, expected_data) = tree.chunk(2).unwrap();
    assert_eq!(info, &expected_info);
    assert_eq!(&data[..], expected_data);
    info.verify(data).unwrap();
    assert_eq!(&envelope.to_bytes().unwrap()[..], &envelope_bytes[..]);
}
