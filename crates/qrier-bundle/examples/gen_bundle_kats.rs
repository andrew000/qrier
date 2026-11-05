//! Генерує власні KAT формату у `tests/vectors/qrier-bundle-v1.json`.
//!
//! Вектори фіксують формат і виявляють випадкові зміни, але не є незалежною перевіркою
//! правильності. Правило змін: до v0.1.0 вони перегенеруються без зміни версії контексту, після
//! цього лише з новою версією і записом в ADR.

use std::error::Error;
use std::fs;

use qrier_bundle::{
    AckProof, Bundle, BundleParams, CHUNK_LEN, Envelope, FileTree, Flags, Frame, Kind, SizeClass,
    merkle, pad,
};
use qrier_crypto::tags::{AckCommit, DestTag, RouteHint};
use qrier_crypto::{AckSecret, PowParams};
use rand_core::Rng as _;
use serde_json::{Value, json};

#[path = "../../qrier-crypto/src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

const NOW: u64 = 1_800_000_000;
const POW: PowParams = PowParams {
    mem_kib: 8,
    iterations: 1,
    difficulty_bits: 10,
};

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

fn describe(name: &str, rng_seed: &str, bundle: &Bundle) -> Value {
    json!({
        "name": name,
        "rng_seed": rng_seed,
        "id": hex::encode(bundle.id()),
        "aad": hex::encode(bundle.aad()),
        "bundle": hex::encode(bundle.to_bytes()),
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors");

    let direct_seed = "bundle direct";
    let mut rng = TestRng::new(direct_seed.as_bytes());
    let direct = BundleParams {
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
    .prepare(&mut rng)?
    .seal(payload("direct payload", SizeClass::K1), &mut rng)?;

    let group_seed = "bundle group";
    let mut rng = TestRng::new(group_seed.as_bytes());
    let group = BundleParams {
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
    .prepare(&mut rng)?
    .seal(payload("group payload", SizeClass::K4), &mut rng)?;

    let channel_seed = "bundle channel";
    let mut rng = TestRng::new(channel_seed.as_bytes());
    let channel = BundleParams {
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
    .prepare(&mut rng)?
    .seal_with_pow(payload("channel payload", SizeClass::K1), POW, 0, 100_000)?;

    let ack_seed = "bundle ack";
    let mut rng = TestRng::new(ack_seed.as_bytes());
    let secret = AckSecret::from_bytes(&bytes("direct secret"));
    let proof = AckProof::from_secret(&secret);
    let ack = proof.to_bundle(
        DestTag::from_bytes(bytes("ack tag")),
        NOW,
        604_800,
        &mut rng,
    )?;

    let envelope = Envelope::opaque(secret, b"envelope body");
    let envelope_bytes = envelope.to_bytes()?;
    let padded = pad(b"padded data", 32)?;

    let mut frame = Vec::new();
    Frame {
        stream_id: 0x0102,
        seq: 0,
        flags: Frame::FIRST | Frame::LAST,
        data: b"frame data",
    }
    .encode(&mut frame)?;

    let document = json!({
        "pow": { "mem_kib": POW.mem_kib, "iterations": POW.iterations, "difficulty_bits": POW.difficulty_bits },
        "bundles": [
            describe("direct", direct_seed, &direct),
            describe("group", group_seed, &group),
            describe("channel", channel_seed, &channel),
            describe("ack", ack_seed, &ack),
        ],
        "ack_proof": hex::encode(proof.to_bytes()),
        "envelope": {
            "body": hex::encode(b"envelope body"),
            "bytes": hex::encode(&envelope_bytes[..]),
        },
        "padding": {
            "data": hex::encode(b"padded data"),
            "capacity": 32,
            "bytes": hex::encode(&padded[..]),
        },
        "frame": hex::encode(&frame),
    });
    fs::create_dir_all(directory)?;
    fs::write(
        format!("{directory}/qrier-bundle-v1.json"),
        serde_json::to_string_pretty(&document)? + "\n",
    )?;
    fs::write(
        format!("{directory}/qrier-merkle-v1.json"),
        serde_json::to_string_pretty(&merkle_document()?)? + "\n",
    )?;
    Ok(())
}

/// Форма дерева для різної кількості листків, `cid` файлу і конверт із фрагментом.
fn merkle_document() -> Result<Value, Box<dyn Error>> {
    let mut trees = Vec::new();
    for count in [1usize, 2, 3, 4, 5, 7, 8] {
        let leaves: Vec<merkle::Hash> = (0..count)
            .map(|index| merkle::leaf_hash(format!("leaf {index}").as_bytes()))
            .collect();
        let root = merkle::root(&leaves).ok_or("порожнє дерево")?;
        let proofs: Vec<Vec<String>> = (0..count)
            .map(|index| {
                merkle::proof(&leaves, index)
                    .unwrap_or_default()
                    .iter()
                    .map(hex::encode)
                    .collect()
            })
            .collect();
        trees.push(json!({
            "count": count,
            "leaf_hashes": leaves.iter().map(hex::encode).collect::<Vec<_>>(),
            "root": hex::encode(root),
            "proofs": proofs,
        }));
    }

    let rng_seed = "merkle file";
    let mut file = vec![0u8; 2 * CHUNK_LEN + 16];
    TestRng::new(rng_seed.as_bytes()).fill_bytes(&mut file);
    let tree = FileTree::new(&file)?;
    let (info, data) = tree.chunk(2)?;
    let envelope =
        Envelope::chunk(AckSecret::from_bytes(&bytes("chunk secret")), info, data).to_bytes()?;
    Ok(json!({
        "trees": trees,
        "file": {
            "rng_seed": rng_seed,
            "len": file.len(),
            "cid": hex::encode(tree.cid().0),
            "chunk_count": tree.chunk_count(),
            "last_chunk_envelope": hex::encode(&envelope[..]),
        },
    }))
}
