//! Спільне для інтеграційних тестів маршрутизації.

#![allow(dead_code, unused_imports)]

use qrier_bundle::{Bundle, BundleParams, Flags, Kind, SizeClass};
use qrier_crypto::tags::{DestTag, RouteHint};
use qrier_crypto::{Epoch, NodeId, PowParams, TagKey};
use qrier_router::{Estimates, Hints, MeetingPolicy};
use qrier_sync::{LinkClass, RelayCandidate};

#[path = "../../../qrier-store/tests/common/mod.rs"]
pub mod store_common;

pub use store_common::{KEY_A, Keys, NOW, TempDir, TestRng, node_keys, rand_fill, secret};

pub const POW: PowParams = PowParams {
    mem_kib: 8,
    iterations: 1,
    difficulty_bits: 4,
};

pub const LOW: LinkClass = LinkClass::Low {
    contact_bytes: 62_500,
};

/// Контакт вузла разом із підказкою для bundle до нього.
pub struct Destination {
    pub node: NodeId,
    pub hint: RouteHint,
    pub hints: Hints,
}

pub fn destination(label: &[u8]) -> Destination {
    let mut rng = TestRng::new(label);
    let key = TagKey::generate(&mut rng);
    let mut bytes = [0u8; 32];
    rand_fill(&mut rng, &mut bytes);
    let node = NodeId::from_bytes(bytes);
    Destination {
        node,
        hint: key.route_hint(Epoch::from_unix(NOW)),
        hints: Hints::new([(node, &key)], NOW),
    }
}

pub fn policy(hints: Hints) -> MeetingPolicy {
    MeetingPolicy::new(hints, Estimates::default(), NOW, POW)
}

pub fn candidate(copies_left: u8, route_hint: RouteHint) -> RelayCandidate {
    RelayCandidate {
        id: [1; 32],
        created_at: NOW,
        priority: 2,
        size: 1_024,
        copies_left,
        peer_is_contact: true,
        route_hint,
        own: false,
        link: LinkClass::High,
    }
}

pub fn stranger_hint() -> RouteHint {
    RouteHint::from_bytes([0xee; 16])
}

/// Bundle із заданими видом, підказкою й пріоритетом заголовка.
pub fn bundle_with(seed: u64, kind: Kind, hint: Option<RouteHint>, priority: u8) -> Bundle {
    let mut rng = TestRng::new(&seed.to_le_bytes());
    let mut tag = [0u8; 16];
    rand_fill(&mut rng, &mut tag);
    let prepared = BundleParams {
        kind,
        flags: Flags::NONE,
        dest_tag: DestTag::from_bytes(tag),
        route_hint: hint,
        ack_commit: Some(secret(seed).commit()),
        created_at: NOW,
        ttl: 604_800,
        priority,
        size_class: SizeClass::K1,
    }
    .prepare(&mut rng)
    .unwrap();
    let mut payload = vec![0u8; prepared.payload_capacity()];
    rand_fill(&mut rng, &mut payload);
    prepared.seal(payload, &mut rng).unwrap()
}
