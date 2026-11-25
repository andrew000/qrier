//! Розбір bundle: довільні байти й латки до чинного bundle кожного класу.
//!
//! Без паніки; прийнято лише чинний `bundle_id`, обчислений тут незалежно за байтами заголовка;
//! `to_bytes` повертає вхід; зміна лише `hops` і `route_hint` не впливає на прийняття.

#![no_main]

mod common;

use std::sync::OnceLock;

use common::{TestRng, patched};
use libfuzzer_sys::fuzz_target;
use qrier_bundle::{AckProof, Bundle, BundleParams, Flags, HEADER_LEN, Kind, SizeClass};
use qrier_crypto::tags::{AckCommit, DestTag};
use rand_core::Rng;
use sha2::{Digest, Sha256};

const ID: core::ops::Range<usize> = 1..33;
const ROUTE_HINT: core::ops::Range<usize> = 51..67;
const HOPS: usize = 95;

fn fixtures() -> &'static [Vec<u8>] {
    static FIXTURES: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let mut rng = TestRng::new(b"bundle parse fixture");
        let mut fixtures: Vec<Vec<u8>> =
            [SizeClass::K1, SizeClass::K4, SizeClass::K16, SizeClass::K64]
                .into_iter()
                .map(|size_class| {
                    let prepared = BundleParams {
                        kind: Kind::Direct,
                        flags: Flags::NONE,
                        dest_tag: DestTag::from_bytes([7; 16]),
                        route_hint: None,
                        ack_commit: Some(AckCommit::from_bytes([9; 16])),
                        created_at: 1_800_000_000,
                        ttl: 86_400,
                        priority: 1,
                        size_class,
                    }
                    .prepare(&mut rng)
                    .unwrap();
                    let mut payload = vec![0u8; prepared.payload_capacity()];
                    rng.fill_bytes(&mut payload);
                    prepared.seal(payload).unwrap().to_bytes()
                })
                .collect();
        // Payload ACK релей читає без AEAD, тому цей шлях потребує власної чинної основи.
        let ack = AckProof::from_bytes(&[0x42; AckProof::LEN])
            .unwrap()
            .to_bundle(
                DestTag::from_bytes([7; 16]),
                1_800_000_000,
                86_400,
                &mut rng,
            )
            .unwrap();
        fixtures.push(ack.to_bytes());
        fixtures
    })
}

/// Обчислює `bundle_id` за описом у `protocol/bundle.md` прямо крейтом `sha2`, не звертаючись ні до
/// коду розбору, ні до `qrier_crypto::hash`: `SHA-256(SHA-256(tag) ‖ SHA-256(tag) ‖ immutable ‖ payload)`.
fn expected_id(bytes: &[u8]) -> [u8; 32] {
    let tag = Sha256::digest(b"qrier 2026-11-25 bundle-id v1");
    let mut hasher = Sha256::new();
    hasher.update(tag);
    hasher.update(tag);
    for part in [
        &bytes[0..1],   // version
        &bytes[33..51], // kind, flags, dest_tag
        &bytes[67..95], // ack_commit, created_at, ttl
        &bytes[96..98], // priority, size_class
        &bytes[HEADER_LEN..],
    ] {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn check(bytes: &[u8]) -> bool {
    let Ok(mut bundle) = Bundle::from_bytes(bytes) else {
        return false;
    };
    assert_eq!(bundle.to_bytes(), bytes);
    assert_eq!(bundle.size_class().bytes(), bytes.len());
    assert_eq!(&bytes[ID], bundle.id());
    assert_eq!(&expected_id(bytes), bundle.id());
    assert_eq!(bundle.payload(), &bytes[HEADER_LEN..]);

    // Доказ ACK читається лише з канонічного ACK, описаного в `protocol/bundle.md`.
    let canonical_ack = bundle.kind() == Kind::Ack
        && bytes.len() == 1024
        && bytes[67..83].iter().all(|byte| *byte == 0)
        && bytes[34] == 0
        && bytes[96] == 0
        && bytes[HEADER_LEN + AckProof::LEN..]
            .iter()
            .all(|byte| *byte == 0);
    let proof = AckProof::from_bundle(&bundle);
    assert_eq!(proof.is_ok(), canonical_ack);
    if let Ok(proof) = proof {
        assert_eq!(&proof.to_bytes()[..], &bytes[HEADER_LEN..HEADER_LEN + 32]);
        // Однаковий вміст дає однаковий ідентифікатор: на цьому тримається дедуплікація.
        let again = proof
            .to_bundle(
                bundle.dest_tag(),
                bundle.created_at(),
                bundle.ttl(),
                &mut TestRng::new(bytes),
            )
            .unwrap();
        assert_eq!(again.id(), bundle.id());
    }

    // Поля поза `bundle_id` кур'єр змінює без втрати чинності.
    let id = *bundle.id();
    bundle.increment_hops();
    assert_eq!(bundle.id(), &id);
    assert_eq!(Bundle::from_bytes(&bundle.to_bytes()).unwrap().id(), &id);
    bundle.strip_route_hint(&mut TestRng::new(bytes));
    assert_eq!(Bundle::from_bytes(&bundle.to_bytes()).unwrap().id(), &id);
    true
}

fuzz_target!(|data: &[u8]| {
    check(data);

    let [selector, patch @ ..] = data else {
        return;
    };
    let fixtures = fixtures();
    let base = &fixtures[usize::from(*selector & 0x7f) % fixtures.len()];
    let mut bytes = patched(base, patch);

    // Без перерахунку ідентифікатора приймається лише зміна полів поза ним.
    let only_mutable = bytes
        .iter()
        .zip(base)
        .enumerate()
        .all(|(index, (a, b))| a == b || index == HOPS || ROUTE_HINT.contains(&index));
    assert_eq!(check(&bytes), only_mutable);

    // Так діє кур'єр, який мінтить варіант: без перерахунку поля значень далі ідентифікатора не
    // дійшли б. Прийнятий варіант має ті самі властивості.
    if *selector & 0x80 != 0 {
        let id = expected_id(&bytes);
        bytes[ID].copy_from_slice(&id);
        check(&bytes);
    }
});
