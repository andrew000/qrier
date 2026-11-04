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
use qrier_crypto::kdf::derive_key;
use qrier_crypto::tags::{AckCommit, DestTag};
use rand_core::Rng;

const ID: core::ops::Range<usize> = 1..33;
const ROUTE_HINT: core::ops::Range<usize> = 51..67;
const HOPS: usize = 95;
const POW: core::ops::Range<usize> = 97..105;

fn fixtures() -> &'static [Vec<u8>] {
    static FIXTURES: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let mut rng = TestRng::new(b"bundle parse fixture");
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
                prepared.seal(payload, &mut rng).unwrap().to_bytes()
            })
            .collect()
    })
}

/// Обчислює `bundle_id` за описом у `protocol/bundle.md`, не звертаючись до коду розбору.
fn expected_id(bytes: &[u8]) -> [u8; 32] {
    *derive_key(
        "qrier 2026-11-04 bundle-id v1",
        &[
            &bytes[0..1],     // version
            &bytes[33..51],   // kind, flags, dest_tag
            &bytes[67..95],   // ack_commit, created_at, ttl
            &bytes[96..97],   // priority
            &bytes[105..106], // size_class
            &bytes[POW],
            &bytes[HEADER_LEN..],
        ],
    )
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

    // Розбір доказу ACK не панікує на будь-якому прийнятому bundle.
    if let Ok(proof) = AckProof::from_bundle(&bundle) {
        assert_eq!(bundle.kind(), Kind::Ack);
        assert_eq!(&proof.to_bytes()[..], &bytes[HEADER_LEN..HEADER_LEN + 32]);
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
    let base = &fixtures[usize::from(*selector & 3)];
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
    if *selector & 4 != 0 {
        let id = expected_id(&bytes);
        bytes[ID].copy_from_slice(&id);
        check(&bytes);
    }
});
