//! Розбір ідентичності й гібридного підпису. Змінені дані не повинні проходити перевірку.

#![no_main]

mod common;

use std::sync::OnceLock;

use common::{TestRng, patched};
use libfuzzer_sys::fuzz_target;
use qrier_crypto::{HybridSignature, IdentityKeys, IdentityPublic, SigDomain};

struct Fixture {
    public: Vec<u8>,
    signature: Vec<u8>,
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();
const MESSAGE: &[u8] = b"fuzz message";

fuzz_target!(|data: &[u8]| {
    let fixture = FIXTURE.get_or_init(|| {
        let mut rng = TestRng::new(b"identity fixture");
        let identity = IdentityKeys::generate(&mut rng);
        let signature = identity
            .sign(SigDomain::GroupOp, MESSAGE, &mut rng)
            .unwrap();
        Fixture {
            public: identity.public().to_bytes().to_vec(),
            signature: signature.to_bytes().to_vec(),
        }
    });

    if let Ok(public) = IdentityPublic::from_bytes(data) {
        assert_eq!(&public.to_bytes()[..], data);
    }
    let _ = HybridSignature::from_bytes(data);

    // Перший біт вибирає, що змінюємо; ключ і підпис лишаються чинними за розміром.
    let Some((selector, patch)) = data.split_first() else {
        return;
    };
    let (public_bytes, signature_bytes) = if selector & 1 == 0 {
        (patched(&fixture.public, patch), fixture.signature.clone())
    } else {
        (fixture.public.clone(), patched(&fixture.signature, patch))
    };
    let Ok(public) = IdentityPublic::from_bytes(&public_bytes) else {
        return;
    };
    let signature = HybridSignature::from_bytes(&signature_bytes).unwrap();
    if public
        .verify(SigDomain::GroupOp, MESSAGE, &signature)
        .is_ok()
    {
        assert_eq!(public_bytes, fixture.public, "прийнято змінений ключ");
        assert_eq!(
            signature_bytes, fixture.signature,
            "прийнято змінений підпис"
        );
    }
});
