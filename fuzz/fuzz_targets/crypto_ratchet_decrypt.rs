//! Довільний пакет проти встановленої сесії, зокрема від зловмисного співрозмовника, який має ключ
//! заголовка і формує будь-який заголовок. Без паніки, у разі помилки стан не змінюється.

#![no_main]

mod common;

use std::sync::OnceLock;

use common::{AAD, Input, NOW, Pair, TestRng, established};
use libfuzzer_sys::fuzz_target;
use qrier_crypto::{HybridKemSecretKey, Session};

const DH_LEN: usize = 32;
const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;

struct Fixture {
    /// K = 1: кожен ланцюг несе `ek` і `ct`. K = 4: більшість ланцюгів без PQ-полів.
    pairs: [Pair; 2],
    valid_ek: Vec<u8>,
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

/// Заголовок із довільними полями. Прапорці й довжини узгоджені, тому розбір проходить далі.
fn header(input: &mut Input<'_>, valid_ek: &[u8]) -> Vec<u8> {
    let mut dh = [0u8; DH_LEN];
    input.fill(&mut dh);
    let previous = input.u32() % 1100;
    let number = input.u32() % 1100;
    let flags = input.byte();
    let mut out = Vec::with_capacity(DH_LEN + 9 + EK_LEN + CT_LEN);
    out.extend_from_slice(&dh);
    out.extend_from_slice(&previous.to_le_bytes());
    out.extend_from_slice(&number.to_le_bytes());
    out.push(flags & 0b11);
    if flags & 0b01 != 0 {
        if flags & 0b100 != 0 {
            let mut ek = vec![0u8; EK_LEN];
            input.fill(&mut ek);
            out.extend_from_slice(&ek);
        } else {
            out.extend_from_slice(valid_ek);
        }
    }
    if flags & 0b10 != 0 {
        let mut ct = vec![0u8; CT_LEN];
        input.fill(&mut ct);
        out.extend_from_slice(&ct);
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let fixture = FIXTURE.get_or_init(|| {
        let mut rng = TestRng::new(b"ratchet fixture");
        let key = HybridKemSecretKey::generate(&mut rng);
        Fixture {
            pairs: [established(1, 2), established(4, 3)],
            valid_ek: key.public_key().to_bytes()[DH_LEN..].to_vec(),
        }
    });

    let mut input = Input(data);
    let selector = input.byte();
    let pair = &fixture.pairs[usize::from(selector & 1)];
    let state = if selector & 2 == 0 {
        &pair.bob
    } else {
        &pair.alice
    };
    let mut session = Session::from_bytes(state).unwrap();

    let wire = match (selector >> 2) & 0b11 {
        // Довільні байти.
        0 => input.rest().to_vec(),
        // Чинний заголовок нового ланцюга або поточного ланцюга, довільне тіло.
        mode => {
            let mut nonce = [0u8; 24];
            input.fill(&mut nonce);
            let plain = header(&mut input, &fixture.valid_ek);
            let Some(mut wire) = session.fuzz_seal_header(mode == 1, &plain, &nonce) else {
                return;
            };
            wire.extend_from_slice(input.rest());
            wire
        }
    };

    let before = session.to_bytes();
    if session.decrypt(&wire, AAD, NOW).is_err() {
        assert_eq!(&*session.to_bytes(), &*before, "помилка змінила стан");
    }
});
