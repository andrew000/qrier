//! Розбір файлу PIN-слотів і операції над ним. Без паніки; змінений власний запис не відкривається, а
//! незмінений відкривається завжди. Межі Argon2 під час фаззингу знижено через `cfg(fuzzing)`.

#![no_main]

mod common;

use std::sync::OnceLock;

use common::{TestRng, patched};
use libfuzzer_sys::fuzz_target;
use qrier_crypto::pin_slots::{SLOT_LEN, SlotParams};
use qrier_crypto::{CryptoError, SlotFile, SlotKind};

const PIN: &[u8] = b"123456";
const PEPPER: [u8; 32] = [0x5a; 32];
const HEADER_LEN: usize = SlotFile::LEN - 8 * SLOT_LEN;

struct Fixture {
    file: Vec<u8>,
    own_slot: usize,
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let fixture = FIXTURE.get_or_init(|| {
        let mut rng = TestRng::new(b"slot fixture");
        let params = SlotParams {
            mem_kib: 8,
            iterations: 1,
            parallelism: 1,
        };
        let (mut file, session) = SlotFile::create(PIN, &PEPPER, params, &mut rng).unwrap();
        file.set_slot(&session, b"duress", &PEPPER, SlotKind::Duress, &[7u8; 16], &mut rng)
            .unwrap();
        Fixture {
            file: file.to_bytes().to_vec(),
            own_slot: usize::from(session.slot()),
        }
    });

    let _ = SlotFile::from_bytes(data);

    let bytes = patched(&fixture.file, data);
    let Ok(mut file) = SlotFile::from_bytes(&bytes) else {
        return;
    };
    assert_eq!(&file.to_bytes()[..], &bytes[..]);

    let own = HEADER_LEN + fixture.own_slot * SLOT_LEN;
    let untouched = bytes[..HEADER_LEN] == fixture.file[..HEADER_LEN]
        && bytes[own..own + SLOT_LEN] == fixture.file[own..own + SLOT_LEN];
    match file.unlock(PIN, &PEPPER) {
        Ok(mut session) => {
            assert!(untouched, "відкрито змінений запис");
            assert_eq!(session.kind(), SlotKind::Normal);
            let mut rng = TestRng::new(data);
            let before = file.to_bytes();
            match file.set_slot(&session, b"another", &PEPPER, SlotKind::Nuke, &[7u8; 16], &mut rng) {
                Ok(_) => assert!(file.unlock(PIN, &PEPPER).is_ok()),
                Err(_) => assert_eq!(file.to_bytes(), before, "помилка змінила файл"),
            }
            file.change_pin(&mut session, b"changed", &PEPPER, &mut rng)
                .unwrap();
            assert!(file.unlock(b"changed", &PEPPER).is_ok());
        }
        Err(error) => {
            assert_eq!(error, CryptoError::WrongPin);
            assert!(!untouched, "не відкрито незмінений запис");
        }
    }
});
