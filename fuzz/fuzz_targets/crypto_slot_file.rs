//! Розбір файлу PIN-слотів версії 2 і операції над ним з обох профілів (ADR-0098). Без паніки; змінений
//! заголовок або власний запис не відкривається, а незмінений відкривається завжди; відмова операції не
//! змінює файл. Межі Argon2 під час фаззингу знижено через `cfg(fuzzing)`.

#![no_main]

mod common;

use std::sync::OnceLock;

use common::{TestRng, patched};
use libfuzzer_sys::fuzz_target;
use qrier_crypto::pin_slots::{SLOT_LEN, SlotParams};
use qrier_crypto::{CryptoError, SlotFile, SlotKind};

const PEPPER: [u8; 32] = [0x5a; 32];
const HEADER_LEN: usize = SlotFile::LEN - 8 * SLOT_LEN;
/// PIN обох профілів: X створено разом із файлом, Y — заміною з X.
const PINS: [&[u8]; 2] = [b"123456", b"second"];

struct Fixture {
    file: Vec<u8>,
    slots: [usize; 2],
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
        let (mut file, x) = SlotFile::create(PINS[0], &PEPPER, params, &mut rng).unwrap();
        file.replace_peer(&x, PINS[1], &PEPPER, &[7u8; 16], &mut rng)
            .unwrap();
        let y = file.unlock(PINS[1], &PEPPER).unwrap();
        Fixture {
            file: file.to_bytes().to_vec(),
            slots: [usize::from(x.slot()), usize::from(y.slot())],
        }
    });

    let _ = SlotFile::from_bytes(data);

    let bytes = patched(&fixture.file, data);
    let Ok(parsed) = SlotFile::from_bytes(&bytes) else {
        return;
    };
    assert_eq!(&parsed.to_bytes()[..], &bytes[..]);

    for (side, pin) in PINS.iter().enumerate() {
        let mut file = SlotFile::from_bytes(&bytes).unwrap();
        let own = HEADER_LEN + fixture.slots[side] * SLOT_LEN;
        let untouched = bytes[..HEADER_LEN] == fixture.file[..HEADER_LEN]
            && bytes[own..own + SLOT_LEN] == fixture.file[own..own + SLOT_LEN];
        match file.unlock(pin, &PEPPER) {
            Ok(mut session) => {
                assert!(untouched, "відкрито змінений запис");
                assert_eq!(session.kind(), SlotKind::Profile);
                let mut rng = TestRng::new(data);
                let before = file.to_bytes();
                match file.replace_peer(&session, b"another", &PEPPER, &[9u8; 16], &mut rng) {
                    Ok(_) => {
                        assert!(file.unlock(pin, &PEPPER).is_ok());
                        assert!(file.unlock(b"another", &PEPPER).is_ok());
                    }
                    Err(_) => assert_eq!(file.to_bytes(), before, "помилка змінила файл"),
                }
                let before = file.to_bytes();
                match file.set_nuke(&session, b"nuke", &PEPPER, &mut rng) {
                    Ok(()) => {
                        let nuke = file.unlock(b"nuke", &PEPPER).unwrap();
                        assert_eq!(nuke.kind(), SlotKind::Nuke);
                    }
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
    }
});
