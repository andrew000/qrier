//! Довільні байти на кожному кроці рукостискання і транспорту Noise. Без паніки.

#![no_main]

mod common;

use std::sync::OnceLock;

use common::patched;
use libfuzzer_sys::fuzz_target;
use qrier_crypto::{
    CryptoError, InitiatorPattern, LinkKey, NoiseHandshake, NoisePrologue, NoiseTransport,
    ResponderPattern,
};

const PROLOGUE: NoisePrologue = NoisePrologue {
    protocol_version: 1,
    transport_id: 7,
};
const BUFFER: usize = 70_000;

static KEYS: OnceLock<(LinkKey, LinkKey)> = OnceLock::new();

fn pass(from: &mut NoiseHandshake, to: &mut NoiseHandshake) -> Vec<u8> {
    let (mut wire, mut out) = (vec![0u8; 1024], vec![0u8; 1024]);
    let n = from.write_message(b"", &mut wire).unwrap();
    to.read_message(&wire[..n], &mut out).unwrap();
    wire.truncate(n);
    wire
}

fn write(from: &mut NoiseHandshake) -> Vec<u8> {
    let mut wire = vec![0u8; 1024];
    let n = from.write_message(b"", &mut wire).unwrap();
    wire.truncate(n);
    wire
}

/// Читає довільні байти, а потім змінене чинне повідомлення на новому стані.
fn read(state: &mut NoiseHandshake, message: &[u8]) -> Result<usize, CryptoError> {
    let mut out = vec![0u8; BUFFER];
    state.read_message(message, &mut out)
}

fn transport_read(state: &mut NoiseTransport, message: &[u8]) -> Result<usize, CryptoError> {
    let mut out = vec![0u8; BUFFER];
    state.read_message(message, &mut out)
}

fuzz_target!(|data: &[u8]| {
    let (a_key, b_key) = KEYS.get_or_init(|| {
        (
            LinkKey::from_bytes(&[1u8; 32]),
            LinkKey::from_bytes(&[2u8; 32]),
        )
    });
    let Some((selector, rest)) = data.split_first() else {
        return;
    };
    let use_patch = selector & 0x80 != 0;
    let xx = || {
        (
            NoiseHandshake::initiator(InitiatorPattern::Xx, a_key, PROLOGUE).unwrap(),
            NoiseHandshake::responder(ResponderPattern::Xx, b_key, PROLOGUE).unwrap(),
        )
    };
    let ik = || {
        let remote_static = b_key.public();
        (
            NoiseHandshake::initiator(InitiatorPattern::Ik { remote_static }, a_key, PROLOGUE)
                .unwrap(),
            NoiseHandshake::responder(ResponderPattern::Ik, b_key, PROLOGUE).unwrap(),
        )
    };
    let message = |valid: &[u8]| {
        if use_patch && !valid.is_empty() {
            patched(valid, rest)
        } else {
            rest.to_vec()
        }
    };

    match selector & 0x07 {
        // XX: читання кожного з трьох повідомлень.
        0 => {
            let (mut a, mut b) = xx();
            let _ = read(&mut b, &message(&write(&mut a)));
        }
        1 => {
            let (mut a, mut b) = xx();
            pass(&mut a, &mut b);
            let _ = read(&mut a, &message(&write(&mut b)));
        }
        2 => {
            let (mut a, mut b) = xx();
            pass(&mut a, &mut b);
            pass(&mut b, &mut a);
            let _ = read(&mut b, &message(&write(&mut a)));
        }
        // IK: читання кожного з двох повідомлень.
        3 => {
            let (mut a, mut b) = ik();
            let _ = read(&mut b, &message(&write(&mut a)));
        }
        4 => {
            let (mut a, mut b) = ik();
            pass(&mut a, &mut b);
            let _ = read(&mut a, &message(&write(&mut b)));
        }
        // Транспорт, зокрема після rekey.
        mode => {
            let (mut a, mut b) = xx();
            pass(&mut a, &mut b);
            pass(&mut b, &mut a);
            pass(&mut a, &mut b);
            let mut a = a.into_transport().unwrap();
            let mut b = b.into_transport().unwrap();
            assert_eq!(a.handshake_hash(), b.handshake_hash());
            if mode == 6 {
                a.rekey(&[3u8; 32], &[4u8; 32]);
                b.rekey(&[3u8; 32], &[4u8; 32]);
            }
            let mut wire = vec![0u8; 1024];
            let n = a.write_message(b"payload", &mut wire).unwrap();
            let valid = wire[..n].to_vec();
            let candidate = message(&valid);
            let result = transport_read(&mut b, &candidate);
            if candidate != valid {
                assert!(result.is_err(), "прийнято змінене повідомлення");
            }
        }
    }
});
