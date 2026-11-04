//! Модель двох сторін: надсилання, затримка, втрата, дублікат, підміна, збереження стану. Усе
//! доставлене збігається з надісланим, а помилка не змінює стану.

#![no_main]

mod common;

use std::sync::OnceLock;

use common::{AAD, Input, NOW, Pair, TestRng, established};
use libfuzzer_sys::fuzz_target;
use qrier_crypto::Session;

const MAX_ACTIONS: usize = 48;

struct Packet {
    wire: Vec<u8>,
    plaintext: Vec<u8>,
}

static PAIRS: OnceLock<[Pair; 4]> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let pairs = PAIRS.get_or_init(|| {
        [
            established(1, 1),
            established(2, 1),
            established(4, 1),
            established(8, 1),
        ]
    });
    let mut input = Input(data);
    let pair = &pairs[usize::from(input.byte() & 3)];
    let mut rng = TestRng::new(data);
    let mut sessions = [
        Session::from_bytes(&pair.alice).unwrap(),
        Session::from_bytes(&pair.bob).unwrap(),
    ];
    // Черга пакетів кожної сторони: те, що вона ще може отримати.
    let mut inbox: [Vec<Packet>; 2] = [Vec::new(), Vec::new()];
    let mut counter = 0u32;

    for _ in 0..MAX_ACTIONS {
        if input.rest().is_empty() {
            break;
        }
        let action = input.byte();
        let side = usize::from(action & 1);
        let index = usize::from(input.byte());
        match (action >> 1) % 6 {
            // Надсилання.
            0 | 1 => {
                counter += 1;
                let plaintext = counter.to_le_bytes().to_vec();
                let wire = sessions[side].encrypt(&plaintext, AAD, &mut rng).unwrap();
                inbox[1 - side].push(Packet { wire, plaintext });
            }
            // Доставка: пакет лишається в черзі лише як дублікат.
            2 | 3 => {
                let queue = &inbox[side];
                if queue.is_empty() {
                    continue;
                }
                let packet = &queue[index % queue.len()];
                let before = sessions[side].to_bytes();
                match sessions[side].decrypt(&packet.wire, AAD, NOW) {
                    Ok(plaintext) => assert_eq!(&plaintext[..], &packet.plaintext[..]),
                    Err(_) => assert_eq!(&*sessions[side].to_bytes(), &*before),
                }
            }
            // Підміна одного байта: не проходить і не змінює стан.
            4 => {
                let queue = &inbox[side];
                if queue.is_empty() {
                    continue;
                }
                let mut wire = queue[index % queue.len()].wire.clone();
                let position = usize::from(input.byte()) % wire.len();
                wire[position] ^= 1 | input.byte();
                let before = sessions[side].to_bytes();
                assert!(sessions[side].decrypt(&wire, AAD, NOW).is_err());
                assert_eq!(&*sessions[side].to_bytes(), &*before);
            }
            // Збереження і відновлення стану.
            _ => {
                let bytes = sessions[side].to_bytes();
                sessions[side] = Session::from_bytes(&bytes).unwrap();
                assert_eq!(&*sessions[side].to_bytes(), &*bytes);
            }
        }
    }
});
