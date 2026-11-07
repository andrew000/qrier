//! Розкриття контакту і префікси контактів.
//!
//! Слот є MAC на парному ключі розмови, прив'язаний до лінка через `binding`, тобто до
//! `handshake_hash ‖ ss`. Підпису немає: identity-підпис тут заборонений `AGENTS.md` §3, а так
//! зберігається заперечуваність (ADR-0040). Сталі 8 слотів приховують кількість кандидатів.

use qrier_crypto::kdf::derive_key;
use qrier_crypto::{Epoch, NodeId};
use rand_core::CryptoRng;

use crate::command::SessionKeys;
use crate::filter::{Filter, recognition_window};
use crate::link::Role;
use crate::wire::{PREFIX_LEN, REVEAL_SLOT_LEN, REVEAL_SLOTS};

const CONTEXT_REVEAL: &str = "qrier 2026-11-06 reveal v1";
const CONTEXT_CONTACT: &str = "qrier 2026-11-06 contact v1";

const fn role_byte(role: Role) -> u8 {
    match role {
        Role::Initiator => 0,
        Role::Responder => 1,
    }
}

/// Один слот: хто його надсилає, ключ напрямку від нього і ключ напрямку до нього.
#[must_use]
pub fn reveal_slot(
    binding: &[u8; 32],
    sender: Role,
    sender_send_key: &[u8; 32],
    sender_recv_key: &[u8; 32],
) -> [u8; REVEAL_SLOT_LEN] {
    let key = derive_key(
        CONTEXT_REVEAL,
        &[
            binding,
            &[role_byte(sender)],
            sender_send_key,
            sender_recv_key,
        ],
    );
    let mut slot = [0u8; REVEAL_SLOT_LEN];
    slot.copy_from_slice(&key[..REVEAL_SLOT_LEN]);
    slot
}

/// Префікс контакту: має сенс лише для того, хто вже знає `node_id`, і лише на цьому лінку.
#[must_use]
pub fn contact_prefix(binding: &[u8; 32], node: &NodeId) -> [u8; PREFIX_LEN] {
    let key = derive_key(CONTEXT_CONTACT, &[binding, node.as_bytes()]);
    let mut prefix = [0u8; PREFIX_LEN];
    prefix.copy_from_slice(&key[..PREFIX_LEN]);
    prefix
}

/// Сесії, для яких варто надіслати слот: усі теги вікна впізнавання напрямку до співрозмовника проходять його
/// фільтр. Від останнього руху, щонайбільше [`REVEAL_SLOTS`].
pub(crate) fn candidates(sessions: &[SessionKeys], filter: &Filter, now: Epoch) -> Vec<usize> {
    let mut chosen = Vec::new();
    for (index, session) in sessions.iter().enumerate() {
        if chosen.len() == REVEAL_SLOTS {
            break;
        }
        let mut all = true;
        for tag in recognition_window(&session.send_tag_key, now) {
            all &= filter.contains(tag.as_bytes());
        }
        if all {
            chosen.push(index);
        }
    }
    chosen
}

/// Сталі 8 слотів у випадковому порядку: місце слота не видає свіжість розмови.
pub(crate) fn build_slots<R: CryptoRng + ?Sized>(
    sessions: &[SessionKeys],
    chosen: &[usize],
    binding: &[u8; 32],
    role: Role,
    rng: &mut R,
) -> Vec<u8> {
    let mut slots = [[0u8; REVEAL_SLOT_LEN]; REVEAL_SLOTS];
    for (slot, index) in slots.iter_mut().zip(chosen) {
        let session = &sessions[*index];
        *slot = reveal_slot(
            binding,
            role,
            session.send_tag_key.as_bytes(),
            session.recv_tag_key.as_bytes(),
        );
    }
    for slot in &mut slots[chosen.len()..] {
        rng.fill_bytes(slot);
    }
    for position in (1..REVEAL_SLOTS).rev() {
        let mut byte = [0u8; 1];
        // 8 позицій ділять 256 націло, тому залишок від меншого модуля 1..8 відкидається окремо.
        let bound = position as u8 + 1;
        let zone = u8::MAX - u8::MAX.wrapping_rem(bound);
        loop {
            rng.fill_bytes(&mut byte);
            if byte[0] < zone {
                break;
            }
        }
        slots.swap(position, usize::from(byte[0] % bound));
    }
    slots.concat()
}

/// Сталий час на одне порівняння: `blake3::Hash` порівнюється без раннього виходу.
fn same(a: &[u8; REVEAL_SLOT_LEN], b: &[u8]) -> bool {
    let (mut left, mut right) = ([0u8; 32], [0u8; 32]);
    left[..REVEAL_SLOT_LEN].copy_from_slice(a);
    right[..REVEAL_SLOT_LEN].copy_from_slice(b);
    blake3::Hash::from_bytes(left) == blake3::Hash::from_bytes(right)
}

/// Шукає сесію, якій належить слот співрозмовника. Обходить усі сесії й усі слоти: час не залежить
/// від того, чи є збіг і де він.
pub(crate) fn find_match(
    sessions: &[SessionKeys],
    slots: &[u8],
    binding: &[u8; 32],
    sender: Role,
) -> Option<usize> {
    let mut found = None;
    for (index, session) in sessions.iter().enumerate() {
        // Напрямок від співрозмовника для нас є вхідним.
        let expected = reveal_slot(
            binding,
            sender,
            session.recv_tag_key.as_bytes(),
            session.send_tag_key.as_bytes(),
        );
        let mut hit = false;
        for slot in slots.as_chunks::<REVEAL_SLOT_LEN>().0 {
            hit |= same(&expected, slot);
        }
        if hit && found.is_none() {
            found = Some(index);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use qrier_crypto::TagKey;

    const BINDING: [u8; 32] = [7; 32];

    fn session(rng: &mut TestRng) -> SessionKeys {
        SessionKeys {
            peer: NodeId::from_bytes([1; 32]),
            send_tag_key: TagKey::generate(rng),
            recv_tag_key: TagKey::generate(rng),
        }
    }

    /// Та сама розмова з іншого боку.
    fn mirror(session: &SessionKeys) -> SessionKeys {
        SessionKeys {
            peer: NodeId::from_bytes([2; 32]),
            send_tag_key: TagKey::from_bytes(session.recv_tag_key.as_bytes()),
            recv_tag_key: TagKey::from_bytes(session.send_tag_key.as_bytes()),
        }
    }

    #[test]
    fn slot_of_one_side_is_found_by_the_other() {
        let mut rng = TestRng::new(b"found");
        let mine = [session(&mut rng), session(&mut rng), session(&mut rng)];
        let theirs = [mirror(&mine[1])];
        let slots = build_slots(&mine, &[1], &BINDING, Role::Initiator, &mut rng);
        assert_eq!(slots.len(), 128);
        assert_eq!(
            find_match(&theirs, &slots, &BINDING, Role::Initiator),
            Some(0)
        );
    }

    #[test]
    fn slot_depends_on_every_input() {
        let (send, recv) = ([1u8; 32], [2u8; 32]);
        let base = reveal_slot(&BINDING, Role::Initiator, &send, &recv);
        assert_ne!(base, reveal_slot(&[8; 32], Role::Initiator, &send, &recv));
        assert_ne!(base, reveal_slot(&BINDING, Role::Responder, &send, &recv));
        assert_ne!(base, reveal_slot(&BINDING, Role::Initiator, &recv, &send));
        assert_ne!(
            base,
            reveal_slot(&BINDING, Role::Initiator, &[3; 32], &recv)
        );
        assert_ne!(
            base,
            reveal_slot(&BINDING, Role::Initiator, &send, &[3; 32])
        );
    }

    #[test]
    fn own_slot_reflected_back_does_not_match() {
        let mut rng = TestRng::new(b"reflect");
        let mine = [session(&mut rng)];
        let slots = build_slots(&mine, &[0], &BINDING, Role::Initiator, &mut rng);
        assert_eq!(find_match(&mine, &slots, &BINDING, Role::Responder), None);
    }

    #[test]
    fn empty_slots_are_random_and_positions_vary() {
        let mut rng = TestRng::new(b"positions");
        let mine = [session(&mut rng)];
        let expected = reveal_slot(
            &BINDING,
            Role::Initiator,
            mine[0].send_tag_key.as_bytes(),
            mine[0].recv_tag_key.as_bytes(),
        );
        let mut seen = [false; REVEAL_SLOTS];
        for _ in 0..64 {
            let slots = build_slots(&mine, &[0], &BINDING, Role::Initiator, &mut rng);
            let position = slots
                .as_chunks::<REVEAL_SLOT_LEN>()
                .0
                .iter()
                .position(|slot| *slot == expected)
                .unwrap();
            seen[position] = true;
        }
        assert_eq!(seen, [true; REVEAL_SLOTS]);
        let none = build_slots(&mine, &[], &BINDING, Role::Initiator, &mut rng);
        let again = build_slots(&mine, &[], &BINDING, Role::Initiator, &mut rng);
        assert_ne!(none, again);
        assert_ne!(&none[..16], &none[16..32]);
    }

    #[test]
    fn prefix_is_bound_to_the_link_and_to_the_node() {
        let node = NodeId::from_bytes([5; 32]);
        let base = contact_prefix(&BINDING, &node);
        assert_ne!(base, contact_prefix(&[8; 32], &node));
        assert_ne!(base, contact_prefix(&BINDING, &NodeId::from_bytes([6; 32])));
    }
}
