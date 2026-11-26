//! Спільне для тестів вузла: справжні сховища, зустріч без рантайму.

#![allow(dead_code, unused_imports)]

use qrier_core::node::provision;
use qrier_core::{Meeting, MeetingConfig, MeetingReport, Node, NodeParams};
use qrier_crypto::{NodeId, PowParams, PreKeyBundle, SenderForm};
use qrier_store::{Limits, PeerLabel, ProfileDir, Store};
use qrier_sync::{Framing, LinkCaps, LinkClass, Role};

#[path = "../../../qrier-store/tests/common/mod.rs"]
pub mod store_common;

pub use store_common::{KEY_A, NOW, TempDir, TestRng, rand_fill};

pub const POW: PowParams = PowParams {
    mem_kib: 8,
    iterations: 1,
    difficulty_bits: 4,
};

pub const HOUR: u64 = 3_600;
pub const DAY: u64 = 86_400;
pub const FILE_LEN: u64 = 4 * 1024 * 1024;
pub const ROOM: usize = 16 * 1024;

/// Лінк зустрічей у тестах: потік, як у pipe.
pub const STREAM: LinkCaps = LinkCaps {
    framing: Framing::Stream,
    class: LinkClass::High,
    transport_id: 0,
};

/// Вузол разом із власним потоком випадковості. Той самий `name` дає той самий стан.
pub struct Party {
    pub node: Node,
    pub rng: TestRng,
    pub temp: TempDir,
}

pub fn party(name: &str) -> Party {
    party_with(name, NodeParams::new(POW))
}

pub fn party_with(name: &str, params: NodeParams) -> Party {
    let temp = TempDir::new(name);
    let path = temp.path().join("profile");
    let mut rng = TestRng::new(name.as_bytes());
    let dir = ProfileDir::create_raw(&path, &KEY_A, FILE_LEN, &mut rng).unwrap();
    let mut store = dir.open_store_raw(&KEY_A, Limits::default(), NOW).unwrap();
    let first_contact = provision(&mut store, &mut rng).unwrap();
    let node = Node::new(store, first_contact, params, NOW, &mut rng).unwrap();
    Party { node, rng, temp }
}

impl Party {
    pub fn id(&self) -> NodeId {
        self.node.node_id()
    }

    pub fn card(&mut self) -> PreKeyBundle {
        self.node.card(NOW, NOW + 365 * DAY, &mut self.rng).unwrap()
    }

    pub fn send(&mut self, to: &NodeId, body: &[u8], now: u64) -> [u8; 32] {
        self.node
            .send(to, body, SenderForm::FullIdentity, now, &mut self.rng)
            .unwrap()
            .bundle_id
    }

    pub fn holds(&self, id: &[u8; 32]) -> bool {
        self.node.store().bundle(id).unwrap().is_some()
    }

    pub fn copies(&self, id: &[u8; 32]) -> Option<u8> {
        self.node.store().copies_left(id).unwrap()
    }

    pub fn bodies(&self) -> Vec<Vec<u8>> {
        self.node
            .store()
            .inbox(1_000)
            .unwrap()
            .into_iter()
            .map(|entry| entry.body.to_vec())
            .collect()
    }

    pub fn estimate(&self, of: &NodeId, now: u64) -> Option<f64> {
        let gamma = self.node.params().gamma;
        self.node.store().prophet(of, gamma, now).unwrap()
    }

    pub fn assert_consistent(&self) {
        assert_eq!(self.node.store().check_invariants().unwrap(), None);
    }
}

/// Обмін картками: тепер кожен є контактом іншого.
pub fn befriend(a: &mut Party, b: &mut Party) {
    let (card_a, card_b) = (a.card(), b.card());
    a.node.add_contact(&card_b, NOW).unwrap();
    b.node.add_contact(&card_a, NOW).unwrap();
}

/// Ротація лишає мітку сталою всередині тесту, тому її значення лише унікальне для вузла.
pub fn configs(
    a: &mut Party,
    b: &mut Party,
    now: u64,
    caps: LinkCaps,
) -> (MeetingConfig, MeetingConfig) {
    let label_a = a.node.ephemeral_id(now, &mut a.rng);
    let label_b = b.node.ephemeral_id(now, &mut b.rng);
    let config = |role, peer| MeetingConfig {
        role,
        caps,
        peer,
        now,
        now_ms: 0,
    };
    (
        config(Role::Initiator, label_b),
        config(Role::Responder, label_a),
    )
}

/// Переносить байти, доки обидві сторони не затихнуть. Вижені байти за напрямками, якщо вони потрібні.
pub fn exchange(
    a: &mut Party,
    b: &mut Party,
    meeting_a: &mut Meeting,
    meeting_b: &mut Meeting,
    sent: &mut [Vec<u8>; 2],
) {
    // Розклад лише ставить команду читання, тому один прохід без руху ще нічого не значить.
    let mut quiet = 0;
    let mut steps = 0u32;
    while quiet < 2 {
        steps += 1;
        assert!(steps < 100_000, "зустріч не зупиняється");
        let mut moved = a.node.pump(meeting_a, &mut a.rng).unwrap();
        moved |= b.node.pump(meeting_b, &mut b.rng).unwrap();
        while let Some(bytes) = meeting_a.poll_transmit(ROOM) {
            sent[0].extend_from_slice(&bytes);
            meeting_b.on_link(&bytes, &mut b.rng).unwrap();
            moved = true;
        }
        while let Some(bytes) = meeting_b.poll_transmit(ROOM) {
            sent[1].extend_from_slice(&bytes);
            meeting_a.on_link(&bytes, &mut a.rng).unwrap();
            moved = true;
        }
        quiet = if moved { 0 } else { quiet + 1 };
    }
}

/// Уся зустріч без рантайму. Байти обох напрямків ідуть у `sent`.
pub fn meet_recorded(
    a: &mut Party,
    b: &mut Party,
    now: u64,
    caps: LinkCaps,
    sent: &mut [Vec<u8>; 2],
) -> (MeetingReport, MeetingReport) {
    let (config_a, config_b) = configs(a, b, now, caps);
    let mut meeting_a = a.node.begin_meeting(config_a).unwrap();
    let mut meeting_b = b.node.begin_meeting(config_b).unwrap();
    exchange(a, b, &mut meeting_a, &mut meeting_b, sent);
    assert!(meeting_a.is_closed() && meeting_b.is_closed());
    let report_a = a.node.finish_meeting(meeting_a, now).unwrap();
    let report_b = b.node.finish_meeting(meeting_b, now).unwrap();
    a.assert_consistent();
    b.assert_consistent();
    (report_a, report_b)
}

pub fn meet(a: &mut Party, b: &mut Party, now: u64) -> (MeetingReport, MeetingReport) {
    meet_recorded(a, b, now, STREAM, &mut [Vec::new(), Vec::new()])
}

/// Контакти з розмовою: сесія є в обох, тому зустріч їх взаємно розкриває.
pub fn talk(a: &mut Party, b: &mut Party, now: u64) {
    befriend(a, b);
    let id = b.id();
    a.send(&id, b"hello", now);
    meet(a, b, now);
}
