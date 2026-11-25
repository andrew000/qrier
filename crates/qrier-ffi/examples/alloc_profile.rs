//! Ціна аллокатора містка, що затирає все (ADR-0090): створення й відкриття профілю телефона й приймання
//! 1000 bundle — з аллокатором-перемикачем (`examples/support/switch.rs`, режим `QRIER_ALLOC`). Запуск:
//! `just ffi-alloc-cost`. Вивід: рядок `#` з умовами і TSV `операція, повторів, медіана мс, мін, макс`.
//!
//! - **створення** — `qrier_core::profile::create`: профіль 256 МіБ (`ProfileSize::PHONE`, обидва файли
//!   записуються повністю), Argon2id із типовими параметрами (`SlotParams::default()`, m = 64 МіБ, t = 3);
//! - **відкриття** — `profile::open` тим самим PIN і закриття сховища;
//! - **приймання 1000 bundle** — B отримує 1000 повідомлень від контакта A: зустрічі без рантайму, як у
//!   тестах ядра, доки всі не в скриньці B. Сесія синхронізації передає контакту 8 bundle за зустріч,
//!   тож це 125 зустрічей. Час — від початку першої зустрічі до кінця останньої.

#[path = "support/switch.rs"]
mod switch;

#[global_allocator]
static ALLOC: switch::Switch = switch::Switch;

#[path = "../../qrier-crypto/src/test_rng.rs"]
mod test_rng;

use std::path::{Path, PathBuf};
use std::time::Instant;

use qrier_core::keystore::insecure_file;
use qrier_core::node::provision;
use qrier_core::profile::{self, Size};
use qrier_core::{Meeting, MeetingConfig, Node, NodeParams, ProfileSize, SlotParams};
use qrier_crypto::{PowParams, SenderForm};
use qrier_store::{Limits, ProfileDir};
use qrier_sync::{Framing, LinkCaps, LinkClass, Role};
use test_rng::TestRng;

const NOW: u64 = 1_800_000_000;
const PIN: &[u8] = b"58392017461583920174";
const POW: PowParams = PowParams {
    mem_kib: 8,
    iterations: 1,
    difficulty_bits: 4,
};
const MESSAGES: usize = 1_000;
const FILE_LEN: u64 = 64 * 1024 * 1024;
const KEY: [u8; 32] = [0x42; 32];
const ROOM: usize = 16 * 1024;
const STREAM: LinkCaps = LinkCaps {
    framing: Framing::Stream,
    class: LinkClass::High,
    transport_id: 0,
};

fn temp(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qrier-alloc-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("тимчасовий каталог");
    dir
}

fn report(name: &str, samples: &mut [f64]) {
    samples.sort_by(f64::total_cmp);
    let median = samples[samples.len() / 2];
    println!(
        "{name}\t{}\t{median:.1}\t{:.1}\t{:.1}",
        samples.len(),
        samples[0],
        samples[samples.len() - 1]
    );
}

fn create_and_open(runs: usize) {
    let mut created = Vec::new();
    let mut opened = Vec::new();
    for run in 0..runs {
        let dir = temp(&format!("profile-{run}"));
        let path = dir.join("profile");
        let secrets = insecure_file(&dir.join("secrets.insecure"));
        let mut rng = TestRng::new(format!("alloc profile {run}").as_bytes());
        let start = Instant::now();
        profile::create(
            &path,
            &secrets,
            Size::Standard(ProfileSize::PHONE),
            SlotParams::default(),
            PIN,
            NOW,
            &mut rng,
        )
        .expect("створення профілю");
        created.push(start.elapsed().as_secs_f64() * 1e3);
        let start = Instant::now();
        let open = profile::open(
            &path,
            &secrets,
            PIN,
            SlotParams::default(),
            NodeParams::new(POW),
            NOW,
            &mut rng,
        )
        .expect("відкриття профілю");
        open.node.into_store().close(NOW).expect("закриття");
        opened.push(start.elapsed().as_secs_f64() * 1e3);
        let _ = std::fs::remove_dir_all(&dir);
    }
    report("create_profile_256mib", &mut created);
    report("open_profile", &mut opened);
}

struct Party {
    node: Node,
    rng: TestRng,
}

fn party(dir: &Path, name: &str) -> Party {
    let mut rng = TestRng::new(name.as_bytes());
    let path = dir.join(name);
    let profile = ProfileDir::create_raw(&path, &KEY, FILE_LEN, &mut rng).expect("сховище");
    let mut store = profile
        .open_store_raw(&KEY, Limits::default(), NOW)
        .expect("відкриття сховища");
    let first_contact = provision(&mut store, &mut rng).expect("ідентичність");
    let node = Node::new(store, first_contact, NodeParams::new(POW), NOW, &mut rng).expect("вузол");
    Party { node, rng }
}

fn meet(a: &mut Party, b: &mut Party, now: u64) {
    let label_a = a.node.ephemeral_id(now, &mut a.rng);
    let label_b = b.node.ephemeral_id(now, &mut b.rng);
    let config = |role, peer| MeetingConfig {
        role,
        caps: STREAM,
        peer,
        now,
        now_ms: 0,
    };
    let mut meeting_a: Meeting = a
        .node
        .begin_meeting(config(Role::Initiator, label_b))
        .expect("зустріч A");
    let mut meeting_b: Meeting = b
        .node
        .begin_meeting(config(Role::Responder, label_a))
        .expect("зустріч B");
    let mut quiet = 0;
    while quiet < 2 {
        let mut moved = a.node.pump(&mut meeting_a, &mut a.rng).expect("A");
        moved |= b.node.pump(&mut meeting_b, &mut b.rng).expect("B");
        while let Some(bytes) = meeting_a.poll_transmit(ROOM) {
            meeting_b.on_link(&bytes, &mut b.rng).expect("B читає");
            moved = true;
        }
        while let Some(bytes) = meeting_b.poll_transmit(ROOM) {
            meeting_a.on_link(&bytes, &mut a.rng).expect("A читає");
            moved = true;
        }
        quiet = if moved { 0 } else { quiet + 1 };
    }
    a.node.finish_meeting(meeting_a, now).expect("кінець A");
    b.node.finish_meeting(meeting_b, now).expect("кінець B");
}

fn receive(runs: usize) {
    let mut samples = Vec::new();
    for run in 0..runs {
        let dir = temp(&format!("receive-{run}"));
        let mut a = party(&dir, "a");
        let mut b = party(&dir, "b");
        let card_a = a
            .node
            .card(NOW, NOW + 86_400, &mut a.rng)
            .expect("картка A");
        let card_b = b
            .node
            .card(NOW, NOW + 86_400, &mut b.rng)
            .expect("картка B");
        a.node.add_contact(&card_b, NOW).expect("контакт B");
        b.node.add_contact(&card_a, NOW).expect("контакт A");
        let b_id = b.node.node_id();
        for i in 0..MESSAGES {
            let text = format!("alloc cost message {i:04}");
            a.node
                .send(
                    &b_id,
                    text.as_bytes(),
                    SenderForm::FullIdentity,
                    NOW,
                    &mut a.rng,
                )
                .expect("надсилання");
        }
        let start = Instant::now();
        let mut meetings = 0;
        while b
            .node
            .store()
            .inbox(2 * MESSAGES as u32)
            .expect("скринька")
            .len()
            < MESSAGES
        {
            meetings += 1;
            assert!(
                meetings <= 200,
                "1000 повідомлень не дійшли за 200 зустрічей"
            );
            meet(&mut a, &mut b, NOW + meetings);
        }
        samples.push(start.elapsed().as_secs_f64() * 1e3);
        eprintln!("приймання: зустрічей {meetings}");
        drop((a, b));
        let _ = std::fs::remove_dir_all(&dir);
    }
    report("receive_1000_bundles", &mut samples);
}

fn main() {
    let runs: usize = std::env::args()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(3);
    println!("# alloc={} runs={runs}", switch::name());
    println!("# операція\tповторів\tмедіана_мс\tмін_мс\tмакс_мс");
    create_and_open(runs);
    receive(runs);
}
