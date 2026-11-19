//! Падіння в кожній точці кожної операції.
//!
//! `abort` і `kill -9` не моделюють втрати живлення: записане в кеш ОС лишається (`plan-store.md`
//! §12). Модельний тест падає у випадкових місцях послідовності, а цей проходить усі точки поспіль.

mod common;

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::{
    KEY_A, NOW, Spec, TempDir, TestRng, Text, ack_bundle, bundle, deliver_first_text, initiate,
    label, node_keys, own_outgoing, proof, seal_text,
};
use qrier_bundle::Bundle;
use qrier_store::{Accepted, FAILPOINTS, Incoming, Limits, ProfileDir, Snapshot};

const FILE_LEN: u64 = 2 * 1024 * 1024;
const LIMITS: Limits = Limits {
    foreign_percent: 1,
    peer_divisor: 1,
    tombstone_rows: None,
};

fn item(seed: u64) -> Bundle {
    bundle(Spec::new(seed, seed))
}

fn open(path: &Path) -> (ProfileDir, qrier_store::Store) {
    let dir = ProfileDir::open(path, &mut TestRng::new(b"open")).unwrap();
    let store = dir.open_store_raw(&KEY_A, LIMITS, NOW).unwrap();
    (dir, store)
}

/// Заповнює квоту майже повністю, щоб наступний прийом витісняв, і додає власні та прострочені.
fn prepare(path: &Path) -> Snapshot {
    ProfileDir::create_raw(path, &KEY_A, FILE_LEN, &mut TestRng::new(b"create")).unwrap();
    let (_, mut store) = open(path);
    for seed in 1..=20 {
        let bundle = item(seed);
        let outcome = store
            .accept(
                &Incoming {
                    bundle: &bundle,
                    priority: 3,
                    copies: 1,
                    source: label(1),
                },
                NOW,
            )
            .unwrap();
        assert_eq!(outcome, Accepted::Stored { evicted: 0 });
    }
    assert!(store.queue_own(&item(100), 2, NOW).unwrap());
    let snapshot = store.snapshot().unwrap();
    store.close(NOW).unwrap();
    snapshot
}

/// Дочірній процес: виконує всі операції поспіль, поки не впаде в заданій точці.
#[test]
fn child_operations() {
    let Ok(path) = std::env::var("QRIER_TEST_PATH") else {
        return;
    };
    let operation = std::env::var("QRIER_TEST_OPERATION").unwrap();
    let (_, mut store) = open(Path::new(&path));
    match operation.as_str() {
        "accept" => {
            let bundle = item(50);
            store
                .accept(
                    &Incoming {
                        bundle: &bundle,
                        priority: 0,
                        copies: 16,
                        source: label(2),
                    },
                    NOW,
                )
                .unwrap();
        }
        "accept_ack" => {
            let ack = ack_bundle(1, NOW);
            store
                .accept(
                    &Incoming {
                        bundle: &ack,
                        priority: 0,
                        copies: 1,
                        source: label(2),
                    },
                    NOW,
                )
                .unwrap();
        }
        "batch" => {
            let (first, second) = (item(60), item(61));
            let items = [
                Incoming {
                    bundle: &first,
                    priority: 0,
                    copies: 16,
                    source: label(2),
                },
                Incoming {
                    bundle: &second,
                    priority: 0,
                    copies: 16,
                    source: label(2),
                },
            ];
            store.accept_batch(&items, NOW).unwrap();
        }
        "ack" => {
            store.apply_ack(&proof(1), NOW).unwrap();
        }
        "acks" => {
            store.apply_acks(&[proof(1), proof(2)], NOW).unwrap();
        }
        "copies" => {
            store
                .set_copies_batch(&[(*item(1).id(), 5), (*item(2).id(), 0)])
                .unwrap();
        }
        "handoff" => {
            store
                .hand_over_batch(
                    &[(*item(1).id(), 5), (*item(2).id(), 0)],
                    &qrier_crypto::NodeId::from_bytes([9; 32]),
                    NOW,
                )
                .unwrap();
        }
        "own" => {
            store.queue_own(&item(70), 2, NOW).unwrap();
        }
        "sweep" => {
            store.sweep(NOW + 365 * 86_400, 1_000).unwrap();
        }
        "deliver_new" => {
            let script = script();
            deliver_first_text(&mut store, &script.from_carol, &script.tag_key, NOW).unwrap();
        }
        "deliver_existing" => {
            let script = script();
            deliver_first_text(&mut store, &script.from_alice[1], &script.tag_key, NOW).unwrap();
        }
        "send" => {
            let script = script();
            let sid = store.sessions_with(&script.alice).unwrap()[0].0;
            store
                .send(sid, NOW, |session, lamport| {
                    let mut rng = TestRng::new(b"crash send");
                    Ok::<_, qrier_store::StoreError>(own_outgoing(
                        session, lamport, NOW, 800, &mut rng,
                    ))
                })
                .unwrap();
        }
        "prekey" => {
            store
                .update_prekeys(|pool| {
                    pool.generate_one_time(&mut TestRng::new(b"crash prekey"))
                        .map_err(qrier_store::StoreError::Crypto)
                })
                .unwrap();
        }
        "request_accept" => {
            store.accept_request(&script().alice, NOW).unwrap();
        }
        "request_decline" => {
            store.decline_request(&script().alice, NOW).unwrap();
        }
        "add_card" => {
            store
                .add_contact(&node_keys(b"crash card").last_resort_card, NOW)
                .unwrap();
        }
        other => panic!("невідома операція {other}"),
    }
    std::process::exit(0);
}

fn spawn_child(path: &Path, operation: &str, failpoint: &str) -> std::process::ExitStatus {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_operations", "--nocapture"])
        .env("QRIER_TEST_PATH", path)
        .env("QRIER_TEST_OPERATION", operation)
        .env("QRIER_STORE_FAILPOINT", failpoint)
        .output()
        .unwrap()
        .status
}

/// Операція, точка, чи стан має змінитися.
const CASES: &[(&str, &str, bool)] = &[
    ("accept", "accept:after_peer", false),
    ("accept", "accept:after_evict", false),
    ("accept", "accept:after_insert", false),
    ("accept", "accept:before_commit", false),
    ("accept", "accept:after_commit", true),
    ("accept_ack", "ack:after_delete", false),
    ("accept_ack", "accept:before_commit", false),
    ("batch", "batch:between_items", false),
    ("batch", "accept:before_commit", false),
    ("batch", "accept:after_commit", true),
    ("ack", "ack:after_delete", false),
    ("ack", "ack:before_commit", false),
    ("ack", "ack:after_commit", true),
    ("acks", "acks:between_items", false),
    ("acks", "ack:before_commit", false),
    ("acks", "ack:after_commit", true),
    ("copies", "copies:between_items", false),
    ("copies", "copies:before_commit", false),
    ("copies", "copies:after_commit", true),
    ("handoff", "copies:between_items", false),
    ("handoff", "copies:before_commit", false),
    ("handoff", "copies:after_commit", true),
    ("own", "own:before_commit", false),
    ("own", "own:after_commit", true),
    ("sweep", "sweep:before_commit", false),
    ("sweep", "sweep:after_commit", true),
    // Нова сесія: між сесією і пулом теж не можна впасти напівдорозі.
    ("deliver_new", "deliver:after_session", false),
    ("deliver_new", "deliver:after_pool", false),
    ("deliver_new", "deliver:after_inbox", false),
    ("deliver_new", "deliver:after_ack", false),
    ("deliver_new", "deliver:before_commit", false),
    ("deliver_new", "deliver:after_commit", true),
    ("deliver_existing", "deliver:after_session", false),
    ("deliver_existing", "deliver:after_inbox", false),
    ("deliver_existing", "deliver:after_ack", false),
    ("deliver_existing", "deliver:before_commit", false),
    ("deliver_existing", "deliver:after_commit", true),
    ("send", "send:after_session", false),
    ("send", "send:before_commit", false),
    ("send", "send:after_commit", true),
    ("prekey", "prekey:before_commit", false),
    ("prekey", "prekey:after_commit", true),
    // Alice не контакт, тож її повідомлення — відкритий запит (ADR-0085).
    ("request_accept", "request:accept", false),
    ("request_decline", "request:decline", false),
    ("add_card", "contact:after_card", false),
];

/// Сталі учасники: дочірній процес відновлює ті самі повідомлення.
struct Script {
    keys_pool: qrier_crypto::PreKeyPool,
    me: qrier_crypto::IdentityKeys,
    tag_key: qrier_crypto::TagKey,
    alice: qrier_crypto::NodeId,
    from_alice: Vec<Bundle>,
    from_carol: Bundle,
}

fn script() -> Script {
    let keys = node_keys(b"crash node");
    let write = |name: &[u8], card, secret: u64, count: u64| {
        let mut rng = TestRng::new(name);
        let peer = qrier_crypto::IdentityKeys::generate(&mut rng);
        let mut session = initiate(&peer, card, &mut rng);
        let bundles: Vec<Bundle> = (0..count)
            .map(|index| {
                let text = Text {
                    lamport: index + 1,
                    sent_at: NOW,
                    secret: secret + index,
                    body: b"text",
                };
                seal_text(&mut session, text, NOW, &mut rng)
            })
            .collect();
        (peer.node_id(), bundles)
    };
    let (alice, from_alice) = write(b"alice", &keys.last_resort_card, 1_000, 2);
    let (_, mut from_carol) = write(b"carol", &keys.one_time_card, 1_010, 1);
    Script {
        keys_pool: keys.pool,
        me: keys.me,
        tag_key: keys.tag_key,
        alice,
        from_alice,
        from_carol: from_carol.remove(0),
    }
}

/// Додає до стану сесію зі співрозмовником, а чужі bundle повідомлень кладе в сховище, щоб доставка
/// мала що видаляти.
fn prepare_sessions(path: &Path) {
    let script = script();
    let (_, mut store) = open(path);
    store.set_identity(&script.me).unwrap();
    store.set_prekey_pool(&script.keys_pool).unwrap();
    deliver_first_text(&mut store, &script.from_alice[0], &script.tag_key, NOW).unwrap();
    for (bundle, number) in [(&script.from_alice[1], 3), (&script.from_carol, 4)] {
        store
            .accept(
                &Incoming {
                    bundle,
                    priority: 0,
                    copies: 2,
                    source: label(number),
                },
                NOW,
            )
            .unwrap();
    }
    store.close(NOW).unwrap();
}

fn copy_profile(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

#[test]
fn every_point_keeps_the_transaction_atomic() {
    // Один підготовлений профіль на всі випадки: кожен отримує власну побайтову копію. Підготовка
    // займала більше половини часу цього тесту, а випадків близько сорока.
    let master = TempDir::new("master");
    let master_path = master.path().join("profile");
    prepare(&master_path);
    prepare_sessions(&master_path);
    for (operation, failpoint, changes) in CASES {
        let temp = TempDir::new("point");
        let path = temp.path().join("profile");
        copy_profile(&master_path, &path);
        let (_, store) = open(&path);
        let before = (store.snapshot().unwrap(), store.secret_snapshot().unwrap());
        store.close(NOW).unwrap();

        let status = spawn_child(&path, operation, failpoint);
        assert!(
            common::aborted(&status),
            "{operation}/{failpoint}: мав упасти, а не {status:?}"
        );

        let (_, store) = open(&path);
        assert_eq!(
            store.check_invariants().unwrap(),
            None,
            "{operation}/{failpoint}"
        );
        let after = (store.snapshot().unwrap(), store.secret_snapshot().unwrap());
        if *changes {
            assert_ne!(after, before, "{operation}/{failpoint}: коміт утрачено");
        } else {
            assert_eq!(
                after, before,
                "{operation}/{failpoint}: часткова транзакція"
            );
        }
    }
}

/// Після падіння до коміту ті самі bundle доставляються повторно: крок ratchet не згорів.
#[test]
fn delivery_interrupted_before_commit_succeeds_on_retry() {
    for (operation, failpoint) in [
        ("deliver_new", "deliver:after_pool"),
        ("deliver_existing", "deliver:before_commit"),
    ] {
        let temp = TempDir::new("retry");
        let path = temp.path().join("profile");
        prepare(&path);
        prepare_sessions(&path);
        let status = spawn_child(&path, operation, failpoint);
        assert!(common::aborted(&status), "{status:?}");

        let script = script();
        let (_, mut store) = open(&path);
        let bundle = if operation == "deliver_new" {
            &script.from_carol
        } else {
            &script.from_alice[1]
        };
        deliver_first_text(&mut store, bundle, &script.tag_key, NOW).unwrap();
        assert!(store.bundle(bundle.id()).unwrap().is_none());
        assert_eq!(store.check_invariants().unwrap(), None);
    }
}

/// Після коміту надсилання стан сесії на диску вже просунуто: наступне повідомлення не повторить ключ.
#[test]
fn send_interrupted_after_commit_does_not_reuse_the_message_key() {
    let temp = TempDir::new("resend");
    let path = temp.path().join("profile");
    prepare(&path);
    prepare_sessions(&path);
    let status = spawn_child(&path, "send", "send:after_commit");
    assert!(common::aborted(&status), "{status:?}");

    let script = script();
    let (_, mut store) = open(&path);
    let sid = store.sessions_with(&script.alice).unwrap()[0].0;
    let sent = store
        .send(sid, NOW, |session, lamport| {
            let mut rng = TestRng::new(b"after crash");
            Ok::<_, qrier_store::StoreError>(own_outgoing(session, lamport, NOW, 801, &mut rng))
        })
        .unwrap();
    assert_eq!(
        sent.lamport, 3,
        "лічильник має враховувати зафіксоване надсилання"
    );
}

#[test]
fn every_failpoint_is_exercised_by_some_test() {
    // Міграції перевіряє migrate.rs, заміну запасного файлу — deniable.rs, а запис файлу слотів —
    // `qrier-core/tests/pin_crash.rs` (там відомо, що в ньому).
    let elsewhere = [
        "migrate:before_commit",
        "slots:before_rename",
        "slots:after_rename",
        "takeover:mid_scrub",
        "takeover:after_scrub",
        "takeover:after_head",
        "takeover:after_rename",
        "provision:before_close",
    ];
    for point in FAILPOINTS {
        let covered = elsewhere.contains(point) || CASES.iter().any(|case| case.1 == *point);
        assert!(covered, "точку {point} не перевіряє жоден тест");
    }
}

/// Дочірній процес другого режиму: повідомляє номер після кожного коміту.
#[test]
fn child_endless_writer() {
    let Ok(path) = std::env::var("QRIER_TEST_WRITER_PATH") else {
        return;
    };
    let start: u64 = std::env::var("QRIER_TEST_WRITER_START")
        .unwrap()
        .parse()
        .unwrap();
    let (_, mut store) = open(Path::new(&path));
    let mut seed = start;
    loop {
        let bundle = bundle(Spec::new(seed, seed));
        store.queue_own(&bundle, 1, NOW).unwrap();
        println!("committed {seed}");
        seed += 1;
    }
}

fn run_writer(path: &PathBuf, start: u64, kill_after: u32) -> Vec<u64> {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_endless_writer", "--nocapture"])
        .env("QRIER_TEST_WRITER_PATH", path)
        .env("QRIER_TEST_WRITER_START", start.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut committed = Vec::new();
    let mut line = String::new();
    while committed.len() < kill_after as usize {
        line.clear();
        if reader.read_line(&mut line).unwrap() == 0 {
            break;
        }
        if let Some(seed) = line.trim().strip_prefix("committed ") {
            committed.push(seed.parse().unwrap());
        }
    }
    child.kill().unwrap();
    child.wait().unwrap();
    committed
}

#[test]
fn kill_at_random_moments_loses_no_acknowledged_commit() {
    let temp = TempDir::new("kill");
    let path = temp.path().join("profile");
    ProfileDir::create_raw(&path, &KEY_A, 16 * 1024 * 1024, &mut TestRng::new(b"kill")).unwrap();

    let mut seed_state = 0x2545_f491_4f6c_dd1du64;
    let mut next_seed = 1_000u64;
    let mut acknowledged = Vec::new();
    for _ in 0..200 {
        seed_state ^= seed_state << 13;
        seed_state ^= seed_state >> 7;
        seed_state ^= seed_state << 17;
        let kill_after = u32::try_from(seed_state % 5).unwrap() + 1;
        let committed = run_writer(&path, next_seed, kill_after);
        next_seed += 64;
        acknowledged.extend(committed);
    }

    let (_, store) = open(&path);
    assert_eq!(store.check_invariants().unwrap(), None);
    for seed in acknowledged {
        let expected = bundle(Spec::new(seed, seed));
        let read = store.bundle(expected.id()).unwrap();
        assert_eq!(
            read.map(|bundle| bundle.to_bytes()),
            Some(expected.to_bytes()),
            "коміт {seed} утрачено"
        );
    }
}
