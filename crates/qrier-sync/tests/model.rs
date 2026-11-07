//! Модельний тест: дві сесії над двома справжніми сховищами, випадкове чергування подій, зокрема
//! `LinkLost` на кожній фазі. Після будь-якого розриву обидва сховища узгоджені, а копії зменшені
//! лише там, де запис в отримувача вже зафіксовано. Повторна зустріч завершує передачу.

mod common;

use common::{
    KEY_A, Meeting, NOW, Node, Prepared, ROOM, Spec, TestRng, assert_consistent, ble, bundle,
    cases, hold, holds, outcome, prepared, proof,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngSeed};
use qrier_bundle::{Bundle, SizeClass};
use qrier_store::Limits;
use qrier_sync::{Framing, Input, LOW_CONTACT_BYTES, LinkCaps, LinkClass, Outcome};

const LIMITS: Limits = Limits {
    foreign_percent: 50,
    peer_divisor: 8,
    tombstone_rows: None,
};

const COPIES: u8 = 8;

#[derive(Clone, Copy, Debug)]
enum Step {
    /// Команди й події обох сторін.
    ServeBoth,
    /// Лише цієї сторони: сховища відповідають із різною швидкістю.
    ServeOne(bool),
    /// Одна порція байтів у напрямку `a → b` чи навпаки, розміром до `room`.
    Transfer { from_a: bool, room: usize },
    /// Хід часу.
    Tick { ms: u64 },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => Just(Step::ServeBoth),
        1 => any::<bool>().prop_map(Step::ServeOne),
        8 => (any::<bool>(), prop_oneof![1usize..64, 64usize..1_024, Just(ROOM)])
            .prop_map(|(from_a, room)| Step::Transfer { from_a, room }),
        1 => (0u64..400).prop_map(|ms| Step::Tick { ms }),
    ]
}

fn scenario() -> impl Strategy<Value = (Vec<Step>, usize, bool)> {
    // Розрив у випадковий момент або, коли його немає, кінець зустрічі за простоєм.
    (
        proptest::collection::vec(step(), 0..160),
        0usize..=4,
        any::<bool>(),
    )
}

fn caps(stream: bool, class: usize) -> LinkCaps {
    let class = match class {
        0 => LinkClass::High,
        1 => LinkClass::Low {
            contact_bytes: LOW_CONTACT_BYTES,
        },
        _ => LinkClass::Low {
            contact_bytes: u32::MAX,
        },
    };
    LinkCaps {
        framing: if stream {
            Framing::Stream
        } else {
            Framing::Frames { mtu: 509 }
        },
        class,
        transport_id: 0,
    }
}

fn k(seed: u64, class: SizeClass) -> Bundle {
    let mut spec = Spec::new(seed, seed);
    spec.class = class;
    bundle(spec)
}

struct World {
    prepared_a: Prepared,
    prepared_b: Prepared,
    held_a: Vec<Bundle>,
    held_b: Vec<Bundle>,
    acked_in_a: Bundle,
}

fn world() -> World {
    let held_a = vec![
        k(1, SizeClass::K1),
        k(2, SizeClass::K4),
        k(3, SizeClass::K1),
        k(4, SizeClass::K16),
    ];
    let held_b = vec![k(5, SizeClass::K1), k(6, SizeClass::K1)];
    let acked_in_a = k(7, SizeClass::K1);
    let prepared_a = prepared("model a", LIMITS, |node| {
        for item in &held_a {
            hold(node, item, 3, COPIES);
        }
        node.store.apply_acks(&[proof(7)], NOW).unwrap();
    });
    let prepared_b = prepared("model b", LIMITS, |node| {
        for item in &held_b {
            hold(node, item, 2, COPIES);
        }
        hold(node, &acked_in_a, 3, COPIES);
    });
    World {
        prepared_a,
        prepared_b,
        held_a,
        held_b,
        acked_in_a,
    }
}

/// Те, що має бути правдою після кожного кроку: сховище не бачить проміжних станів сесії.
fn check_stores(world: &World, a: &Node, b: &Node) {
    assert_consistent(a);
    assert_consistent(b);
    for (from, to, held) in [(a, b, &world.held_a), (b, a, &world.held_b)] {
        for item in held {
            assert!(holds(from, item), "{} втратив bundle", from.name);
            let left = from.store.copies_left(item.id()).unwrap().unwrap();
            // Передача лише половини, лише за підтвердженим записом.
            assert!(left == COPIES || left == COPIES / 2, "{left}");
            if left != COPIES {
                assert!(holds(to, item), "копії зменшено без запису в {}", to.name);
                assert_eq!(to.store.copies_left(item.id()).unwrap(), Some(COPIES / 2));
            }
        }
    }
}

fn run_case(world: &World, steps: &[Step], class: usize, stream: bool, cut: Option<usize>) {
    let (mut a, mut b) = (world.prepared_a.copy(), world.prepared_b.copy());
    let link = caps(stream, class);
    let mut meeting = Meeting::with_labels(&a, &b, link, 1, 2, b"model");
    let mut clock = 0;
    let mut wire_ab: Vec<u8> = Vec::new();
    let mut wire_ba: Vec<u8> = Vec::new();
    for (index, step) in steps.iter().copied().enumerate() {
        if cut == Some(index) {
            break;
        }
        match step {
            Step::ServeBoth => {
                meeting.serve(&mut a, &mut b);
            }
            Step::ServeOne(side_a) => {
                // Друга сторона чекає: так виникають будь-які порядки відповідей.
                let policy = meeting.policy;
                let (session, store) = if side_a {
                    (&mut meeting.a, &mut a.store)
                } else {
                    (&mut meeting.b, &mut b.store)
                };
                if let Some(command) = session.poll_command() {
                    let reply = qrier_sync::execute(store, command, &policy, NOW).unwrap();
                    session
                        .handle(Input::Reply(reply), &mut meeting.rng)
                        .unwrap();
                }
            }
            Step::Transfer { from_a, room } => {
                let (from, to, wire) = if from_a {
                    (&mut meeting.a, &mut meeting.b, &mut wire_ab)
                } else {
                    (&mut meeting.b, &mut meeting.a, &mut wire_ba)
                };
                if let Some(bytes) = from.poll_transmit(room) {
                    wire.extend_from_slice(&bytes);
                }
                // На потоці байти приходять порціями, а кадри лише цілі.
                let take = if stream {
                    wire.len().min(room)
                } else {
                    wire.len()
                };
                if take > 0 {
                    let part: Vec<u8> = wire.drain(..take).collect();
                    to.handle(Input::Link(&part), &mut meeting.rng).unwrap();
                }
            }
            Step::Tick { ms } => {
                clock += ms;
                meeting
                    .a
                    .handle(Input::Tick { now_ms: clock }, &mut meeting.rng)
                    .unwrap();
                meeting
                    .b
                    .handle(Input::Tick { now_ms: clock }, &mut meeting.rng)
                    .unwrap();
            }
        }
        check_stores(world, &a, &b);
    }
    meeting.lose_link(&mut a, &mut b);
    assert!(meeting.closed(), "після розриву сесії закрито");
    check_stores(world, &a, &b);

    // Повторна зустріч на хорошому лінку завершує все, що лишилось.
    let mut second = Meeting::with_labels(&a, &b, caps(stream, 2), 3, 4, b"second");
    second.run(&mut a, &mut b);
    assert!(second.closed(), "повторна зустріч завершилась");
    assert_eq!(outcome(&second.events_a), Some(Outcome::Completed));
    assert_eq!(outcome(&second.events_b), Some(Outcome::Completed));
    assert_eq!(second.a.violations(), 0);
    assert_eq!(second.b.violations(), 0);
    check_stores(world, &a, &b);
    for item in world.held_a.iter().chain(&world.held_b) {
        assert!(holds(&a, item), "A не отримав");
        assert!(holds(&b, item), "B не отримав");
    }
    assert!(!holds(&b, &world.acked_in_a), "доказ не дійшов");
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: cases(48),
        rng_seed: RngSeed::Fixed(0x51_5249_4552),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn sync_follows_the_model((steps, class, stream) in scenario(), cut in proptest::option::of(0usize..160)) {
        let world = world();
        run_case(&world, &steps, class % 3, stream, cut);
    }
}

/// Без розриву будь-яке чергування теж завершує зустріч.
#[test]
fn any_interleaving_without_loss_finishes() {
    let world = world();
    let (mut a, mut b) = (world.prepared_a.copy(), world.prepared_b.copy());
    let mut meeting = Meeting::with_labels(&a, &b, ble(u32::MAX), 1, 2, b"plain");
    meeting.run(&mut a, &mut b);
    assert!(meeting.closed());
    assert_eq!(outcome(&meeting.events_a), Some(Outcome::Completed));
    check_stores(&world, &a, &b);
    let _ = (KEY_A, TestRng::new(b"unused"));
}
