//! Будь-які повідомлення й події на будь-якому стані сесії. Рукостискання справжнє, а далі
//! `cfg(fuzzing)` подає відкритий текст напряму: так ціль доходить до передачі, не вгадуючи Noise.
//! Без паніки, команди лише дозволені для стану, пам'ять незаписаного обмежено.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qrier_crypto::{LinkKey, TagKey};
use qrier_store::{Accepted, AckResult, PeerLabel};
use qrier_sync::{
    Command, Framing, Input, LOW_CONTACT_BYTES, LinkCaps, LinkClass, Local, MAX_UNWRITTEN, Offer,
    OfferClass, Reply, Role, Session, Summary,
};
use rand_core::{Infallible, TryCryptoRng, TryRng};

#[path = "../../crates/qrier-crypto/src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

const ROOM: usize = 70_000;
const LINK: [LinkCaps; 2] = [
    LinkCaps {
        framing: Framing::Stream,
        class: LinkClass::High,
        transport_id: 0,
    },
    LinkCaps {
        framing: Framing::Frames { mtu: 509 },
        class: LinkClass::Low {
            contact_bytes: LOW_CONTACT_BYTES,
        },
        transport_id: 0,
    },
];

fn local() -> Local {
    Local {
        sessions: Vec::new(),
        contacts: Vec::new(),
        summary: Summary {
            count: 3,
            oldest_created_at: Some(3_600),
            newest_created_at: Some(3_600),
        },
        now: 1_800_000_000,
    }
}

/// Відповідає на команди, не маючи сховища.
fn serve(session: &mut Session, offer: bool, rng: &mut TestRng) {
    while let Some(command) = session.poll_command() {
        let reply = match command {
            Command::LoadLocal { .. } => Reply::Local(local()),
            Command::TouchPeer { .. } => Reply::Touched,
            Command::AckedProofs { .. } => Reply::Proofs(Vec::new()),
            Command::ApplyAcks { proofs } => Reply::AcksApplied {
                applied: proofs.len(),
                result: AckResult::default(),
            },
            Command::SeenIds { .. } => Reply::SeenIds(Vec::new()),
            Command::ScanRelay { .. } => Reply::RelayOffer(Vec::new()),
            Command::ScanTags { .. } => Reply::Tags(if offer {
                vec![Offer {
                    rid: 1,
                    class: OfferClass::Match,
                    priority: 0,
                    size: 1_024,
                    give: 1,
                    keep: None,
                }]
            } else {
                Vec::new()
            }),
            Command::ReadBundle { .. } => Reply::Bundle(None),
            Command::Admit { transfer_id, .. } => Reply::Admit {
                transfer_id,
                refusal: None,
            },
            Command::VerifyPow { transfer_id, .. } => Reply::Pow {
                transfer_id,
                valid: true,
            },
            Command::AcceptBatch { items, .. } => {
                Reply::Accepted(items.iter().map(|_| Accepted::Stored { evicted: 0 }).collect())
            }
            Command::SetCopiesBatch { .. } => Reply::CopiesSet,
            Command::ProphetShared { .. } => Reply::Prophet(Vec::new()),
        };
        session.handle(Input::Reply(reply), rng).unwrap();
    }
    while session.poll_event().is_some() {}
}

fn pass(from: &mut Session, to: &mut Session, rng: &mut TestRng) {
    while let Some(bytes) = from.poll_transmit(ROOM) {
        to.handle(Input::Link(&bytes), rng).unwrap();
    }
}

fuzz_target!(|bytes: &[u8]| {
    let Some((&[link, depth, offer], mut rest)) = bytes.split_first_chunk::<3>() else {
        return;
    };
    let mut rng = TestRng::new(b"sync session");
    let caps = LINK[usize::from(link & 1)];
    let start = |role, rng: &mut TestRng| {
        Session::new(
            role,
            caps,
            &LinkKey::generate(rng),
            PeerLabel([1; 16]),
            TagKey::generate(rng),
            0,
        )
        .unwrap()
    };
    let (mut a, mut b) = (start(Role::Initiator, &mut rng), start(Role::Responder, &mut rng));
    let offer = offer & 1 == 1;
    // Глибина вибирає стан: скільки обмінів встигло пройти до чужих байтів.
    for _ in 0..depth % 12 {
        serve(&mut a, offer, &mut rng);
        serve(&mut b, offer, &mut rng);
        pass(&mut a, &mut b, &mut rng);
        pass(&mut b, &mut a, &mut rng);
    }

    let mut now_ms = 0u64;
    while let Some((&[op, len], tail)) = rest.split_first_chunk::<2>() {
        let len = usize::from(len).min(tail.len());
        let (part, tail) = tail.split_at(len);
        rest = tail;
        match op % 6 {
            0 => a.fuzz_feed_plain(part, &mut rng),
            1 => a.handle(Input::Link(part), &mut rng).unwrap(),
            2 => {
                now_ms += u64::from(op) * 10;
                a.handle(Input::Tick { now_ms }, &mut rng).unwrap();
            }
            3 => serve(&mut a, offer, &mut rng),
            4 => {
                let _ = a.poll_transmit(usize::from(op));
            }
            _ => {
                if op == 255 {
                    a.handle(Input::LinkLost, &mut rng).unwrap();
                }
            }
        }
        assert!(a.fuzz_unwritten() <= MAX_UNWRITTEN + 65_536);
    }
    // Сесія завжди доходить до кінця: розрив і відповіді сховища її закривають.
    a.handle(Input::LinkLost, &mut rng).unwrap();
    serve(&mut a, offer, &mut rng);
    assert!(a.is_closed());
});

// Лише щоб `rand_core` лишався явною залежністю цілі, як в інших цілях цього крейта.
const _: fn() = || {
    fn assert_rng<R: TryRng<Error = Infallible> + TryCryptoRng>() {}
    assert_rng::<TestRng>();
};
