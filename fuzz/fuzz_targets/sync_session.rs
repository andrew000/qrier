//! Будь-які повідомлення й події на будь-якому стані сесії. Рукостискання справжнє, а далі
//! `cfg(fuzzing)` подає відкритий текст напряму: так ціль доходить до передачі, не підбираючи ключів.
//! Без паніки, відповідь на кожну видану команду приймається, незаписане обмежено, сесія закривається.
//!
//! Готові bundle й відповіді сховища, задані входом, ведуть ціль через прийом і надсилання цілих
//! bundle: випадкові байти самі не дають чинного bundle, а вхід інакше не вмістив би його.

#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use qrier_bundle::{Bundle, BundleParams, Flags, Kind, SizeClass};
use qrier_crypto::tags::DestTag;
use qrier_crypto::{Epoch, LinkKey, TagKey};
use qrier_store::{Accepted, AckResult, PeerLabel};
use qrier_sync::{
    Chunk, Command, DeclineReason, Event, Framing, Input, LOW_CONTACT_BYTES, LinkCaps, LinkClass,
    Local, MAX_UNWRITTEN, Message, Offer, OfferClass, Reply, Role, Session, Summary,
};
use rand_core::{Infallible, TryCryptoRng, TryRng};

#[path = "../../crates/qrier-crypto/src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

const ROOM: usize = 70_000;
const NOW: u64 = 1_800_000_000;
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

/// Заготовки на всі входи: `small` і `medium` чужі, `large` для правила великих bundle, `mine` має
/// власний тег першого контакту ініціатора.
struct Items {
    tag_key: TagKey,
    small: Bundle,
    medium: Bundle,
    large: Bundle,
    mine: Bundle,
}

fn item(seed: &[u8], tag: DestTag, class: SizeClass) -> Bundle {
    let mut rng = TestRng::new(seed);
    let prepared = BundleParams {
        kind: Kind::Direct,
        flags: Flags::NONE,
        dest_tag: tag,
        route_hint: None,
        ack_commit: None,
        created_at: NOW,
        ttl: 86_400,
        priority: 3,
        size_class: class,
    }
    .prepare(&mut rng)
    .unwrap();
    let payload = vec![7u8; prepared.payload_capacity()];
    prepared.seal(payload, &mut rng).unwrap()
}

static ITEMS: LazyLock<Items> = LazyLock::new(|| {
    let tag_key = TagKey::generate(&mut TestRng::new(b"sync session tag"));
    let foreign = DestTag::from_bytes([1; 16]);
    let own = tag_key.first_contact_tag(Epoch::from_unix(NOW));
    Items {
        small: item(b"small", foreign, SizeClass::K1),
        medium: item(b"medium", foreign, SizeClass::K16),
        large: item(b"large", foreign, SizeClass::K64),
        mine: item(b"mine", own, SizeClass::K1),
        tag_key,
    }
});

/// Відповіді сховища на всю зустріч, задані одним байтом входу.
#[derive(Clone, Copy)]
struct Script {
    offer: bool,
    accepted: u8,
    refusal: u8,
    delivered: bool,
}

impl Script {
    const fn new(byte: u8) -> Self {
        Self {
            offer: byte & 1 == 1,
            accepted: (byte >> 1) & 7,
            refusal: (byte >> 4) & 3,
            delivered: byte >> 6 & 1 == 1,
        }
    }

    const fn accepted(self) -> Accepted {
        match self.accepted {
            3 => Accepted::Duplicate,
            4 => Accepted::PeerQuota,
            5 => Accepted::NoRoom,
            6 => Accepted::Invalid,
            7 => Accepted::TooOld,
            _ => Accepted::Stored { evicted: 0 },
        }
    }

    const fn refusal(self) -> Option<DeclineReason> {
        match self.refusal {
            2 => Some(DeclineReason::Known),
            3 => Some(DeclineReason::PeerQuota),
            _ => None,
        }
    }
}

fn local() -> Local {
    Local {
        sessions: Vec::new(),
        contacts: Vec::new(),
        summary: Summary {
            count: 3,
            oldest_created_at: Some(3_600),
            newest_created_at: Some(3_600),
        },
        now: NOW,
    }
}

const fn offer(rid: i64, size: u32) -> Offer {
    Offer {
        rid,
        class: OfferClass::Match,
        priority: 0,
        size,
        give: 1,
        keep: None,
        order: 0,
    }
}

/// Відповідає на команди й події, не маючи сховища, поки сесія щось просить.
fn serve(session: &mut Session, script: Script, rng: &mut TestRng) {
    loop {
        let mut moved = false;
        while let Some(command) = session.poll_command() {
            moved = true;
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
                Command::ScanTags { .. } => Reply::Tags(if script.offer {
                    vec![offer(1, 1_024), offer(2, 16_384), offer(3, 65_536)]
                } else {
                    Vec::new()
                }),
                Command::ReadBundle { rid } => Reply::Bundle(Some(Box::new(match rid {
                    1 => ITEMS.small.clone(),
                    2 => ITEMS.medium.clone(),
                    _ => ITEMS.large.clone(),
                }))),
                Command::Admit { transfer_id, .. } => Reply::Admit {
                    transfer_id,
                    refusal: script.refusal(),
                },
                Command::VerifyPow { transfer_id, .. } => Reply::Pow {
                    transfer_id,
                    valid: true,
                },
                Command::AcceptBatch { items, .. } => {
                    Reply::Accepted(items.iter().map(|_| script.accepted()).collect())
                }
                Command::SetCopiesBatch { .. } => Reply::CopiesSet,
                Command::ProphetShared { .. } => Reply::Prophet(Vec::new()),
            };
            session.handle(Input::Reply(reply), rng).unwrap();
        }
        while let Some(event) = session.poll_event() {
            if let Event::Mine {
                transfer_id,
                bundle,
            } = event
            {
                moved = true;
                let reply = if script.delivered {
                    Reply::Delivered { transfer_id }
                } else {
                    Reply::NotMine {
                        transfer_id,
                        bundle,
                    }
                };
                session.handle(Input::Reply(reply), rng).unwrap();
            }
        }
        if !moved {
            return;
        }
    }
}

fn pass(from: &mut Session, to: &mut Session, rng: &mut TestRng) {
    while let Some(bytes) = from.poll_transmit(ROOM) {
        to.handle(Input::Link(&bytes), rng).unwrap();
    }
}

fn chosen(selector: u8) -> Vec<u8> {
    match selector % 3 {
        0 => ITEMS.small.to_bytes(),
        1 => ITEMS.medium.to_bytes(),
        _ => ITEMS.mine.to_bytes(),
    }
}

/// Частина заготовки за описом із входу: вибір, передача, номер, ознаки, зміщення, довжина.
fn crafted_chunk(part: &[u8]) -> Option<Vec<u8>> {
    let &[selector, transfer_id, seq, flags, offset, len, ..] = part else {
        return None;
    };
    let bytes = chosen(selector);
    let start = (usize::from(offset) * 256).min(bytes.len());
    let end = (start + usize::from(len) * 16 + 1).min(bytes.len());
    Message::Chunk(Chunk {
        transfer_id: u16::from(transfer_id),
        seq: u16::from(seq),
        last: flags & 1 == 1,
        copies: flags >> 1,
        data: bytes.get(start..end).filter(|data| !data.is_empty())?,
    })
    .encode()
    .ok()
}

fuzz_target!(|bytes: &[u8]| {
    let Some((&[link, depth, script], mut rest)) = bytes.split_first_chunk::<3>() else {
        return;
    };
    let mut rng = TestRng::new(b"sync session");
    let caps = LINK[usize::from(link & 1)];
    let script = Script::new(script);
    let start = |role, tag: TagKey, rng: &mut TestRng| {
        Session::new(role, caps, &LinkKey::generate(rng), PeerLabel([1; 16]), tag, 0).unwrap()
    };
    let own_key = TagKey::from_bytes(ITEMS.tag_key.as_bytes());
    let peer_key = TagKey::generate(&mut rng);
    let (mut a, mut b) = (
        start(Role::Initiator, own_key, &mut rng),
        start(Role::Responder, peer_key, &mut rng),
    );
    // Глибина вибирає стан: скільки обмінів встигло пройти до чужих байтів.
    for _ in 0..depth % 12 {
        serve(&mut a, script, &mut rng);
        serve(&mut b, script, &mut rng);
        pass(&mut a, &mut b, &mut rng);
        pass(&mut b, &mut a, &mut rng);
    }

    let mut now_ms = 0u64;
    let mut next_transfer = 0u16;
    while let Some((&[op, low, high], tail)) = rest.split_first_chunk::<3>() {
        let len = usize::from(u16::from_le_bytes([low, high])).min(tail.len());
        let (part, tail) = tail.split_at(len);
        rest = tail;
        match op % 8 {
            0 => a.fuzz_feed_plain(part, &mut rng),
            1 => a.handle(Input::Link(part), &mut rng).unwrap(),
            2 => {
                now_ms += u64::from(op) * 10;
                a.handle(Input::Tick { now_ms }, &mut rng).unwrap();
            }
            3 => serve(&mut a, script, &mut rng),
            4 => {
                let room = if op & 8 == 0 { usize::from(op) } else { ROOM };
                while a.poll_transmit(room).is_some() && op & 16 == 0 {}
            }
            5 => {
                if op >= 200 {
                    a.handle(Input::LinkLost, &mut rng).unwrap();
                }
            }
            6 => {
                // Цілий bundle однією частиною: так доходить до прийому без підбору частин.
                let bytes = chosen(part.first().copied().unwrap_or(0));
                let plain = Message::Chunk(Chunk {
                    transfer_id: next_transfer,
                    seq: 0,
                    last: true,
                    copies: 1,
                    data: &bytes,
                })
                .encode();
                next_transfer = next_transfer.wrapping_add(1);
                if let Ok(plain) = plain {
                    a.fuzz_feed_plain(&plain, &mut rng);
                }
            }
            _ => {
                if let Some(plain) = crafted_chunk(part) {
                    a.fuzz_feed_plain(&plain, &mut rng);
                }
            }
        }
        assert!(a.fuzz_unwritten() <= MAX_UNWRITTEN + 65_536);
    }
    // Сесія завжди доходить до кінця: розрив і відповіді сховища її закривають.
    a.handle(Input::LinkLost, &mut rng).unwrap();
    serve(&mut a, script, &mut rng);
    assert!(a.is_closed());
});

// Лише щоб `rand_core` лишався явною залежністю цілі, як в інших цілях цього крейта.
const _: fn() = || {
    fn assert_rng<R: TryRng<Error = Infallible> + TryCryptoRng>() {}
    assert_rng::<TestRng>();
};
