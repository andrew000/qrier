//! Ворожий співрозмовник: кожен рядок таблиці квот і кожне порушення порядку передачі окремо.
//! Співрозмовник тут незалежний, на `snow`, тому надсилає те, чого чесна сесія не надіслала б.

mod common;

use common::{
    BLE, Established, FakeStore, Peer, ROOM, STREAM, Spec, TestRng, bundle, chunk_of, commands,
    drain_plain, events, expect_abort, framed, holds, local_with, reveal_message, revealed_contact,
    stranger, tagged_bundle, up_to_reveal, whole,
};
use qrier_bundle::{FrameLimits, HEADER_LEN, Kind, MAX_STREAM_LEN, SizeClass, split_frames};
use qrier_store::Accepted;
use qrier_sync::{
    AbortReason, CONTACT_TAG_BUNDLES, CONTACT_VARIANTS, Chunk, Command, DeclineReason, Event,
    Input, LinkCaps, MAX_PLAINTEXT, MAX_UNWRITTEN, MAX_VIOLATIONS, Message, Offer, OfferClass,
    Outcome, POW_CHECKS_HIGH, POW_CHECKS_LOW, Reply, STRANGER_TAG_BUNDLES, STRANGER_VARIANTS,
    Session,
};

fn k1(seed: u64) -> qrier_bundle::Bundle {
    bundle(Spec::new(seed, seed))
}

fn serve(session: &mut Session) -> FakeStore {
    let mut store = FakeStore::default();
    store.serve(session, &mut TestRng::new(b"serve"));
    store
}

fn decline(transfer_id: u16, reason: DeclineReason) -> Vec<u8> {
    Message::Decline {
        transfer_id,
        reason,
    }
    .encode()
    .unwrap()
}

fn malformed_after(seed: &[u8], messages: &[&[u8]]) {
    let (mut session, mut peer) = stranger(STREAM, seed, 0);
    for message in messages {
        peer.send(&mut session, message);
    }
    // Уже прийняте лишається: сесія закривається після відповіді сховища.
    serve(&mut session);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn chunk_before_the_exchange_is_malformed() {
    let item = whole(0, &k1(1));
    // Відразу після `Reveal` цієї сесії, але до `Reveal` співрозмовника.
    let Established {
        mut session,
        mut peer,
        ..
    } = up_to_reveal(STREAM, b"early", local_with(Vec::new(), Vec::new()), &[], 0);
    peer.send(&mut session, &item);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn part_without_a_started_transfer_is_malformed() {
    malformed_after(b"no start", &[&chunk_of(0, 1, false, &[1])]);
}

#[test]
fn second_start_over_an_unfinished_transfer_is_malformed() {
    let item = k1(1).to_bytes();
    malformed_after(
        b"second start",
        &[
            &chunk_of(0, 0, false, &item[..200]),
            &chunk_of(1, 0, false, &item[..200]),
        ],
    );
}

#[test]
fn transfer_numbers_must_grow_by_one() {
    malformed_after(b"first number", &[&whole(1, &k1(1))]);
    malformed_after(b"skip number", &[&whole(0, &k1(1)), &whole(2, &k1(2))]);
    malformed_after(b"same number", &[&whole(0, &k1(1)), &whole(0, &k1(2))]);
}

#[test]
fn duplicate_part_is_malformed() {
    let item = k1(1).to_bytes();
    malformed_after(
        b"duplicate part",
        &[
            &chunk_of(0, 0, false, &item[..200]),
            &chunk_of(0, 1, false, &item[200..300]),
            &chunk_of(0, 1, false, &item[200..300]),
        ],
    );
}

#[test]
fn part_of_another_transfer_is_malformed() {
    let item = k1(1).to_bytes();
    malformed_after(
        b"other transfer",
        &[
            &chunk_of(0, 0, false, &item[..200]),
            &chunk_of(1, 1, false, &item[200..300]),
        ],
    );
}

#[test]
fn first_part_shorter_than_the_header_is_malformed() {
    let item = k1(1).to_bytes();
    malformed_after(
        b"short first",
        &[&chunk_of(0, 0, false, &item[..HEADER_LEN - 1])],
    );
}

#[test]
fn sum_of_parts_must_equal_the_class() {
    let item = k1(1).to_bytes();
    malformed_after(
        b"too long",
        &[
            &chunk_of(0, 0, false, &item[..200]),
            &chunk_of(0, 1, true, &vec![0u8; 1_024 - 200 + 1]),
        ],
    );
    malformed_after(
        b"too short",
        &[
            &chunk_of(0, 0, false, &item[..200]),
            &chunk_of(0, 1, true, &vec![0u8; 1_024 - 200 - 1]),
        ],
    );
    malformed_after(
        b"no last",
        &[
            &chunk_of(0, 0, false, &item[..200]),
            &chunk_of(0, 1, false, &vec![0u8; 1_024 - 200]),
        ],
    );
}

#[test]
fn nothing_but_receipts_may_follow_done() {
    malformed_after(b"chunk done", &[&[0x50], &whole(0, &k1(1))]);
    malformed_after(b"done done", &[&[0x50], &[0x50]]);
    let mut acks = vec![0x20, 1];
    acks.extend_from_slice(&common::proof(1).to_bytes());
    malformed_after(b"acks done", &[&[0x50], &acks]);
    let item = k1(1).to_bytes();
    malformed_after(
        b"done mid transfer",
        &[&chunk_of(0, 0, false, &item[..200]), &[0x50]],
    );

    // А квитанція дозволена.
    let (mut session, mut peer) = stranger(STREAM, b"decline done", 0);
    peer.send(&mut session, &[0x50]);
    // Передач ще не було, тому вона неправильна, але лише за номером, а не за станом.
    peer.send(&mut session, &decline(0, DeclineReason::Known));
    serve(&mut session);
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

/// Відмовлена передача може обірватися будь-де, і це не порушення.
#[test]
fn declined_transfer_may_stop_anywhere() {
    let (mut session, mut peer) = stranger(STREAM, b"declined stop", 0);
    let item = k1(1).to_bytes();
    peer.send(&mut session, &chunk_of(0, 0, false, &item[..200]));
    let mut store = FakeStore {
        refusal: Some(DeclineReason::Known),
        ..FakeStore::default()
    };
    store.serve(&mut session, &mut TestRng::new(b"serve"));
    assert!(
        drain_plain(&mut session, &mut peer).contains(&decline(0, DeclineReason::Known)),
        "відмова має йти одразу"
    );
    // Частина була вже в дорозі.
    peer.send(&mut session, &chunk_of(0, 1, false, &item[200..300]));
    peer.send(&mut session, &whole(1, &k1(2)));
    assert_eq!(session.violations(), 0);
    assert!(
        !events(&mut session)
            .iter()
            .any(|event| matches!(event, Event::Closed(_)))
    );
    // Наступну передачу прийнято, а не лише не помічено.
    assert!(
        commands(&mut session)
            .iter()
            .any(|command| matches!(command, Command::Admit { transfer_id: 1, .. }))
    );
}

/// Межа peer, яку сховище побачило вже під час запису, теж порушення.
#[test]
fn store_quota_at_the_write_is_a_violation() {
    let (mut session, mut peer) = stranger(STREAM, b"quota write", 0);
    let mut store = FakeStore {
        accepted: Some(Accepted::PeerQuota),
        ..FakeStore::default()
    };
    peer.send(&mut session, &whole(0, &k1(1)));
    peer.send(&mut session, &[0x50]);
    store.serve(&mut session, &mut TestRng::new(b"serve"));
    assert_eq!(session.violations(), 1);
    assert!(drain_plain(&mut session, &mut peer).contains(&decline(0, DeclineReason::PeerQuota)));
}

/// Місце скінчилося вже під час запису. Співрозмовник цього не міг знати, тому порушення немає.
#[test]
fn store_without_room_at_the_write_is_not_a_violation() {
    let (mut session, mut peer) = stranger(STREAM, b"room write", 0);
    let mut store = FakeStore {
        accepted: Some(Accepted::NoRoom),
        ..FakeStore::default()
    };
    peer.send(&mut session, &whole(0, &k1(1)));
    peer.send(&mut session, &[0x50]);
    store.serve(&mut session, &mut TestRng::new(b"serve"));
    assert_eq!(session.violations(), 0);
    assert!(drain_plain(&mut session, &mut peer).contains(&decline(0, DeclineReason::NoRoom)));
}

/// Сховище відхилило сам bundle: відмова «неправильний», а не квитанція.
#[test]
fn bundle_refused_by_the_store_is_declined_as_invalid() {
    for refusal in [Accepted::TooOld, Accepted::Invalid] {
        let (mut session, mut peer) = stranger(STREAM, b"refused write", 0);
        let mut store = FakeStore {
            accepted: Some(refusal),
            ..FakeStore::default()
        };
        peer.send(&mut session, &whole(0, &k1(1)));
        peer.send(&mut session, &[0x50]);
        store.serve(&mut session, &mut TestRng::new(b"serve"));
        let sent = drain_plain(&mut session, &mut peer);
        assert!(sent.contains(&decline(0, DeclineReason::Invalid)));
        assert!(sent.iter().all(|plain| plain[0] != 0x41), "квитанції немає");
    }
}

/// Bundle з `copies = 0` кур'єр передає лише за збігом фільтра. Тег не наш, отже збіг хибний: bundle
/// не йде до сховища взагалі, а кур'єр отримує квитанцію, бо копій не витрачав (ADR-0063). Той самий
/// bundle з однією копією є ретрансляцією і пишеться як чужий.
#[test]
fn false_match_is_acknowledged_and_not_stored() {
    for (copies, stored) in [(0u8, false), (1, true)] {
        let (mut session, mut peer) = stranger(STREAM, b"false match", 0);
        let item = k1(1).to_bytes();
        let chunk = Message::Chunk(Chunk {
            transfer_id: 0,
            seq: 0,
            last: true,
            copies,
            data: &item,
        })
        .encode()
        .unwrap();
        peer.send(&mut session, &chunk);
        peer.send(&mut session, &[0x50]);
        let store = serve(&mut session);
        let writes = store
            .seen
            .iter()
            .filter(|command| matches!(command, Command::AcceptBatch { .. }))
            .count();
        assert_eq!(writes, usize::from(stored), "copies {copies}");
        assert!(drain_plain(&mut session, &mut peer).contains(&received(&[0])));
        assert!(
            events(&mut session)
                .iter()
                .all(|event| !matches!(event, Event::Mine { .. }))
        );
        assert_eq!(session.violations(), 0);
    }
}

/// Відповідь без відповідної передачі нічого не змінює: її може дати лише власний виконавець.
#[test]
fn answers_for_an_unknown_transfer_change_nothing() {
    let (mut session, mut peer) = stranger(STREAM, b"unknown answer", 0);
    drain_plain(&mut session, &mut peer);
    commands(&mut session);
    let replies = [
        Reply::Delivered { transfer_id: 9 },
        Reply::NotMine { transfer_id: 9 },
        Reply::Pow {
            transfer_id: 9,
            valid: true,
        },
    ];
    for reply in replies {
        peer.reply(&mut session, reply);
        assert!(drain_plain(&mut session, &mut peer).is_empty());
        assert!(commands(&mut session).is_empty());
        assert!(events(&mut session).is_empty());
        assert_eq!(session.violations(), 0);
    }
}

/// Кілька повідомлень в одному читанні: те, що йде за закриттям, уже не обробляється.
#[test]
fn messages_after_the_closing_one_in_the_same_read_are_ignored() {
    let (mut session, mut peer) = stranger(STREAM, b"same read", 0);
    let mut wire = Vec::new();
    let late = whole(0, &k1(1));
    for plain in [&[0x51u8, 0][..], &late[..]] {
        let mut sealed = vec![0u8; plain.len() + 16];
        let written = peer.transport.write_message(plain, &mut sealed).unwrap();
        wire.extend_from_slice(&common::framed(&sealed[..written]));
    }
    session.handle(Input::Link(&wire), &mut peer.rng).unwrap();
    assert!(session.is_closed());
    assert!(
        events(&mut session)
            .iter()
            .any(|event| matches!(event, Event::Closed(Outcome::PeerAborted(_))))
    );
    assert!(commands(&mut session).is_empty());
}

/// Опубліковані межі окремо від коду: решта тестів бере їх зі сталих, тому помилка в самій сталій
/// там непомітна (`docs/plan-sync.md` §13, ADR-0044, ADR-0045).
#[test]
fn published_limits_are_what_the_documents_say() {
    let limits: [(&str, u64, u64); 17] = [
        ("докази чужого", u64::from(qrier_sync::STRANGER_PROOFS), 256),
        (
            "докази контакту",
            u64::from(qrier_sync::CONTACT_PROOFS),
            4_096,
        ),
        (
            "без дії чужий",
            u64::from(qrier_sync::STRANGER_IDLE_PROOFS),
            64,
        ),
        (
            "без дії контакт",
            u64::from(qrier_sync::CONTACT_IDLE_PROOFS),
            1_024,
        ),
        ("варіанти чужого", u64::from(STRANGER_VARIANTS), 2),
        ("варіанти контакту", u64::from(CONTACT_VARIANTS), 8),
        ("тег чужого", u64::from(STRANGER_TAG_BUNDLES), 50),
        ("тег контакту", u64::from(CONTACT_TAG_BUNDLES), 500),
        ("перші повідомлення", u64::from(qrier_sync::INITIATIONS), 8),
        ("доказ роботи Low", u64::from(POW_CHECKS_LOW), 8),
        ("доказ роботи High", u64::from(POW_CHECKS_HIGH), 64),
        ("порушення", u64::from(MAX_VIOLATIONS), 8),
        ("пакет bundle", qrier_sync::BATCH_BUNDLES as u64, 16),
        ("пакет мс", qrier_sync::BATCH_MS, 250),
        ("незаписане", MAX_UNWRITTEN as u64, 4 * 1024 * 1024),
        ("контакт", u64::from(qrier_sync::LOW_CONTACT_BYTES), 62_500),
        (
            "великий bundle",
            u64::from(qrier_sync::LARGE_BUNDLE),
            65_536,
        ),
    ];
    for (name, value, published) in limits {
        assert_eq!(value, published, "{name}");
    }
}

#[test]
fn duplicate_bundle_in_a_second_transfer_is_declined_as_known() {
    let (mut session, mut peer) = stranger(STREAM, b"same bundle", 0);
    let item = k1(1);
    peer.send(&mut session, &whole(0, &item));
    let mut store = FakeStore {
        accepted: Some(Accepted::Duplicate),
        ..FakeStore::default()
    };
    store.serve(&mut session, &mut TestRng::new(b"serve"));
    peer.send(&mut session, &[0x50]);
    store.serve(&mut session, &mut TestRng::new(b"serve"));
    assert!(drain_plain(&mut session, &mut peer).contains(&decline(0, DeclineReason::Known)));
    assert_eq!(session.violations(), 0);
}

#[test]
fn damaged_bundle_is_refused_with_a_violation() {
    let (mut session, mut peer) = stranger(STREAM, b"damaged", 0);
    let mut bytes = k1(1).to_bytes();
    bytes[500] ^= 1;
    peer.send(&mut session, &chunk_of(0, 0, true, &bytes));
    serve(&mut session);
    assert_eq!(session.violations(), 1);
    assert!(drain_plain(&mut session, &mut peer).contains(&decline(0, DeclineReason::Invalid)));
}

#[test]
fn variants_of_one_commit_stop_at_the_limit_with_a_violation() {
    let (mut session, mut peer) = stranger(STREAM, b"variants", 0);
    for index in 0..STRANGER_VARIANTS {
        peer.send(
            &mut session,
            &whole(index as u16, &bundle(Spec::new(100 + u64::from(index), 7))),
        );
    }
    let store = serve(&mut session);
    assert_eq!(session.violations(), 0);
    assert_eq!(
        store.count(|command| matches!(command, Command::Admit { .. })),
        STRANGER_VARIANTS as usize
    );
    peer.send(
        &mut session,
        &whole(STRANGER_VARIANTS as u16, &bundle(Spec::new(200, 7))),
    );
    assert_eq!(session.violations(), 1);
    // Запиту до сховища вже немає.
    assert!(commands(&mut session).is_empty());
    assert!(
        drain_plain(&mut session, &mut peer)
            .contains(&decline(STRANGER_VARIANTS as u16, DeclineReason::RateLimit))
    );
}

#[test]
fn contact_has_a_larger_limit_of_variants() {
    let (mut session, mut peer, _) = revealed_contact(STREAM, b"contact variants", Vec::new());
    for index in 0..CONTACT_VARIANTS {
        peer.send(
            &mut session,
            &whole(index as u16, &bundle(Spec::new(100 + u64::from(index), 7))),
        );
    }
    serve(&mut session);
    assert_eq!(session.violations(), 0);
    peer.send(
        &mut session,
        &whole(CONTACT_VARIANTS as u16, &bundle(Spec::new(300, 7))),
    );
    assert_eq!(session.violations(), 1);
}

#[test]
fn bundles_of_one_tag_stop_at_the_limit_for_each_kind_of_peer() {
    let (mut session, mut peer) = stranger(STREAM, b"tags stranger", 0);
    let mut store = FakeStore::default();
    let mut rng = TestRng::new(b"serve");
    for index in 0..STRANGER_TAG_BUNDLES {
        let seed = u64::from(index) + 1;
        peer.send(
            &mut session,
            &whole(
                index as u16,
                &tagged_bundle(seed, seed, [9; 16], SizeClass::K1),
            ),
        );
        store.serve(&mut session, &mut rng);
    }
    assert_eq!(session.violations(), 0);
    peer.send(
        &mut session,
        &whole(
            STRANGER_TAG_BUNDLES as u16,
            &tagged_bundle(9_000, 9_000, [9; 16], SizeClass::K1),
        ),
    );
    assert_eq!(session.violations(), 1);

    let (mut session, mut peer, _) = revealed_contact(STREAM, b"tags contact", Vec::new());
    let mut store = FakeStore::default();
    for index in 0..CONTACT_TAG_BUNDLES {
        let seed = u64::from(index) + 1;
        peer.send(
            &mut session,
            &whole(
                index as u16,
                &tagged_bundle(seed, seed, [9; 16], SizeClass::K1),
            ),
        );
        store.serve(&mut session, &mut rng);
    }
    assert_eq!(session.violations(), 0);
    peer.send(
        &mut session,
        &whole(
            CONTACT_TAG_BUNDLES as u16,
            &tagged_bundle(9_000, 9_000, [9; 16], SizeClass::K1),
        ),
    );
    assert_eq!(session.violations(), 1);
}

#[test]
fn eight_violations_ban_the_peer() {
    let (mut session, mut peer) = stranger(STREAM, b"ban", 0);
    for index in 0..u64::from(STRANGER_VARIANTS + MAX_VIOLATIONS) {
        peer.send(
            &mut session,
            &whole(index as u16, &bundle(Spec::new(500 + index, 7))),
        );
        serve(&mut session);
    }
    let list = events(&mut session);
    assert!(list.contains(&Event::PeerBanned));
    assert!(list.contains(&Event::Closed(Outcome::Violations)));
    assert_eq!(session.violations(), MAX_VIOLATIONS);
}

#[test]
fn peer_quota_refusal_counts_as_a_violation_but_known_does_not() {
    for (reason, expected) in [(DeclineReason::PeerQuota, 1), (DeclineReason::Known, 0)] {
        let (mut session, mut peer) = stranger(STREAM, b"refusal", 0);
        peer.send(&mut session, &whole(0, &k1(1)));
        let mut store = FakeStore {
            refusal: Some(reason),
            ..FakeStore::default()
        };
        store.serve(&mut session, &mut TestRng::new(b"serve"));
        assert_eq!(session.violations(), expected, "{reason:?}");
        // Bundle не йде до сховища.
        peer.send(&mut session, &[0x50]);
        store.serve(&mut session, &mut TestRng::new(b"serve"));
        assert_eq!(
            store.count(|command| matches!(command, Command::AcceptBatch { .. })),
            0
        );
    }
}

#[test]
fn proof_of_work_checks_stop_at_the_limit_for_each_link() {
    for (caps, limit, seed) in [
        (common::STREAM_LOW, POW_CHECKS_LOW, b"pow low" as &[u8]),
        (STREAM, POW_CHECKS_HIGH, b"pow high" as &[u8]),
    ] {
        let (mut session, mut peer) = stranger(caps, seed, 0);
        let mut store = FakeStore {
            pow_valid: true,
            ..FakeStore::default()
        };
        let mut rng = TestRng::new(b"serve");
        for index in 0..=limit {
            let item = common::store_common::bundle_of_kind(
                Spec::new(u64::from(index) + 1, u64::from(index) + 1),
                Kind::Channel,
            );
            peer.send(&mut session, &whole(index as u16, &item));
            store.serve(&mut session, &mut rng);
        }
        assert_eq!(
            store.count(|command| matches!(command, Command::VerifyPow { .. })),
            limit as usize
        );
        assert!(
            drain_plain(&mut session, &mut peer)
                .contains(&decline(limit as u16, DeclineReason::RateLimit))
        );
        // Перевищення лише відмовляє: дорогої роботи вже немає.
        assert_eq!(session.violations(), 0);
    }
}

/// Частини чесні, а перших повідомлень забагато: KEM дорогий, тому понад ліміт вони не йдуть до
/// розшифрування. Прийшли вони за збігом фільтра, тож це не копії, і B не зберігає жодного (ADR-0063).
#[test]
fn initiations_stop_going_to_mine_at_the_limit() {
    let (mut a, mut b) = (common::node("init a"), common::node("init b"));
    let epoch = qrier_crypto::Epoch::from_unix(common::NOW);
    let tag = *b.keys.tag_key.first_contact_tag(epoch).as_bytes();
    for seed in 1..=u64::from(qrier_sync::INITIATIONS) + 2 {
        common::hold(&mut a, &tagged_bundle(seed, seed, tag, SizeClass::K1), 3, 8);
    }
    let mut meeting = common::Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    let mine = meeting
        .events_b
        .iter()
        .filter(|event| matches!(event, Event::Mine { .. }))
        .count();
    assert_eq!(mine, qrier_sync::INITIATIONS as usize);
    // Ті, що дійшли до розшифрування, не розшифрувалися; решта дістала відмову за лімітом.
    assert_eq!(b.store.summary().unwrap().count, 0);
    for seed in 1..=u64::from(qrier_sync::INITIATIONS) + 2 {
        assert!(holds(&a, &tagged_bundle(seed, seed, tag, SizeClass::K1)));
    }
}

// Квитанції: відправник приймає лише правду про свої передачі.

/// Сесія, що вже почала передавати bundle частинами.
fn sending(seed: &[u8]) -> (Session, Peer, qrier_bundle::Bundle) {
    let (mut session, mut peer) = stranger(common::STREAM_LOW, seed, 0);
    let mut spec = Spec::new(1, 1);
    spec.class = SizeClass::K16;
    let item = bundle(spec);
    peer.reply(&mut session, Reply::Proofs(Vec::new()));
    peer.reply(
        &mut session,
        Reply::Tags(vec![Offer {
            rid: 1,
            class: OfferClass::Match,
            priority: 3,
            size: 16_384,
            give: 1,
            keep: Some(3),
            order: 0,
        }]),
    );
    assert!(session.poll_transmit(ROOM).is_none());
    commands(&mut session);
    peer.reply(&mut session, Reply::Bundle(Some(Box::new(item.clone()))));
    (session, peer, item)
}

fn received(ids: &[u16]) -> Vec<u8> {
    let bytes: Vec<u8> = ids.iter().flat_map(|id| id.to_le_bytes()).collect();
    Message::Received { transfers: &bytes }.encode().unwrap()
}

#[test]
fn receipt_for_a_transfer_that_never_started_is_malformed() {
    let (mut session, mut peer) = stranger(STREAM, b"unknown receipt", 0);
    peer.send(&mut session, &received(&[0]));
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn receipt_before_the_last_part_is_malformed() {
    let (mut session, mut peer, _) = sending(b"early receipt");
    let first = peer.receive(&mut session);
    assert_eq!(first[0], 0x40);
    peer.send(&mut session, &received(&[0]));
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

/// Кінець передачі без квитанції не змінює копій, а чужа квитанція не змінює їх удруге.
#[test]
fn copies_change_only_on_a_receipt_and_only_once() {
    let (mut session, mut peer, item) = sending(b"copies receipt");
    let parts = drain_plain(&mut session, &mut peer);
    assert_eq!(parts.iter().filter(|plain| plain[0] == 0x40).count(), 5);
    assert!(commands(&mut session).is_empty());
    peer.send(&mut session, &received(&[0]));
    let list = commands(&mut session);
    assert_eq!(
        list,
        [Command::SetCopiesBatch {
            items: vec![(*item.id(), 3)],
            to: None,
        }]
    );
    peer.reply(&mut session, Reply::CopiesSet);
    assert_eq!(session.violations(), 0);
    peer.send(&mut session, &received(&[0]));
    assert_eq!(session.violations(), 1);
    assert!(commands(&mut session).is_empty());
}

/// Восьме порушення посеред квитанції закриває сесію: решта списку вже не змінює копій.
#[test]
fn ban_in_the_middle_of_a_receipt_stops_the_list() {
    let (mut session, mut peer) = stranger(STREAM, b"ban in receipt", 0);
    peer.reply(&mut session, Reply::Proofs(Vec::new()));
    let offer = |rid| Offer {
        rid,
        class: OfferClass::Match,
        priority: 3,
        size: 1_024,
        give: 1,
        keep: Some(3),
        order: 0,
    };
    peer.reply(&mut session, Reply::Tags(vec![offer(1), offer(2)]));
    for item in [k1(1), k1(2)] {
        assert!(session.poll_transmit(ROOM).is_none());
        commands(&mut session);
        peer.reply(&mut session, Reply::Bundle(Some(Box::new(item))));
        drain_plain(&mut session, &mut peer);
    }
    peer.send(&mut session, &received(&[0]));
    assert_eq!(commands(&mut session).len(), 1);
    peer.reply(&mut session, Reply::CopiesSet);
    for _ in 1..MAX_VIOLATIONS {
        peer.send(&mut session, &received(&[0]));
    }
    assert_eq!(session.violations(), MAX_VIOLATIONS - 1);
    peer.send(&mut session, &received(&[0, 1]));
    assert_eq!(session.violations(), MAX_VIOLATIONS);
    assert!(events(&mut session).contains(&Event::PeerBanned));
    assert!(
        !commands(&mut session)
            .iter()
            .any(|command| matches!(command, Command::SetCopiesBatch { .. }))
    );
}

/// Номер передачі має 16 бітів. Після 65 536 передач за зустріч решта черги скасовується, а напрямок
/// завершується: повторений номер прив'язав би квитанцію до чужого bundle.
#[test]
fn transfer_numbers_run_out_after_65536_transfers() {
    const NUMBERS: i64 = 1 << 16;
    let (mut session, mut peer) = stranger(STREAM, b"numbers run out", 0);
    peer.reply(&mut session, Reply::Proofs(Vec::new()));
    let offer = |rid| Offer {
        rid,
        class: OfferClass::Match,
        priority: 3,
        size: 1_024,
        give: 1,
        keep: Some(3),
        order: 0,
    };
    let item = k1(1);
    peer.reply(&mut session, Reply::Tags(vec![offer(0)]));
    for rid in 0..NUMBERS {
        assert!(session.poll_transmit(ROOM).is_none());
        let mut list = commands(&mut session);
        list.retain(|command| matches!(command, Command::ReadBundle { .. }));
        assert_eq!(list, [Command::ReadBundle { rid }]);
        // Наступна пропозиція вже в черзі: інакше напрямок завершився б раніше за номери.
        peer.reply(&mut session, Reply::Tags(vec![offer(rid + 1)]));
        peer.reply(&mut session, Reply::Bundle(Some(Box::new(item.clone()))));
        let plain = peer.receive(&mut session);
        let Ok(Message::Chunk(chunk)) = Message::decode(&plain) else {
            panic!("не частина на передачі {rid}");
        };
        assert_eq!(i64::from(chunk.transfer_id), rid);
        assert!(chunk.last);
    }

    // Остання пропозиція лишилася в черзі, але читання вже немає, а напрямок закінчено.
    let rest = drain_plain(&mut session, &mut peer);
    assert_eq!(rest, [Message::Done.encode().unwrap()]);
    assert!(commands(&mut session).is_empty());

    // Останній номер чинний, а квитанція за ним змінює копії.
    peer.send(&mut session, &received(&[u16::MAX]));
    assert_eq!(session.violations(), 0);
    assert_eq!(
        commands(&mut session),
        [Command::SetCopiesBatch {
            items: vec![(*item.id(), 3)],
            to: None,
        }]
    );
}

#[test]
fn decline_stops_the_transfer_and_second_decline_is_a_violation() {
    let (mut session, mut peer, item) = sending(b"stop on decline");
    let first = peer.receive(&mut session);
    assert_eq!(first[0], 0x40);
    peer.send(&mut session, &decline(0, DeclineReason::Known));
    // Більше частин немає.
    let rest = drain_plain(&mut session, &mut peer);
    assert!(rest.iter().all(|plain| plain[0] != 0x40));
    assert!(commands(&mut session).is_empty());
    // Копії не змінено, а квитанція вже нічого не дає.
    peer.send(&mut session, &decline(0, DeclineReason::Known));
    assert_eq!(session.violations(), 1);
    peer.send(&mut session, &received(&[0]));
    assert_eq!(session.violations(), 2);
    assert!(commands(&mut session).is_empty());
    // Відмова на передачу 16 KiB лічиться окремо від квитанції: це не обрив.
    let stats = *session.stats();
    assert_eq!(
        (stats.k16_started, stats.k16_received, stats.k16_declined),
        (1, 0, 1)
    );
    let _ = item;
}

#[test]
fn decline_for_a_transfer_that_never_started_is_malformed() {
    let (mut session, mut peer, _) = sending(b"future decline");
    peer.send(&mut session, &decline(1, DeclineReason::Known));
    expect_abort(&mut session, &mut peer, AbortReason::Malformed);
}

#[test]
fn no_room_stops_relay_but_not_the_transfer_of_matches() {
    let (mut session, mut peer) = stranger(STREAM, b"no room", 0);
    peer.reply(&mut session, Reply::Proofs(Vec::new()));
    let offer = |rid, class| Offer {
        rid,
        class,
        priority: 3,
        size: 1_024,
        give: 1,
        keep: None,
        order: 0,
    };
    peer.reply(&mut session, Reply::Tags(vec![offer(1, OfferClass::Match)]));
    peer.reply(
        &mut session,
        Reply::RelayOffer(vec![offer(2, OfferClass::Rest), offer(3, OfferClass::Rest)]),
    );
    assert!(session.poll_transmit(ROOM).is_none());
    commands(&mut session);
    peer.reply(&mut session, Reply::Bundle(Some(Box::new(k1(1)))));
    assert_eq!(peer.receive(&mut session)[0], 0x40);
    peer.send(&mut session, &decline(0, DeclineReason::NoRoom));
    // Ретрансляцію скасовано: нової команди читання немає, лише кінець.
    drain_plain(&mut session, &mut peer);
    assert!(commands(&mut session).is_empty());
}

// Межі.

/// Найбільше повідомлення Noise проходить, а байт понад нього не може навіть бути закодований.
#[test]
fn longest_noise_message_is_the_limit() {
    // 65 519 байтів відкритого тексту дають 65 535 байтів Noise.
    let (mut session, mut peer) = stranger(STREAM, b"longest", 0);
    let mut spec = Spec::new(1, 1);
    spec.class = SizeClass::K64;
    let item = bundle(spec).to_bytes();
    let longest = chunk_of(0, 0, false, &item[..MAX_PLAINTEXT - 8]);
    assert_eq!(longest.len(), MAX_PLAINTEXT);
    peer.send(&mut session, &longest);
    assert!(!session.is_closed());
    assert_eq!(session.violations(), 0);

    // Закодувати на байт більше неможливо.
    let too_long = Message::Chunk(Chunk {
        transfer_id: 0,
        seq: 0,
        last: false,
        copies: 1,
        data: &item[..MAX_PLAINTEXT - 7],
    });
    assert!(too_long.encode().is_err());
    let mut raw = longest.clone();
    raw.push(0);
    assert!(Message::decode(&raw).is_err());
}

/// Дві справжні сесії на кадрах після rekey: лінк уже шифрує, а обмін ще не почався.
fn after_rekey(a: &mut common::Node, b: &mut common::Node) -> common::Meeting {
    let mut meeting = common::Meeting::new(a, b, BLE);
    while meeting.b.stats().hello == 0 {
        meeting.steps.step();
        meeting.serve(a, b);
        if let Some(bytes) = meeting.a.poll_transmit(ROOM) {
            meeting
                .b
                .handle(Input::Link(&bytes), &mut meeting.rng)
                .unwrap();
        }
        if let Some(bytes) = meeting.b.poll_transmit(ROOM) {
            meeting
                .a
                .handle(Input::Link(&bytes), &mut meeting.rng)
                .unwrap();
        }
    }
    meeting
}

/// 65 536-й байт у повідомленні Noise: довжина на потоці його не вміщує, а кадри можуть зібрати.
/// Сесія лічить це як підробку, а лінк лишається придатним: зустріч завершується як зазвичай.
#[test]
fn noise_message_of_65536_bytes_is_refused_without_harm() {
    assert_eq!(MAX_STREAM_LEN, 65_536);
    let (mut a, mut b) = (common::node("over a"), common::node("over b"));
    let mut meeting = after_rekey(&mut a, &mut b);
    let oversized = vec![7u8; 65_536];
    for frame in split_frames(&oversized, 40_000, 509).unwrap() {
        meeting
            .b
            .handle(Input::Link(&frame), &mut meeting.rng)
            .unwrap();
    }
    assert_eq!(meeting.b.violations(), 1);
    assert!(!meeting.b.is_closed());
    meeting.run(&mut a, &mut b);
    assert_eq!(common::outcome(&meeting.events_b), Some(Outcome::Completed));
    assert_eq!(meeting.b.violations(), 1);

    // На потоці 65 536 не вміщується в префікс: найбільше значення 0xffff.
    assert_eq!(framed(&vec![0u8; 65_535])[..2], [0xff, 0xff]);
}

/// Найдрібніші частини: останній байт класу 64 KiB приходить останньою можливою частиною.
#[test]
fn last_byte_of_the_largest_class_in_the_smallest_parts() {
    let (mut session, mut peer) = stranger(STREAM, b"small parts", 0);
    let mut spec = Spec::new(1, 1);
    spec.class = SizeClass::K64;
    let item = bundle(spec);
    let bytes = item.to_bytes();
    peer.send(&mut session, &chunk_of(0, 0, false, &bytes[..HEADER_LEN]));
    for (index, byte) in bytes[HEADER_LEN..65_535].iter().enumerate() {
        let seq = u16::try_from(index + 1).unwrap();
        peer.send(&mut session, &chunk_of(0, seq, false, &[*byte]));
    }
    assert_eq!(session.violations(), 0);
    let seq = u16::try_from(65_535 - HEADER_LEN + 1).unwrap();
    peer.send(&mut session, &chunk_of(0, seq, true, &bytes[65_535..]));
    // Bundle зібрано і він проходить перевірку: `Admit`, далі пакет за `Done`.
    let mut store = FakeStore::default();
    store.serve(&mut session, &mut TestRng::new(b"serve"));
    peer.send(&mut session, &[0x50]);
    store.serve(&mut session, &mut TestRng::new(b"serve"));
    let batch = store.seen.iter().find_map(|command| match command {
        Command::AcceptBatch { items, .. } => Some(items),
        _ => None,
    });
    assert_eq!(batch.unwrap()[0].bundle.id(), item.id());
    assert_eq!(session.violations(), 0);
}

// Слоти потоків: одного лінка не можна зайняти незавершеними кадрами.

#[test]
fn stream_slots_overflow_counts_each_frame_up_to_the_ban() {
    let (mut a, mut b) = (common::node("slots a"), common::node("slots b"));
    let mut meeting = after_rekey(&mut a, &mut b);
    let before = meeting.b.violations();
    let message = vec![1u8; 2_000];
    // Відповідач щойно змінив ключі, а ініціатор ще не прочитав `PqResp`, тому обидва слоти вільні.
    for stream in 100..102u16 {
        let frames = split_frames(&message, stream, 509).unwrap();
        meeting
            .b
            .handle(Input::Link(&frames[0]), &mut meeting.rng)
            .unwrap();
    }
    assert_eq!(meeting.b.violations(), before);
    for (count, stream) in (1..=MAX_VIOLATIONS).zip(200u16..) {
        let frames = split_frames(&message, stream, 509).unwrap();
        meeting
            .b
            .handle(Input::Link(&frames[0]), &mut meeting.rng)
            .unwrap();
        assert_eq!(meeting.b.violations(), before + count);
    }
    let list = events(&mut meeting.b);
    assert!(list.contains(&Event::PeerBanned));
    assert!(list.contains(&Event::Closed(Outcome::Violations)));
    let _ = FrameLimits::DEFAULT_RECENT_STREAMS;
}

/// Сховище не відповідає, а співрозмовник шле далі: пам'ять обмежено, нові передачі дістають відмову.
#[test]
fn unwritten_bundles_are_bounded_when_the_store_is_slow() {
    let (mut session, mut peer) = stranger(STREAM, b"slow store", 0);
    let mut spec = Spec::new(1, 1);
    spec.class = SizeClass::K64;
    let count = MAX_UNWRITTEN / 65_536;
    let mut id = 0u16;
    for index in 0..count {
        let mut spec = spec;
        spec.seed = index as u64 + 1;
        spec.secret = index as u64 + 1;
        let bytes = bundle(spec).to_bytes();
        peer.send(&mut session, &chunk_of(id, 0, false, &bytes[..65_000]));
        peer.send(&mut session, &chunk_of(id, 1, true, &bytes[65_000..]));
        id += 1;
    }
    assert_eq!(session.violations(), 0);
    let bytes = {
        let mut spec = spec;
        spec.seed = 9_999;
        spec.secret = 9_999;
        bundle(spec).to_bytes()
    };
    peer.send(&mut session, &chunk_of(id, 0, false, &bytes[..65_000]));
    let plain = drain_plain(&mut session, &mut peer);
    assert!(plain.contains(&decline(id, DeclineReason::NoRoom)));
    // Жодна відмова через повільне сховище не є провиною співрозмовника.
    assert_eq!(session.violations(), 0);
    let admits = commands(&mut session)
        .iter()
        .filter(|command| matches!(command, Command::Admit { .. }))
        .count();
    assert_eq!(admits, count);
}

/// Розмір для квоти враховує те, що ще не записано: інакше квоту можна перевищити одним пакетом.
#[test]
fn room_check_counts_bundles_not_yet_written() {
    let (mut session, mut peer) = stranger(STREAM, b"room", 0);
    peer.send(&mut session, &whole(0, &k1(1)));
    peer.send(&mut session, &whole(1, &k1(2)));
    let list = commands(&mut session);
    let sizes: Vec<u32> = list
        .iter()
        .filter_map(|command| match command {
            Command::Admit { size, .. } => Some(*size),
            _ => None,
        })
        .collect();
    assert_eq!(sizes, [1_024, 2_048]);
}

/// Неочікуваний тип у кожному стані до обміну.
#[test]
fn transfer_messages_are_malformed_before_the_exchange() {
    let messages: [Vec<u8>; 4] = [
        whole(0, &k1(1)),
        received(&[0]),
        decline(0, DeclineReason::Known),
        vec![0x50],
    ];
    for (index, message) in messages.iter().enumerate() {
        let vector = common::vector();
        let seed = [index as u8; 4];
        let (mut session, mut peer) = common::meet_responder(&vector, &seed);
        commands(&mut session);
        // Стан Rekey: перше повідомлення мало б бути `PqInit`.
        peer.send(&mut session, message);
        expect_abort(&mut session, &mut peer, AbortReason::Malformed);
    }
    let _ = reveal_message;
}

/// Bundle підтвердження мають власну межу: понад неї відмова без порушення, бо чесний кур'єр лише
/// ретранслює їх і докази `Acks` цієї межі не витрачають.
#[test]
fn ack_bundles_stop_at_their_limit_without_a_violation() {
    let (mut session, mut peer) = stranger(STREAM, b"ack quota", 0);
    let mut store = FakeStore::default();
    let mut rng = TestRng::new(b"serve");
    // Докази не витрачають цієї межі.
    let mut acks = vec![0x20, 255];
    for index in 0..255 {
        acks.extend_from_slice(&common::proof(50_000 + index).to_bytes());
    }
    peer.send(&mut session, &acks);
    store.serve(&mut session, &mut rng);
    let before = session.violations();
    for index in 0..u64::from(qrier_sync::STRANGER_PROOFS) {
        let item = common::store_common::ack_bundle(index + 1, common::NOW);
        peer.send(&mut session, &whole(index as u16, &item));
        store.serve(&mut session, &mut rng);
    }
    assert_eq!(session.violations(), before);
    let admits = store.count(|command| matches!(command, Command::Admit { .. }));
    assert_eq!(admits, qrier_sync::STRANGER_PROOFS as usize);
    let over = u16::try_from(qrier_sync::STRANGER_PROOFS).unwrap();
    let item = common::store_common::ack_bundle(9_999, common::NOW);
    peer.send(&mut session, &whole(over, &item));
    assert_eq!(session.violations(), before);
    assert!(
        drain_plain(&mut session, &mut peer).contains(&decline(over, DeclineReason::RateLimit))
    );
}

/// Чесний кур'єр із доказами й bundle підтвердження не дістає порушень від чужого.
#[test]
fn honest_courier_with_proofs_and_ack_bundles_gets_no_violation() {
    let (mut a, mut b) = (
        common::node("acks courier a"),
        common::node("acks courier b"),
    );
    let proofs: Vec<_> = (1..=300).map(common::proof).collect();
    a.store.apply_acks(&proofs, common::NOW).unwrap();
    for seed in 1_000..1_020 {
        let item = common::store_common::ack_bundle(seed, common::NOW);
        let incoming = qrier_store::Incoming {
            bundle: &item,
            priority: 3,
            copies: 8,
            source: common::label(77),
        };
        assert!(matches!(
            a.store.accept(&incoming, common::NOW).unwrap(),
            Accepted::Ack { stored: true, .. }
        ));
    }
    let mut meeting = common::Meeting::new(&a, &b, BLE);
    meeting.run(&mut a, &mut b);
    assert_eq!(common::outcome(&meeting.events_b), Some(Outcome::Completed));
    assert_eq!(b.store.summary().unwrap().count, 20);
    assert_eq!(meeting.a.violations(), 0);
    // Лише межа доказів без дії, а не bundle підтвердження: 255 доказів із 300 не видалили нічого.
    assert_eq!(meeting.b.violations(), 1);
}

/// Адресат отримує все своє: ліміт тега стримує лише чужі пакети, інакше чесний кур'єр із чергою
/// для цього вузла дістав би бан.
#[test]
fn my_own_tag_is_not_limited() {
    let mut rng = TestRng::new(b"own tag");
    let keys = common::session_keys(&mut rng, 0x70);
    let tag = *keys
        .recv_tag_key
        .dest_tag(qrier_crypto::Epoch::from_unix(common::NOW))
        .as_bytes();
    let local = local_with(vec![keys], Vec::new());
    let Established {
        mut session,
        mut peer,
        ..
    } = up_to_reveal(STREAM, b"own tag", local, &[], 0);
    let reveal = reveal_message(&mut peer.rng, &[]);
    peer.send(&mut session, &reveal);
    let mut store = FakeStore::default();
    for index in 0..=STRANGER_TAG_BUNDLES {
        let seed = u64::from(index) + 1;
        peer.send(
            &mut session,
            &whole(index as u16, &tagged_bundle(seed, seed, tag, SizeClass::K1)),
        );
        store.serve(&mut session, &mut rng);
    }
    assert_eq!(session.violations(), 0);
    let mine = events(&mut session)
        .iter()
        .filter(|event| matches!(event, Event::Mine { .. }))
        .count();
    assert_eq!(mine, STRANGER_TAG_BUNDLES as usize + 1);
}

/// Тег першого контакту видно з публічної картки, тому ліміт тега діє на нього як на чужий: без цього
/// будь-хто з карткою слав би скільки завгодно bundle під цим тегом. Без ліміту лише теги сесій.
#[test]
fn first_contact_tag_is_limited_like_a_strangers() {
    let mut rng = TestRng::new(b"first tag");
    // `up_to_reveal` бере ключ першого контакту першим із потоку свого зерна.
    let first_contact = qrier_crypto::TagKey::generate(&mut TestRng::new(b"first tag"));
    let tag = *first_contact
        .dest_tag(qrier_crypto::Epoch::from_unix(common::NOW))
        .as_bytes();
    let keys = common::session_keys(&mut rng, 0x70);
    let local = local_with(vec![keys], Vec::new());
    let Established {
        mut session,
        mut peer,
        ..
    } = up_to_reveal(STREAM, b"first tag", local, &[], 0);
    let reveal = reveal_message(&mut peer.rng, &[]);
    peer.send(&mut session, &reveal);
    let mut store = FakeStore::default();
    for index in 0..=STRANGER_TAG_BUNDLES {
        let seed = u64::from(index) + 1;
        peer.send(
            &mut session,
            &whole(index as u16, &tagged_bundle(seed, seed, tag, SizeClass::K1)),
        );
        store.serve(&mut session, &mut rng);
    }
    assert_eq!(session.violations(), 1, "зайвий bundle тега відхилено");
    assert!(
        events(&mut session)
            .iter()
            .any(|event| matches!(event, Event::Mine { .. })),
        "тег справді впізнано як перший контакт"
    );
}

/// Перше повідомлення понад ліміт за сесію приходить як копія (epidemic, частка spray), а не за збігом
/// фільтра. Збережене як чуже, воно лишилося б у сховищі адресата нерозшифрованим: звіряння далі каже
/// «вже маю», і ніхто не запропонує його знову. Тому відмова за лімітом, як і за збігом (ADR-0064).
#[test]
fn initiation_over_the_limit_with_copies_is_not_stored_as_foreign() {
    let mut rng = TestRng::new(b"first tag");
    let first_contact = qrier_crypto::TagKey::generate(&mut TestRng::new(b"first tag"));
    let tag = *first_contact
        .dest_tag(qrier_crypto::Epoch::from_unix(common::NOW))
        .as_bytes();
    let keys = common::session_keys(&mut rng, 0x70);
    let local = local_with(vec![keys], Vec::new());
    let Established {
        mut session,
        mut peer,
        ..
    } = up_to_reveal(STREAM, b"first tag", local, &[], 0);
    let reveal = reveal_message(&mut peer.rng, &[]);
    peer.send(&mut session, &reveal);
    let mut store = FakeStore::default();
    for index in 0..=qrier_sync::INITIATIONS {
        let seed = u64::from(index) + 1;
        // `whole` ставить `copies = 1`: це передача копії, а не збіг фільтра.
        peer.send(
            &mut session,
            &whole(index as u16, &tagged_bundle(seed, seed, tag, SizeClass::K1)),
        );
        store.serve(&mut session, &mut rng);
    }
    // Пакет чужих скидається за BATCH_MS.
    session
        .handle(
            Input::Tick {
                now_ms: qrier_sync::BATCH_MS,
            },
            &mut rng,
        )
        .unwrap();
    store.serve(&mut session, &mut rng);
    let mine = events(&mut session)
        .iter()
        .filter(|event| matches!(event, Event::Mine { .. }))
        .count();
    assert_eq!(mine, qrier_sync::INITIATIONS as usize);
    let foreign: usize = store
        .seen
        .iter()
        .map(|command| match command {
            Command::AcceptBatch { items, .. } => items.len(),
            _ => 0,
        })
        .sum();
    assert_eq!(foreign, 0, "власне перше повідомлення не стає чужим");
    // Кур'єр дістає відмову за лімітом перших повідомлень (окрема причина, ADR-0076) і лишає копії
    // собі; порушенням це не є.
    assert!(drain_plain(&mut session, &mut peer).contains(&decline(
        qrier_sync::INITIATIONS as u16,
        DeclineReason::InitiationLimit
    )));
    assert_eq!(session.violations(), 0);
}

/// Чесний кур'єр із понад 50 bundle одного тега не дістає бану: він зупиняє ретрансляцію раніше.
#[test]
fn honest_courier_stops_relay_before_a_ban_for_one_tag() {
    let (mut a, mut b) = (common::node("rate a"), common::node("rate b"));
    for seed in 1..=70 {
        common::hold(
            &mut a,
            &tagged_bundle(seed, seed, [7; 16], SizeClass::K1),
            3,
            8,
        );
    }
    let mut meeting = common::Meeting::new(&a, &b, STREAM);
    meeting.run(&mut a, &mut b);
    assert_eq!(common::outcome(&meeting.events_b), Some(Outcome::Completed));
    assert_eq!(
        b.store.summary().unwrap().count,
        u64::from(STRANGER_TAG_BUNDLES)
    );
    assert!(!meeting.events_b.contains(&Event::PeerBanned));
    // Ще одна передача могла бути в дорозі, коли кур'єр отримав четверту відмову.
    assert!(meeting.b.violations() < MAX_VIOLATIONS);
}

/// Знахідка №9 (ручний тест власника): кур'єр передавав повністю всі перші повідомлення понад ліміт
/// адресата, і кожне діставало відмову вже після прийому. Тепер перша відмова `InitiationLimit`
/// відсікає тег до кінця сесії: зайвих передач щонайбільше стільки, скільки кур'єр устиг почати, поки
/// йшла відмова. Решта лишається в кур'єра з копіями.
#[test]
fn courier_stops_a_tag_after_the_first_initiation_limit_decline() {
    for (link, budget) in [(STREAM, false), (BLE, true)] {
        cut_after_initiation_limit(link, budget);
    }
}

/// `budget`: на лінку `Low` частину bundle 16 KiB відкладає ще й бюджет контакту.
fn cut_after_initiation_limit(link: LinkCaps, budget: bool) {
    let (mut a, mut b) = (common::node("cut a"), common::node("cut b"));
    let epoch = qrier_crypto::Epoch::from_unix(common::NOW);
    let tag = *b.keys.tag_key.first_contact_tag(epoch).as_bytes();
    // 12, а не 20, як у ручному тесті власника: у тестовому сховищі квота peer тримає близько 15
    // bundle 16 KiB, і старші витіснялися б ще до зустрічі. Властивість та сама: 12 > ліміт + 2.
    let total = 12;
    for seed in 1..=total {
        common::hold(
            &mut a,
            &tagged_bundle(seed, seed, tag, SizeClass::K16),
            3,
            8,
        );
    }
    let mut meeting = common::Meeting::new(&a, &b, link);
    meeting.run(&mut a, &mut b);
    let limit = u64::from(qrier_sync::INITIATIONS);
    let mine = meeting
        .events_b
        .iter()
        .filter(|event| matches!(event, Event::Mine { .. }))
        .count();
    assert_eq!(mine as u64, limit);
    let stats = *meeting.a.stats();

    let started = u64::from(stats.k16_started);
    assert!(
        started <= limit + 2,
        "почато {started} передач 16 KiB, а ліміт {limit}"
    );
    assert_eq!(u64::from(stats.k16_declined), started - limit);
    if budget {
        assert!(stats.tag_cut >= 1 && u64::from(stats.tag_cut) <= total - started);
    } else {
        assert_eq!(u64::from(stats.tag_cut), total - started);
    }
    // Нічого не втрачено: усі bundle лишаються в кур'єра до наступної зустрічі.
    for seed in 1..=total {
        assert!(holds(&a, &tagged_bundle(seed, seed, tag, SizeClass::K16)));
    }
}

/// Тег відсікає лише `InitiationLimit` (ADR-0076). Інша відмова на bundle з тим самим тегом, наприклад
/// за лімітом частоти чи «вже маю», наступних bundle не зупиняє: з тегом сесії так відкладалися б
/// звичайні повідомлення.
#[test]
fn only_the_initiation_limit_cuts_the_tag() {
    let tag = [0x5c; 16];
    for (reason, cut) in [
        (DeclineReason::Known, 0),
        (DeclineReason::RateLimit, 0),
        (DeclineReason::InitiationLimit, 1),
    ] {
        let (mut session, mut peer) = stranger(STREAM, b"cut reason", 0);
        let offer = |rid: i64| Offer {
            rid,
            class: OfferClass::Match,
            priority: 3,
            size: 1024,
            give: 0,
            keep: None,
            order: u16::try_from(rid).unwrap(),
        };
        peer.reply(&mut session, Reply::Proofs(Vec::new()));
        peer.reply(&mut session, Reply::Tags(vec![offer(1), offer(2)]));
        assert!(session.poll_transmit(ROOM).is_none());
        commands(&mut session);
        let first = tagged_bundle(1, 1, tag, SizeClass::K1);
        peer.reply(&mut session, Reply::Bundle(Some(Box::new(first))));
        drain_plain(&mut session, &mut peer);
        peer.send(&mut session, &decline(0, reason));
        commands(&mut session);
        let second = tagged_bundle(2, 2, tag, SizeClass::K1);
        peer.reply(&mut session, Reply::Bundle(Some(Box::new(second))));
        drain_plain(&mut session, &mut peer);
        assert_eq!(session.stats().tag_cut, cut, "{reason:?}");
        assert_eq!(session.violations(), 0, "{reason:?}");
    }
}
