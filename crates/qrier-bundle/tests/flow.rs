//! Наскрізні сценарії: сесія або Sender Keys, padding, AAD, bundle, ACK. Лише публічний API, як
//! у майбутніх вищих рівнях.

use qrier_bundle::{
    AckProof, AssemblyLimits, Body, Bundle, BundleError, BundleParams, CHUNK_LEN, ChunkInfo, Cid,
    Envelope, FILE_PRIORITY, FileAssembler, FilePolicy, FileTree, Flags, Kind, MAX_DIRECT_FILE,
    MAX_MESH_FILE, PADDING_OVERHEAD, SizeClass, pad, unpad,
};
use qrier_crypto::sender_keys::OVERHEAD;
use qrier_crypto::tags::{AckCommit, DestTag};
use qrier_crypto::{
    AckSecret, CryptoError, Epoch, FirstMessage, IdentityKeys, PreKeyBundle, PreKeyPool,
    SenderForm, SenderKeyChain, SenderKeyDistribution, SenderKeyReceiver, Session, SessionConfig,
    TagKey,
};
use rand_core::Rng as _;

#[path = "../../qrier-crypto/src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

const KS: [u32; 4] = [1, 2, 4, 8];
const NOW: u64 = 1_800_000_000;
const TTL: u32 = 604_800;

fn epoch() -> Epoch {
    Epoch::from_unix(NOW)
}

/// Складає bundle з повідомлення так, як це зробить вищий рівень.
fn send(
    session: &mut Session,
    dest_tag: DestTag,
    body: &[u8],
    rng: &mut TestRng,
) -> (Bundle, AckSecret) {
    let ack_secret = AckSecret::generate(rng);
    let envelope = Envelope::opaque(AckSecret::from_bytes(ack_secret.as_bytes()), body)
        .to_bytes()
        .unwrap();
    let bundle = seal(
        session,
        dest_tag,
        &envelope,
        ack_secret.commit(),
        (Flags::NONE, 1),
        rng,
    );
    (bundle, ack_secret)
}

/// Обирає найменший клас, доповнює, шифрує і збирає bundle.
fn seal(
    session: &mut Session,
    dest_tag: DestTag,
    envelope: &[u8],
    commit: AckCommit,
    (flags, priority): (Flags, u8),
    rng: &mut TestRng,
) -> Bundle {
    let overhead = session.next_overhead();
    let class = SizeClass::smallest_for(envelope.len() + PADDING_OVERHEAD, overhead).unwrap();
    let prepared = BundleParams {
        kind: Kind::Direct,
        flags,
        dest_tag,
        route_hint: None,
        ack_commit: Some(commit),
        created_at: NOW,
        ttl: TTL,
        priority,
        size_class: class,
    }
    .prepare(rng)
    .unwrap();
    let padded = pad(envelope, class.plaintext_capacity(overhead).unwrap()).unwrap();
    let payload = session.encrypt(&padded, &prepared.aad(), rng).unwrap();
    assert_eq!(payload.len(), class.payload_capacity(), "точний клас");
    prepared.seal(payload, rng).unwrap()
}

fn read(plaintext: &[u8]) -> (Vec<u8>, AckSecret) {
    let envelope = Envelope::from_bytes(unpad(plaintext).unwrap()).unwrap();
    let Body::Opaque(data) = &envelope.body else {
        panic!("очікувалося непрозоре тіло");
    };
    (data.to_vec(), envelope.ack_secret)
}

struct Pair {
    a: Session,
    b: Session,
    tag_key: TagKey,
    rng: TestRng,
}

/// Сесія після першого обміну через bundle.
fn established(k: u32, label: &[u8]) -> Pair {
    let mut rng = TestRng::new(label);
    let alice = IdentityKeys::generate(&mut rng);
    let bob = IdentityKeys::generate(&mut rng);
    let mut pool = PreKeyPool::new(&mut rng);
    let tag_key = TagKey::generate(&mut rng);
    let prekey = pool.generate_one_time(&mut rng).unwrap();
    let card = PreKeyBundle::create(
        &bob,
        &prekey,
        &tag_key,
        &TagKey::from_bytes(&[0x52; 32]),
        NOW + 1,
        &mut rng,
    )
    .unwrap()
    .verify(NOW)
    .unwrap();
    let config = SessionConfig {
        kem_every_k: k,
        ..SessionConfig::default()
    };
    let mut a =
        Session::initiate(&alice, &card, config, SenderForm::FullIdentity, &mut rng).unwrap();

    let first_tag = card.first_contact_tag_key().first_contact_tag(epoch());
    let (bundle, _) = send(&mut a, first_tag, b"hello", &mut rng);
    let parsed = Bundle::from_bytes(&bundle.to_bytes()).unwrap();
    assert!(tag_key.window(epoch()).contains(&parsed.dest_tag()));
    let first = FirstMessage::open(parsed.payload(), &tag_key).unwrap();
    let responded = Session::respond(
        &bob,
        &mut pool,
        &first,
        |_| None,
        &parsed.aad(),
        config,
        NOW,
    )
    .unwrap();
    assert_eq!(read(&responded.plaintext).0, b"hello");
    Pair {
        a,
        b: responded.session,
        tag_key,
        rng,
    }
}

/// Кожна фаза розкладу для кожного K: клас обирається точно, усе доставлене збігається.
#[test]
fn messages_flow_through_bundles_for_every_k_and_phase() {
    for k in KS {
        let mut pair = established(k, &k.to_le_bytes());
        for round in 0..(2 * k as usize + 3) {
            for body in [&b"short"[..], &[7u8; 1500]] {
                let tag = pair.b.send_tag_key().dest_tag(epoch());
                let (bundle, _) = send(&mut pair.b, tag, body, &mut pair.rng);
                let parsed = Bundle::from_bytes(&bundle.to_bytes()).unwrap();
                assert!(
                    pair.a
                        .recv_tag_key()
                        .window(epoch())
                        .contains(&parsed.dest_tag())
                );
                let plain = pair
                    .a
                    .decrypt(parsed.payload(), &parsed.aad(), NOW)
                    .unwrap();
                assert_eq!(read(&plain).0, body, "K = {k}, раунд {round}");
            }
            let tag = pair.a.send_tag_key().dest_tag(epoch());
            let (bundle, _) = send(&mut pair.a, tag, b"reply", &mut pair.rng);
            let parsed = Bundle::from_bytes(&bundle.to_bytes()).unwrap();
            let plain = pair
                .b
                .decrypt(parsed.payload(), &parsed.aad(), NOW)
                .unwrap();
            assert_eq!(read(&plain).0, b"reply");
        }
    }
}

/// Перше повідомлення займає клас за своїми накладними витратами, а короткий текст після нього 1 KiB.
#[test]
fn classes_follow_the_overhead() {
    let mut rng = TestRng::new(b"classes");
    let alice = IdentityKeys::generate(&mut rng);
    let bob = IdentityKeys::generate(&mut rng);
    let mut pool = PreKeyPool::new(&mut rng);
    let tag_key = TagKey::generate(&mut rng);
    let prekey = pool.generate_one_time(&mut rng).unwrap();
    let card = PreKeyBundle::create(
        &bob,
        &prekey,
        &tag_key,
        &TagKey::from_bytes(&[0x52; 32]),
        NOW + 1,
        &mut rng,
    )
    .unwrap()
    .verify(NOW)
    .unwrap();
    let tag = DestTag::from_bytes([1; 16]);
    for (form, class) in [
        (SenderForm::NodeIdOnly, SizeClass::K4),
        (SenderForm::FullIdentity, SizeClass::K16),
    ] {
        let mut session =
            Session::initiate(&alice, &card, SessionConfig::default(), form, &mut rng).unwrap();
        let (bundle, _) = send(&mut session, tag, b"x", &mut rng);
        assert_eq!(bundle.size_class(), class, "{form:?}");
    }

    let mut pair = established(4, b"short text");
    let tag = pair.b.send_tag_key().dest_tag(epoch());
    let (bundle, _) = send(&mut pair.b, tag, b"x", &mut pair.rng);
    assert_eq!(bundle.size_class(), SizeClass::K1);
}

/// Атака: кур'єр змінює поле і перераховує `bundle_id`. Варіант є чинним для інших кур'єрів, але
/// адресат його відкидає: AAD не сходиться. Захист від заповнення сховищ лише квоти на peer.
#[test]
fn minted_variants_parse_but_the_addressee_rejects_them() {
    let mut pair = established(4, b"variants");
    let tag = pair.b.send_tag_key().dest_tag(epoch());
    let (bundle, _) = send(&mut pair.b, tag, b"secret", &mut pair.rng);
    let state = pair.a.to_bytes();

    let base = BundleParams {
        kind: bundle.kind(),
        flags: bundle.flags(),
        dest_tag: bundle.dest_tag(),
        route_hint: None,
        ack_commit: Some(bundle.ack_commit()),
        created_at: bundle.created_at(),
        ttl: bundle.ttl(),
        priority: bundle.priority(),
        size_class: bundle.size_class(),
    };
    let variants = [
        BundleParams { ttl: 60, ..base },
        BundleParams {
            priority: 0,
            ..base
        },
        BundleParams {
            created_at: base.created_at + 3600,
            ..base
        },
        BundleParams {
            flags: Flags::NO_RELAY,
            ..base
        },
        BundleParams {
            kind: Kind::Group,
            ..base
        },
        BundleParams {
            ack_commit: Some(AckSecret::generate(&mut pair.rng).commit()),
            ..base
        },
    ];
    for variant in variants {
        let prepared = variant.prepare(&mut pair.rng).unwrap();
        let minted = prepared
            .seal(bundle.payload().to_vec(), &mut pair.rng)
            .unwrap();
        // Для кур'єра це новий чинний bundle.
        let parsed = Bundle::from_bytes(&minted.to_bytes()).unwrap();
        assert_ne!(parsed.id(), bundle.id());
        // Адресат не приймає, стан сесії незмінний.
        assert_eq!(
            pair.a
                .decrypt(parsed.payload(), &parsed.aad(), NOW)
                .unwrap_err(),
            CryptoError::Aead
        );
        assert_eq!(&*pair.a.to_bytes(), &*state);
    }

    // Той самий payload із незмінним заголовком проходить навіть після змін кур'єра.
    let mut carried = Bundle::from_bytes(&bundle.to_bytes()).unwrap();
    carried.increment_hops();
    carried.strip_route_hint(&mut pair.rng);
    let parsed = Bundle::from_bytes(&carried.to_bytes()).unwrap();
    let plain = pair
        .a
        .decrypt(parsed.payload(), &parsed.aad(), NOW)
        .unwrap();
    assert_eq!(read(&plain).0, b"secret");
}

/// Підміна байтів заголовка і payload не проходить уже розбір. Рівень AEAD перевіряє тест варіантів вище.
#[test]
fn tampered_bytes_are_rejected_by_the_parser() {
    let mut pair = established(4, b"tamper");
    let tag = pair.b.send_tag_key().dest_tag(epoch());
    let (bundle, _) = send(&mut pair.b, tag, b"secret", &mut pair.rng);
    let bytes = bundle.to_bytes();
    for position in [
        0,
        1,
        33,
        35,
        67,
        83,
        91,
        96,
        97,
        105,
        106,
        500,
        bytes.len() - 1,
    ] {
        let mut tampered = bytes.clone();
        tampered[position] ^= 1;
        assert!(Bundle::from_bytes(&tampered).is_err(), "байт {position}");
    }
}

/// ACK: адресат розкриває секрет новим bundle під pairwise-тегом до відправника. Шляху назад немає.
#[test]
fn ack_travels_as_its_own_bundle_to_the_original_sender() {
    let mut pair = established(4, b"ack");
    // A надсилає повідомлення B.
    let reply_tag = pair.b.send_tag_key().dest_tag(epoch());
    let (reply, _) = send(&mut pair.b, reply_tag, b"from b", &mut pair.rng);
    pair.a.decrypt(reply.payload(), &reply.aad(), NOW).unwrap();

    let tag = pair.a.send_tag_key().dest_tag(epoch());
    let (bundle, sender_secret) = send(&mut pair.a, tag, b"from a", &mut pair.rng);
    let plain = pair
        .b
        .decrypt(bundle.payload(), &bundle.aad(), NOW)
        .unwrap();
    let (_, received_secret) = read(&plain);
    assert_eq!(received_secret.as_bytes(), sender_secret.as_bytes());

    // B відповідає ACK під тегом напрямку B→A.
    let ack_tag = pair.b.send_tag_key().dest_tag(epoch());
    let proof = AckProof::from_secret(&received_secret);
    let ack = proof.to_bundle(ack_tag, NOW, TTL, &mut pair.rng).unwrap();

    // Посилання на оригінал у байтах ACK немає: вузол без bundle отримує лише секрет.
    let ack_bytes = ack.to_bytes();
    assert!(!ack_bytes.windows(32).any(|part| part == bundle.id()));
    assert!(
        !ack_bytes
            .windows(16)
            .any(|part| part == bundle.ack_commit().as_bytes())
    );

    // Це той самий напрямок, за яким A упізнає відповіді B, і не тег оригіналу.
    assert!(
        pair.a
            .recv_tag_key()
            .window(epoch())
            .contains(&ack.dest_tag())
    );
    assert_ne!(ack.dest_tag(), bundle.dest_tag());
    assert!(!pair.tag_key.window(epoch()).contains(&ack.dest_tag()));

    // Релей без жодних ключів обчислює зобов'язання, знаходить оригінал і може видалити його.
    let carried = Bundle::from_bytes(&ack.to_bytes()).unwrap();
    let read_proof = AckProof::from_bundle(&carried).unwrap();
    assert_eq!(read_proof.commit(), bundle.ack_commit());
    assert!(read_proof.matches(&bundle));

    // Відправник упізнає ACK за своїм збереженим секретом.
    assert_eq!(&read_proof.to_bytes(), sender_secret.as_bytes());

    // Підроблений ACK релей відкидає.
    let forged = AckProof::from_bytes(&[0x55; 32]).unwrap();
    assert!(!forged.matches(&bundle));
}

/// Sender Keys: сталі накладні витрати, той самий шлях через bundle, без ACK.
#[test]
fn sender_keys_flow_through_bundles() {
    let mut rng = TestRng::new(b"sender keys");
    let mut chain = SenderKeyChain::generate(&mut rng);
    let distribution =
        SenderKeyDistribution::from_bytes(&chain.distribution().to_bytes()[..]).unwrap();
    let mut receiver = SenderKeyReceiver::from_distribution(&distribution);

    for body in [&b"short"[..], &[9u8; 2000]] {
        let envelope = Envelope::opaque(AckSecret::generate(&mut rng), body)
            .to_bytes()
            .unwrap();
        let class = SizeClass::smallest_for(envelope.len() + PADDING_OVERHEAD, OVERHEAD).unwrap();
        let prepared = BundleParams {
            kind: Kind::Group,
            flags: Flags::NONE,
            dest_tag: DestTag::from_bytes([3; 16]),
            route_hint: None,
            ack_commit: None,
            created_at: NOW,
            ttl: TTL,
            priority: 1,
            size_class: class,
        }
        .prepare(&mut rng)
        .unwrap();
        let padded = pad(&envelope, class.plaintext_capacity(OVERHEAD).unwrap()).unwrap();
        let payload = chain.encrypt(&padded, &prepared.aad()).unwrap();
        let bundle = prepared.seal(payload, &mut rng).unwrap();

        let parsed = Bundle::from_bytes(&bundle.to_bytes()).unwrap();
        let plain = receiver
            .decrypt(parsed.payload(), &parsed.aad(), NOW)
            .unwrap();
        assert_eq!(read(&plain).0, body);

        // Групове `ack_commit` випадкове: жоден секрет не підтверджує цей bundle.
        let (_, secret) = read(&plain);
        assert!(!AckProof::from_secret(&secret).matches(&parsed));
    }
}

#[test]
fn message_larger_than_the_largest_class_is_rejected() {
    let body = vec![0u8; SizeClass::K64.payload_capacity()];
    let envelope = Envelope::opaque(AckSecret::from_bytes(&[1; 32]), &body)
        .to_bytes()
        .unwrap();
    assert_eq!(
        SizeClass::smallest_for(envelope.len() + PADDING_OVERHEAD, 99).unwrap_err(),
        BundleError::TooLarge
    );
}

/// Файл на 35 фрагментів через сесію: кожен фрагмент є окремим bundle зі своїм секретом ACK, а
/// кур'єри доставляють їх у довільному порядку й іноді двічі.
#[test]
fn file_travels_through_a_session_in_any_order() {
    let mut pair = established(4, b"file");
    let mut file = vec![0u8; usize::try_from(MAX_MESH_FILE).unwrap()];
    pair.rng.fill_bytes(&mut file);
    let tree = FileTree::new(&file).unwrap();
    assert_eq!(tree.chunk_count(), 35);
    let policy = FilePolicy::for_len(tree.file_len()).unwrap();
    assert_eq!(policy, FilePolicy::Mesh);

    let tag = pair.b.send_tag_key().dest_tag(epoch());
    let mut bundles = Vec::new();
    let mut commits = Vec::new();
    for index in 0..tree.chunk_count() {
        let (info, data) = tree.chunk(index).unwrap();
        let secret = AckSecret::generate(&mut pair.rng);
        commits.push(secret.commit());
        let envelope = Envelope::chunk(AckSecret::from_bytes(secret.as_bytes()), info, data)
            .to_bytes()
            .unwrap();
        let bundle = seal(
            &mut pair.b,
            tag,
            &envelope,
            secret.commit(),
            (policy.flags(), FILE_PRIORITY),
            &mut pair.rng,
        );
        assert_eq!(bundle.priority(), 3);
        assert!(!bundle.flags().no_relay());
        // Повні фрагменти займають найбільший клас, короткий останній менший.
        let expected = if data.len() == CHUNK_LEN {
            SizeClass::K64
        } else {
            SizeClass::K16
        };
        assert_eq!(bundle.size_class(), expected, "фрагмент {index}");
        bundles.push(bundle.to_bytes());
    }
    // Секрети незалежні: ACK одного фрагмента не підтверджує інший.
    for (position, commit) in commits.iter().enumerate() {
        assert!(!commits[..position].contains(commit));
    }

    let mut order: Vec<usize> = (0..bundles.len()).collect();
    for position in (1..order.len()).rev() {
        let other = usize::try_from(pair.rng.next_u64()).unwrap() % (position + 1);
        order.swap(position, other);
    }

    // `cid` і довжина надходять у повідомленні вищого рівня.
    let mut assembler = FileAssembler::new(AssemblyLimits {
        max_files: 1,
        max_buffered_bytes: MAX_MESH_FILE,
    });
    assembler.begin(*tree.cid(), tree.file_len()).unwrap();
    let mut done = None;
    for position in order {
        assert!(done.is_none());
        let parsed = Bundle::from_bytes(&bundles[position]).unwrap();
        let plain = pair
            .a
            .decrypt(parsed.payload(), &parsed.aad(), NOW)
            .unwrap();
        let envelope = Envelope::from_bytes(unpad(&plain).unwrap()).unwrap();
        assert_eq!(envelope.ack_secret.commit(), parsed.ack_commit());
        let Body::Chunk(info, data) = &envelope.body else {
            panic!("очікувався фрагмент");
        };
        done = assembler.push(info, data).unwrap();
        if done.is_none() {
            assert!(assembler.push(info, data).unwrap().is_none(), "дублікат");
        }
    }
    let done = done.expect("усі фрагменти прийнято");
    assert_eq!(&done.to_bytes()[..], &file[..]);
    assert_eq!(assembler.file_count(), 0);
}

/// Фрагмент із найдовшим доказом вміщується за будь-якого кроку ratchet і після першого повідомлення
/// `NodeIdOnly`, але не після `FullIdentity`.
#[test]
fn largest_chunk_does_not_fit_a_full_identity_first_message() {
    let info = ChunkInfo {
        cid: Cid([1; 32]),
        index: 0,
        file_len: MAX_DIRECT_FILE,
        proof: vec![[2; 32]; 10],
    };
    let envelope = Envelope::chunk(AckSecret::from_bytes(&[3; 32]), info, &vec![4u8; CHUNK_LEN])
        .to_bytes()
        .unwrap();
    let plaintext_len = envelope.len() + PADDING_OVERHEAD;

    let mut rng = TestRng::new(b"largest chunk");
    let alice = IdentityKeys::generate(&mut rng);
    let bob = IdentityKeys::generate(&mut rng);
    let mut pool = PreKeyPool::new(&mut rng);
    let tag_key = TagKey::generate(&mut rng);
    let prekey = pool.generate_one_time(&mut rng).unwrap();
    let card = PreKeyBundle::create(
        &bob,
        &prekey,
        &tag_key,
        &TagKey::from_bytes(&[0x52; 32]),
        NOW + 1,
        &mut rng,
    )
    .unwrap()
    .verify(NOW)
    .unwrap();
    for (form, expected) in [
        (SenderForm::NodeIdOnly, Ok(SizeClass::K64)),
        (SenderForm::FullIdentity, Err(BundleError::TooLarge)),
    ] {
        let session =
            Session::initiate(&alice, &card, SessionConfig::default(), form, &mut rng).unwrap();
        assert_eq!(
            SizeClass::smallest_for(plaintext_len, session.next_overhead()),
            expected,
            "{form:?}"
        );
    }

    // K = 1: кожен крок несе і `ek`, і `ct`.
    let pair = established(1, b"largest chunk, k = 1");
    assert_eq!(
        SizeClass::smallest_for(plaintext_len, pair.b.next_overhead()),
        Ok(SizeClass::K64)
    );
}
