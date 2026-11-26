//! DTN-сценарії сесії: втрати, переставлення, дублікати, довгі розриви.
//!
//! Тести працюють лише через публічний API, як майбутні `qrier-store` і `qrier-sync`.
//! Перевіряється кожен `kem_every_k` із `KS`, бо PQ-кроки змінюють формат і порядок ланцюгів.

use proptest::prelude::*;
use qrier_crypto::ratchet::SKIPPED_KEY_TTL_SECONDS;
use qrier_crypto::sender_keys::OVERHEAD;
use qrier_crypto::{
    CryptoError, Epoch, FirstMessage, IdentityKeys, PreKeyBundle, PreKeyPool, SenderForm,
    SenderKeyChain, Session, SessionConfig, TagKey,
};

#[path = "../src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

const KS: [u32; 4] = [1, 2, 4, 8];
const NOW: u64 = 1_800_000_000;
const AAD: &[u8] = b"bundle";

struct Pair {
    alice: Session,
    bob_identity: IdentityKeys,
    pool: PreKeyPool,
    tag_key: TagKey,
    rng: TestRng,
    config: SessionConfig,
}

fn setup(k: u32, label: &[u8]) -> Pair {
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
    let session =
        Session::initiate(&alice, &card, config, SenderForm::FullIdentity, &mut rng).unwrap();
    Pair {
        alice: session,
        bob_identity: bob,
        pool,
        tag_key,
        rng,
        config,
    }
}

impl Pair {
    fn respond(&mut self, wire: &[u8]) -> (Session, Vec<u8>) {
        let first = FirstMessage::open(wire, &self.tag_key).unwrap();
        let responded = Session::respond(
            &self.bob_identity,
            &mut self.pool,
            &first,
            |_| None,
            AAD,
            self.config,
            NOW,
        )
        .unwrap();
        (responded.session, responded.plaintext.to_vec())
    }

    /// Встановлена сесія: перший обмін завершено.
    fn established(k: u32, label: &[u8]) -> (Session, Session, TestRng) {
        let mut pair = setup(k, label);
        let wire = pair.alice.encrypt(b"hello", AAD, &mut pair.rng).unwrap();
        let (mut bob, _) = pair.respond(&wire);
        let reply = bob.encrypt(b"hi", AAD, &mut pair.rng).unwrap();
        pair.alice.decrypt(&reply, AAD, NOW).unwrap();
        (pair.alice, bob, pair.rng)
    }
}

/// Перебирає повідомлення A → B у заданому порядку.
fn deliver_in_order(bob: &mut Session, messages: &[(Vec<u8>, Vec<u8>)], order: &[usize]) {
    for &index in order {
        let (wire, plaintext) = &messages[index];
        assert_eq!(&bob.decrypt(wire, AAD, NOW).unwrap()[..], &plaintext[..]);
    }
}

fn send(
    from: &mut Session,
    count: usize,
    rng: &mut TestRng,
    label: &str,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    (0..count)
        .map(|i| {
            let plaintext = format!("{label} {i}").into_bytes();
            (from.encrypt(&plaintext, AAD, rng).unwrap(), plaintext)
        })
        .collect()
}

/// `next_overhead` збігається з фактичними витратами для кожного K і фази: `Initiation` в обох
/// формах, ланцюги з PQ-полями й без них, кілька повідомлень у ланцюгу, відновлений стан.
#[test]
fn next_overhead_matches_every_message_for_all_k_and_phases() {
    fn send(session: &mut Session, length: usize, rng: &mut TestRng) -> Vec<u8> {
        let predicted = session.next_overhead();
        let plaintext = vec![0x5a; length];
        let wire = session.encrypt(&plaintext, AAD, rng).unwrap();
        assert_eq!(wire.len(), predicted + length);
        wire
    }

    for k in KS {
        for form in [SenderForm::NodeIdOnly, SenderForm::FullIdentity] {
            let mut rng = TestRng::new(&k.to_le_bytes());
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
            let mut a = Session::initiate(&alice, &card, config, form, &mut rng).unwrap();

            // Кілька повідомлень до першої відповіді.
            let first = send(&mut a, 10, &mut rng);
            send(&mut a, 0, &mut rng);
            let opened = FirstMessage::open(&first, &tag_key).unwrap();
            let known = alice.public().clone();
            let mut b =
                Session::respond(&bob, &mut pool, &opened, |_| Some(known), AAD, config, NOW)
                    .unwrap()
                    .session;

            // Чергування напрямків проходить усі фази розкладу.
            for round in 0..(2 * k as usize + 3) {
                for length in [1, 100] {
                    let wire = send(&mut b, length, &mut rng);
                    a.decrypt(&wire, AAD, NOW).unwrap();
                }
                b = Session::from_bytes(&b.to_bytes()).unwrap();
                for length in [1, 100] {
                    let wire = send(&mut a, length, &mut rng);
                    b.decrypt(&wire, AAD, NOW).unwrap();
                }
                a = Session::from_bytes(&a.to_bytes()).unwrap();
                assert!(!a.awaiting_reply(), "раунд {round}");
            }
        }
    }
}

/// Накладні витрати Sender Keys сталі.
#[test]
fn sender_key_overhead_is_constant() {
    let mut rng = TestRng::new(b"sender overhead");
    let mut chain = SenderKeyChain::generate(&mut rng);
    for length in [0usize, 1, 100, 1000] {
        let wire = chain.encrypt(&vec![0x5a; length], AAD).unwrap();
        assert_eq!(wire.len(), OVERHEAD + length);
    }
}

/// Теги супроводжують фази сесії: перший контакт до відповіді, далі pairwise. Адресат упізнає їх
/// за розбіжності годинників до двох діб.
#[test]
fn tags_follow_the_session_phase() {
    let mut rng = TestRng::new(b"tags follow");
    let alice = IdentityKeys::generate(&mut rng);
    let bob = IdentityKeys::generate(&mut rng);
    let mut pool = PreKeyPool::new(&mut rng);
    let bob_card_key = TagKey::generate(&mut rng);
    let prekey = pool.generate_one_time(&mut rng).unwrap();
    let card = PreKeyBundle::create(
        &bob,
        &prekey,
        &bob_card_key,
        &TagKey::from_bytes(&[0x52; 32]),
        NOW + 1,
        &mut rng,
    )
    .unwrap()
    .verify(NOW)
    .unwrap();
    let config = SessionConfig::default();
    let mut a =
        Session::initiate(&alice, &card, config, SenderForm::FullIdentity, &mut rng).unwrap();

    let alice_day = Epoch::from_unix(NOW);
    let bob_day = Epoch::from_unix(NOW + 2 * 86_400);

    // До відповіді ключ є лише в картці.
    assert!(a.awaiting_reply());
    let card_key = card.first_contact_tag_key();
    let first_tag = card_key.first_contact_tag(alice_day);
    let hint = card_key.route_hint(alice_day);
    assert!(bob_card_key.window(bob_day).contains(&first_tag));
    assert!(bob_card_key.route_hint_window(bob_day).contains(&hint));

    let wire = a.encrypt(b"hello", AAD, &mut rng).unwrap();
    let first = FirstMessage::open(&wire, &bob_card_key).unwrap();
    let mut b = Session::respond(&bob, &mut pool, &first, |_| None, AAD, config, NOW)
        .unwrap()
        .session;

    // Відповідь B уже під pairwise-тегом, який A впізнає.
    let reply_tag = b.send_tag_key().dest_tag(bob_day);
    assert!(a.recv_tag_key().window(alice_day).contains(&reply_tag));
    assert!(!bob_card_key.window(bob_day).contains(&reply_tag));
    let reply = b.encrypt(b"hi", AAD, &mut rng).unwrap();
    a.decrypt(&reply, AAD, NOW).unwrap();

    // Після відповіді A переходить на pairwise-тег свого напрямку.
    assert!(!a.awaiting_reply());
    let next_tag = a.send_tag_key().dest_tag(alice_day);
    assert!(b.recv_tag_key().window(bob_day).contains(&next_tag));
    assert_ne!(next_tag, first_tag);
    assert!(!a.recv_tag_key().window(alice_day).contains(&next_tag));

    // Поза вікном адресат тега не впізнає.
    let too_far = Epoch::from_unix(NOW + 3 * 86_400);
    assert!(!b.recv_tag_key().window(too_far).contains(&next_tag));
}

/// Випадкова перестановка повідомлень одного ланцюга.
#[test]
fn messages_of_one_chain_arrive_in_any_order() {
    for k in KS {
        let (mut alice, mut bob, mut rng) = Pair::established(k, b"permutation");
        let messages = send(&mut alice, 12, &mut rng, "a");
        deliver_in_order(&mut bob, &messages, &[7, 0, 11, 3, 1, 10, 2, 9, 4, 8, 5, 6]);
        assert_eq!(bob.skipped_keys(), 0, "K = {k}");
    }
}

/// Повтор будь-якого повідомлення: помилка `Replay`, стан незмінний.
#[test]
fn duplicates_are_rejected_without_changing_the_state() {
    for k in KS {
        let (mut alice, mut bob, mut rng) = Pair::established(k, b"duplicates");
        let messages = send(&mut alice, 5, &mut rng, "a");
        deliver_in_order(&mut bob, &messages, &[2, 0, 4]);
        for index in [2, 0, 4] {
            let before = bob.to_bytes();
            assert_eq!(
                bob.decrypt(&messages[index].0, AAD, NOW).unwrap_err(),
                CryptoError::Replay,
                "K = {k}, повідомлення {index}"
            );
            assert_eq!(&*bob.to_bytes(), &*before);
        }
        deliver_in_order(&mut bob, &messages, &[1, 3]);
    }
}

/// Перше повідомлення кожного ланцюга втрачено: `ek` і `ct` повторюються в наступних, тому
/// PQ-крок не губиться. Перевіряється на достатній кількості ланцюгів для кожного K.
#[test]
fn first_message_of_every_chain_is_lost() {
    for k in KS {
        let (mut alice, mut bob, mut rng) = Pair::established(k, b"first lost");
        for round in 0..(3 * k + 4) {
            let (sender, receiver) = if round % 2 == 0 {
                (&mut alice, &mut bob)
            } else {
                (&mut bob, &mut alice)
            };
            let messages = send(sender, 3, &mut rng, "m");
            // messages[0] загублено.
            deliver_in_order(receiver, &messages, &[2, 1]);
        }
    }
}

/// Перше повідомлення сесії втрачено: наступні несуть той самий `Initiation`.
#[test]
fn first_message_of_the_session_is_lost() {
    for k in KS {
        let mut pair = setup(k, b"session first lost");
        let _lost = pair.alice.encrypt(b"lost", AAD, &mut pair.rng).unwrap();
        let second = pair.alice.encrypt(b"second", AAD, &mut pair.rng).unwrap();
        let third = pair.alice.encrypt(b"third", AAD, &mut pair.rng).unwrap();

        let (mut bob, plaintext) = pair.respond(&third);
        assert_eq!(plaintext, b"third");
        assert_eq!(pair.pool.one_time_count(), 0);

        let first = FirstMessage::open(&second, &pair.tag_key).unwrap();
        assert_eq!(first.init_id(), bob.init_id());
        assert_eq!(
            &bob.decrypt(first.ratchet_wire(), AAD, NOW).unwrap()[..],
            b"second"
        );

        let reply = bob.encrypt(b"reply", AAD, &mut pair.rng).unwrap();
        assert_eq!(&pair.alice.decrypt(&reply, AAD, NOW).unwrap()[..], b"reply");
        assert!(!pair.alice.awaiting_reply());
    }
}

/// Повідомлення старих ланцюгів приходять після кількох кроків ratchet.
#[test]
fn old_chain_messages_arrive_after_new_chains() {
    for k in KS {
        let (mut alice, mut bob, mut rng) = Pair::established(k, b"old chains");
        let old_alice = send(&mut alice, 4, &mut rng, "old a");
        // B бачить лише третє, A лише відповідь: ланцюги рухаються, решта «в дорозі».
        deliver_in_order(&mut bob, &old_alice, &[2]);
        let old_bob = send(&mut bob, 3, &mut rng, "old b");
        deliver_in_order(&mut alice, &old_bob, &[1]);

        let mut delayed_alice = Vec::new();
        let mut delayed_bob = Vec::new();
        for _ in 0..(2 * k + 2) {
            let batch = send(&mut alice, 2, &mut rng, "new a");
            deliver_in_order(&mut bob, &batch, &[1]);
            delayed_alice.push(batch);
            let batch = send(&mut bob, 2, &mut rng, "new b");
            deliver_in_order(&mut alice, &batch, &[1]);
            delayed_bob.push(batch);
        }

        // Усе затримане доходить наприкінці, у зворотному порядку.
        for batch in delayed_alice.iter().rev() {
            deliver_in_order(&mut bob, batch, &[0]);
        }
        deliver_in_order(&mut bob, &old_alice, &[3, 1, 0]);
        for batch in delayed_bob.iter().rev() {
            deliver_in_order(&mut alice, batch, &[0]);
        }
        deliver_in_order(&mut alice, &old_bob, &[2, 0]);
        assert_eq!(alice.skipped_keys(), 0, "K = {k}");
        assert_eq!(bob.skipped_keys(), 0, "K = {k}");
    }
}

/// Обидві сторони пишуть одночасно, не бачачи повідомлень одна одної.
#[test]
fn both_sides_send_simultaneously() {
    for k in KS {
        let (mut alice, mut bob, mut rng) = Pair::established(k, b"simultaneous");
        for _ in 0..(2 * k + 2) {
            let from_alice = send(&mut alice, 3, &mut rng, "a");
            let from_bob = send(&mut bob, 3, &mut rng, "b");
            deliver_in_order(&mut bob, &from_alice, &[1, 2, 0]);
            deliver_in_order(&mut alice, &from_bob, &[2, 0, 1]);
        }
    }
}

/// Пропуск у межах `max_skip` працює, понад межу дає помилку без зміни стану.
#[test]
fn skip_limit_is_enforced() {
    for k in KS {
        let mut pair = setup(k, b"skip limit");
        pair.config.max_skip = 10;
        let wire = pair.alice.encrypt(b"hello", AAD, &mut pair.rng).unwrap();
        let (mut bob, _) = pair.respond(&wire);

        let messages = send(&mut pair.alice, 20, &mut pair.rng, "a");
        let opened: Vec<FirstMessage> = messages
            .iter()
            .map(|(wire, _)| FirstMessage::open(wire, &pair.tag_key).unwrap())
            .collect();

        let before = bob.to_bytes();
        assert_eq!(
            bob.decrypt(opened[15].ratchet_wire(), AAD, NOW)
                .unwrap_err(),
            CryptoError::TooManySkipped
        );
        assert_eq!(&*bob.to_bytes(), &*before);

        assert_eq!(
            &bob.decrypt(opened[9].ratchet_wire(), AAD, NOW).unwrap()[..],
            b"a 9"
        );
        assert_eq!(bob.skipped_keys(), 9);
        assert_eq!(
            &bob.decrypt(opened[15].ratchet_wire(), AAD, NOW).unwrap()[..],
            b"a 15"
        );
        assert_eq!(
            &bob.decrypt(opened[0].ratchet_wire(), AAD, NOW).unwrap()[..],
            b"a 0"
        );
    }
}

/// Найстаріші ключі витісняються, а не блокують сесію.
#[test]
fn skipped_keys_are_evicted_at_the_total_limit() {
    let mut pair = setup(4, b"eviction");
    pair.config.max_skipped_total = 5;
    let wire = pair.alice.encrypt(b"hello", AAD, &mut pair.rng).unwrap();
    let (mut bob, _) = pair.respond(&wire);
    let messages = send(&mut pair.alice, 9, &mut pair.rng, "a");
    let open = |index: usize, tag: &TagKey| -> FirstMessage {
        FirstMessage::open(&messages[index].0, tag).unwrap()
    };

    bob.decrypt(open(8, &pair.tag_key).ratchet_wire(), AAD, NOW)
        .unwrap();
    assert_eq!(bob.skipped_keys(), 5, "лише 5 із 8");
    // Найстаріше витіснено: розшифрувати його вже неможливо.
    assert!(
        bob.decrypt(open(0, &pair.tag_key).ratchet_wire(), AAD, NOW)
            .is_err()
    );
    assert_eq!(
        &bob.decrypt(open(7, &pair.tag_key).ratchet_wire(), AAD, NOW)
            .unwrap()[..],
        b"a 7"
    );
}

/// Ключі пропущених повідомлень не живуть довше за максимальний TTL bundle.
#[test]
fn skipped_keys_expire() {
    let (mut alice, mut bob, mut rng) = Pair::established(4, b"expiry");
    let messages = send(&mut alice, 3, &mut rng, "a");
    deliver_in_order(&mut bob, &messages, &[2]);
    assert_eq!(bob.skipped_keys(), 2);

    bob.expire_skipped(NOW + SKIPPED_KEY_TTL_SECONDS - 1);
    assert_eq!(bob.skipped_keys(), 2, "ще не минуло");
    bob.expire_skipped(NOW + SKIPPED_KEY_TTL_SECONDS);
    assert_eq!(bob.skipped_keys(), 0);
    assert!(
        bob.decrypt(&messages[0].0, AAD, NOW + SKIPPED_KEY_TTL_SECONDS)
            .is_err()
    );
}

/// Сесія переживає збереження і відновлення стану між будь-якими двома діями.
#[test]
fn state_survives_persistence_between_any_two_actions() {
    for k in KS {
        let (alice, bob, mut rng) = Pair::established(k, b"persistence");
        let (mut alice, mut bob) = (Some(alice), Some(bob));
        let persist = |slot: &mut Option<Session>| {
            let bytes = slot.take().unwrap().to_bytes();
            *slot = Some(Session::from_bytes(&bytes).unwrap());
        };
        for round in 0..(2 * k + 2) {
            let plaintext = format!("message {round}");
            let wire = alice
                .as_mut()
                .unwrap()
                .encrypt(plaintext.as_bytes(), AAD, &mut rng)
                .unwrap();
            persist(&mut alice);
            persist(&mut bob);
            let opened = bob.as_mut().unwrap().decrypt(&wire, AAD, NOW).unwrap();
            assert_eq!(&opened[..], plaintext.as_bytes());
            persist(&mut bob);
            let wire = bob
                .as_mut()
                .unwrap()
                .encrypt(plaintext.as_bytes(), AAD, &mut rng)
                .unwrap();
            persist(&mut bob);
            persist(&mut alice);
            alice.as_mut().unwrap().decrypt(&wire, AAD, NOW).unwrap();
            persist(&mut alice);
        }
    }
}

/// Обов'язкова вимога власника: копія стану через K кроків перестає розшифровувати.
/// Модель розширюється на зламаний X25519 у `ratchet::tests`.
#[test]
fn copy_of_state_loses_access_after_ratchet_steps() {
    for k in KS {
        let (mut alice, mut bob, mut rng) = Pair::established(k, b"state copy");
        // Компрометація: зловмисник має повну копію стану A.
        let stolen = alice.to_bytes();

        // Поки ланцюг той самий, копія читає: тест справді перевіряє компрометацію.
        let reply = bob.encrypt(b"before", AAD, &mut rng).unwrap();
        let mut copy = Session::from_bytes(&stolen).unwrap();
        assert_eq!(&copy.decrypt(&reply, AAD, NOW).unwrap()[..], b"before");
        alice.decrypt(&reply, AAD, NOW).unwrap();

        // K кроків ratchet між справжніми сторонами, плюс запас на чергування напрямків.
        let mut last_to_alice = Vec::new();
        for _ in 0..(k + 2) {
            let wire = alice.encrypt(b"a", AAD, &mut rng).unwrap();
            bob.decrypt(&wire, AAD, NOW).unwrap();
            last_to_alice = bob.encrypt(b"after", AAD, &mut rng).unwrap();
            alice.decrypt(&last_to_alice, AAD, NOW).unwrap();
        }

        let mut copy = Session::from_bytes(&stolen).unwrap();
        assert!(copy.decrypt(&last_to_alice, AAD, NOW).is_err(), "K = {k}");
    }
}

/// Накладні витрати за K: кількість байтів понад відкритий текст у чергуванні сторін.
#[test]
fn overhead_by_k() {
    const CHAINS: usize = 24;
    println!("K | ланцюгів | без PQ, B | ek, B | ct, B | ek+ct, B");
    for k in KS {
        let (mut alice, mut bob, mut rng) = Pair::established(k, b"overhead");
        let mut sizes = Vec::new();
        for round in 0..CHAINS {
            let (sender, receiver) = if round % 2 == 0 {
                (&mut alice, &mut bob)
            } else {
                (&mut bob, &mut alice)
            };
            let wire = sender.encrypt(b"", AAD, &mut rng).unwrap();
            receiver.decrypt(&wire, AAD, NOW).unwrap();
            sizes.push(wire.len());
        }
        let count = |value: usize| sizes.iter().filter(|&&size| size == value).count();
        let (plain, ek, ct, both) = (99, 99 + 1216, 99 + 1120, 99 + 2336);
        assert_eq!(
            count(plain) + count(ek) + count(ct) + count(both),
            CHAINS,
            "K = {k}: {sizes:?}"
        );
        println!(
            "{k} | {CHAINS} | {} | {} | {} | {}",
            count(plain),
            count(ek),
            count(ct),
            count(both)
        );
        // Лише K = 1 кладе обидва поля в один ланцюг.
        assert_eq!(count(both) > 0, k == 1, "K = {k}");
    }
}

/// Розмір першого повідомлення за формами `SenderForm`.
#[test]
fn first_message_sizes() {
    for (form, expected) in [
        (SenderForm::NodeIdOnly, 2442),
        (SenderForm::FullIdentity, 5642),
    ] {
        let mut rng = TestRng::new(b"first size");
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
        let mut session =
            Session::initiate(&alice, &card, SessionConfig::default(), form, &mut rng).unwrap();
        let wire = session.encrypt(b"", AAD, &mut rng).unwrap();
        assert_eq!(wire.len(), expected, "{form:?}");
    }
}

#[derive(Clone, Debug)]
enum Action {
    Send { from_alice: bool },
    Deliver(prop::sample::Index),
    Duplicate(prop::sample::Index),
    Drop(prop::sample::Index),
    Tamper(prop::sample::Index),
    Persist,
}

fn action() -> impl Strategy<Value = Action> {
    prop_oneof![
        5 => any::<bool>().prop_map(|from_alice| Action::Send { from_alice }),
        6 => any::<prop::sample::Index>().prop_map(Action::Deliver),
        1 => any::<prop::sample::Index>().prop_map(Action::Duplicate),
        1 => any::<prop::sample::Index>().prop_map(Action::Drop),
        1 => any::<prop::sample::Index>().prop_map(Action::Tamper),
        1 => Just(Action::Persist),
    ]
}

struct InFlight {
    from_alice: bool,
    wire: Vec<u8>,
    plaintext: Vec<u8>,
    first: bool,
    delivered: bool,
}

/// Модель: довільна послідовність надсилань, затримок, втрат, дублікатів, підмін і збережень.
/// Усе доставлене збігається з надісланим, кожне читається один раз, стан не ламається.
fn run_model(k: u32, seed: u64, actions: &[Action]) -> Result<(), TestCaseError> {
    let Pair {
        mut alice,
        bob_identity,
        mut pool,
        tag_key,
        mut rng,
        config,
    } = setup(k, &seed.to_le_bytes());
    let mut bob: Option<Session> = None;
    let mut net: Vec<InFlight> = Vec::new();
    let mut counter = 0u64;

    for action in actions {
        match action {
            Action::Send { from_alice } => {
                counter += 1;
                let plaintext = counter.to_le_bytes().repeat((counter % 5) as usize);
                if *from_alice {
                    let first = alice.awaiting_reply();
                    let wire = alice.encrypt(&plaintext, AAD, &mut rng).unwrap();
                    net.push(InFlight {
                        from_alice: true,
                        wire,
                        plaintext,
                        first,
                        delivered: false,
                    });
                } else if let Some(bob) = &mut bob {
                    let wire = bob.encrypt(&plaintext, AAD, &mut rng).unwrap();
                    net.push(InFlight {
                        from_alice: false,
                        wire,
                        plaintext,
                        first: false,
                        delivered: false,
                    });
                }
            }
            Action::Deliver(index) | Action::Duplicate(index) => {
                if net.is_empty() {
                    continue;
                }
                let index = index.index(net.len());
                let message = &mut net[index];
                // Прочитане лишається в мережі: його може повторно доставити будь-яка дія.
                let duplicate = message.delivered;
                let state_before = if message.from_alice {
                    bob.as_ref().map(Session::to_bytes)
                } else {
                    Some(alice.to_bytes())
                };
                let result = if message.from_alice {
                    if message.first {
                        let opened = FirstMessage::open(&message.wire, &tag_key).unwrap();
                        match &mut bob {
                            Some(session) => {
                                prop_assert_eq!(session.init_id(), opened.init_id());
                                session.decrypt(opened.ratchet_wire(), AAD, NOW)
                            }
                            None => {
                                let responded = Session::respond(
                                    &bob_identity,
                                    &mut pool,
                                    &opened,
                                    |_| None,
                                    AAD,
                                    config,
                                    NOW,
                                )
                                .unwrap();
                                bob = Some(responded.session);
                                Ok(responded.plaintext)
                            }
                        }
                    } else {
                        bob.as_mut().unwrap().decrypt(&message.wire, AAD, NOW)
                    }
                } else {
                    alice.decrypt(&message.wire, AAD, NOW)
                };
                if duplicate {
                    // Replay, доки ключі заголовка ланцюга збережено, інакше Aead: їх стерто
                    // заради forward secrecy. В обох випадках повтор не змінює стан.
                    let error = result.unwrap_err();
                    prop_assert!(
                        matches!(error, CryptoError::Replay | CryptoError::Aead),
                        "{:?}",
                        error
                    );
                    let state_after = if message.from_alice {
                        bob.as_ref().map(Session::to_bytes)
                    } else {
                        Some(alice.to_bytes())
                    };
                    prop_assert_eq!(state_before, state_after);
                } else {
                    prop_assert_eq!(&result.unwrap()[..], &message.plaintext[..]);
                    message.delivered = true;
                }
            }
            Action::Drop(index) => {
                if !net.is_empty() {
                    net.remove(index.index(net.len()));
                }
            }
            Action::Tamper(index) => {
                if net.is_empty() {
                    continue;
                }
                let message = &net[index.index(net.len())];
                let mut bad = message.wire.clone();
                let position = bad.len() - 1 - (counter as usize % 16);
                bad[position] ^= 1;
                if message.from_alice {
                    if let Some(session) = &mut bob {
                        let before = session.to_bytes();
                        let wire = if message.first {
                            FirstMessage::open(&bad, &tag_key)
                                .map(|first| first.ratchet_wire().to_vec())
                                .unwrap_or_default()
                        } else {
                            bad
                        };
                        prop_assert!(session.decrypt(&wire, AAD, NOW).is_err());
                        prop_assert_eq!(&*session.to_bytes(), &*before);
                    }
                } else {
                    let before = alice.to_bytes();
                    prop_assert!(alice.decrypt(&bad, AAD, NOW).is_err());
                    prop_assert_eq!(&*alice.to_bytes(), &*before);
                }
            }
            Action::Persist => {
                alice = Session::from_bytes(&alice.to_bytes()).unwrap();
                if let Some(session) = bob.take() {
                    bob = Some(Session::from_bytes(&session.to_bytes()).unwrap());
                }
            }
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
        ..ProptestConfig::default()
    })]

    #[test]
    fn model_k1(seed: u64, actions in proptest::collection::vec(action(), 0..80)) {
        run_model(1, seed, &actions)?;
    }

    #[test]
    fn model_k2(seed: u64, actions in proptest::collection::vec(action(), 0..80)) {
        run_model(2, seed, &actions)?;
    }

    #[test]
    fn model_k4(seed: u64, actions in proptest::collection::vec(action(), 0..80)) {
        run_model(4, seed, &actions)?;
    }

    #[test]
    fn model_k8(seed: u64, actions in proptest::collection::vec(action(), 0..80)) {
        run_model(8, seed, &actions)?;
    }
}
