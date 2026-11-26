//! Власні KAT конструкцій Qrier: комбайнер, гібридний підпис, Node ID, початок сесії, ratchet,
//! теги, Sender Keys, PoW, PIN-слоти.
//!
//! Виявляють випадкову зміну формату, але не є незалежною перевіркою правильності:
//! файли створює `examples/gen_qrier_kats.rs` із цього самого коду.

use qrier_crypto::pin_slots::{CLAIM_LEN, MAX_MEM_KIB, MIN_MEM_KIB};
use qrier_crypto::{
    AckCommit, AckSecret, ContactCommitment, CryptoError, Epoch, FirstMessage, HybridCiphertext,
    HybridKemSecretKey, HybridSignature, IdentityKeys, IdentityPublic, PowParams, PreKeyBundle,
    PreKeyPool, SenderForm, SenderKeyChain, SenderKeyDistribution, SenderKeyReceiver, Session,
    SessionConfig, SigDomain, SlotFile, SlotKind, SlotParams, TagKey, pow_solve, pow_verify,
};
use serde_json::Value;

#[path = "../src/test_rng.rs"]
mod test_rng;
use test_rng::TestRng;

fn cases(text: &str) -> Vec<Value> {
    let document: Value = serde_json::from_str(text).unwrap();
    let cases = document.as_array().unwrap().clone();
    assert!(cases.len() >= 3);
    cases
}

fn bytes(case: &Value, name: &str) -> Vec<u8> {
    hex::decode(case[name].as_str().unwrap()).unwrap()
}

#[test]
fn hybrid_kem() {
    for case in cases(include_str!("vectors/qrier-hybrid-kem-v1.json")) {
        let seed: [u8; HybridKemSecretKey::SEED_LEN] = bytes(&case, "key_seed").try_into().unwrap();
        let key = HybridKemSecretKey::from_seed(&seed);
        assert_eq!(
            &key.public_key().to_bytes()[..],
            &bytes(&case, "public_key")[..]
        );

        // Декапсуляція зафіксованого ciphertext не залежить від випадковості.
        let ciphertext = HybridCiphertext::from_bytes(&bytes(&case, "ciphertext")).unwrap();
        assert_eq!(
            &key.decapsulate(&ciphertext).unwrap().as_bytes()[..],
            &bytes(&case, "shared_secret")[..]
        );

        let rng_seed = case["rng_seed"].as_str().unwrap();
        let (fresh_ciphertext, secret) = key
            .public_key()
            .encapsulate(&mut TestRng::new(rng_seed.as_bytes()))
            .unwrap();
        assert_eq!(fresh_ciphertext, ciphertext);
        assert_eq!(&secret.as_bytes()[..], &bytes(&case, "shared_secret")[..]);
    }
}

#[test]
fn hybrid_signature() {
    for case in cases(include_str!("vectors/qrier-hybrid-sig-v1.json")) {
        let seed: [u8; IdentityKeys::SEED_LEN] = bytes(&case, "identity_seed").try_into().unwrap();
        let identity = IdentityKeys::from_seed(&seed);
        let domain = match case["domain"].as_str().unwrap() {
            "PreKeyBundle" => SigDomain::PreKeyBundle,
            "GroupOp" => SigDomain::GroupOp,
            "ChannelPost" => SigDomain::ChannelPost,
            other => panic!("невідомий домен {other}"),
        };
        let message = bytes(&case, "message");

        assert_eq!(
            &identity.public().to_bytes()[..],
            &bytes(&case, "public")[..]
        );
        assert_eq!(
            &identity.node_id().as_bytes()[..],
            &bytes(&case, "node_id")[..]
        );

        // Перевірка зафіксованого підпису через незалежно розібраний публічний ключ.
        let public = IdentityPublic::from_bytes(&bytes(&case, "public")).unwrap();
        let signature = HybridSignature::from_bytes(&bytes(&case, "signature")).unwrap();
        public.verify(domain, &message, &signature).unwrap();

        let rng_seed = case["rng_seed"].as_str().unwrap();
        let fresh = identity
            .sign(domain, &message, &mut TestRng::new(rng_seed.as_bytes()))
            .unwrap();
        assert_eq!(fresh, signature);
    }
}

fn list(case: &Value, name: &str) -> Vec<Vec<u8>> {
    case[name]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| hex::decode(item.as_str().unwrap()).unwrap())
        .collect()
}

#[test]
fn tags_and_ack_commit() {
    for case in cases(include_str!("vectors/qrier-tags-v1.json")) {
        let key: [u8; TagKey::LEN] = bytes(&case, "key").try_into().unwrap();
        let key = TagKey::from_bytes(&key);
        let epoch = Epoch::from_unix(case["unix_seconds"].as_u64().unwrap());
        assert_eq!(epoch.index(), case["epoch"].as_u64().unwrap());
        assert_eq!(
            &key.dest_tag(epoch).as_bytes()[..],
            &bytes(&case, "dest_tag")[..]
        );
        assert_eq!(
            &key.route_hint(epoch).as_bytes()[..],
            &bytes(&case, "route_hint")[..]
        );
        assert_eq!(
            &key.first_contact_tag(epoch).as_bytes()[..],
            &bytes(&case, "first_contact_tag")[..]
        );
        let window: Vec<Vec<u8>> = key
            .window(epoch)
            .iter()
            .map(|t| t.as_bytes().to_vec())
            .collect();
        assert_eq!(window, list(&case, "window"));
        let hints: Vec<Vec<u8>> = key
            .route_hint_window(epoch)
            .iter()
            .map(|t| t.as_bytes().to_vec())
            .collect();
        assert_eq!(hints, list(&case, "route_hint_window"));

        let secret: [u8; AckSecret::LEN] = bytes(&case, "ack_secret").try_into().unwrap();
        let commit: [u8; AckCommit::LEN] = bytes(&case, "ack_commit").try_into().unwrap();
        assert!(AckSecret::verify(&secret, &AckCommit::from_bytes(commit)));
        assert_eq!(AckSecret::from_bytes(&secret).commit().as_bytes(), &commit);
    }
}

#[test]
fn sender_keys() {
    for case in cases(include_str!("vectors/qrier-sender-key-v1.json")) {
        let aad = bytes(&case, "aad");
        let plaintexts = list(&case, "plaintexts");
        let wires = list(&case, "wires");

        // Відправник відтворює зафіксовані байти: випадковість є лише у створенні ланцюга.
        let rng_seed = case["rng_seed"].as_str().unwrap();
        let mut chain = SenderKeyChain::generate(&mut TestRng::new(rng_seed.as_bytes()));
        assert_eq!(
            &chain.distribution().to_bytes()[..],
            &bytes(&case, "distribution")[..]
        );
        for (plaintext, wire) in plaintexts.iter().zip(&wires) {
            assert_eq!(&chain.encrypt(plaintext, &aad).unwrap(), wire);
        }

        // Отримувач приймає зафіксовані байти у зворотному порядку.
        let distribution =
            SenderKeyDistribution::from_bytes(&bytes(&case, "distribution")).unwrap();
        let mut receiver = SenderKeyReceiver::from_distribution(&distribution);
        for (plaintext, wire) in plaintexts.iter().zip(&wires).rev() {
            assert_eq!(
                &receiver.decrypt(wire, &aad, 1_800_000_000).unwrap()[..],
                &plaintext[..]
            );
        }
    }
}

#[test]
fn proof_of_work() {
    for case in cases(include_str!("vectors/qrier-pow-v1.json")) {
        let challenge: [u8; 32] = bytes(&case, "challenge").try_into().unwrap();
        let nonce: [u8; 8] = bytes(&case, "nonce").try_into().unwrap();
        let params = PowParams {
            mem_kib: u32::try_from(case["mem_kib"].as_u64().unwrap()).unwrap(),
            iterations: u32::try_from(case["iterations"].as_u64().unwrap()).unwrap(),
            difficulty_bits: u8::try_from(case["difficulty_bits"].as_u64().unwrap()).unwrap(),
        };
        pow_verify(&challenge, &nonce, params).unwrap();
        let start = case["start"].as_u64().unwrap();
        assert_eq!(
            pow_solve(&challenge, params, start, 100_000).unwrap(),
            nonce
        );
    }
}

fn slot_kind(name: &str) -> SlotKind {
    match name {
        "Profile" => SlotKind::Profile,
        "Nuke" => SlotKind::Nuke,
        other => panic!("невідомий вид {other}"),
    }
}

/// Файли версій 1 і 2 (до заміни криптографії 2026-11-25) розбираються, але жоден їхній PIN нічого не
/// відкриває: та сама відповідь, що й на неправильний PIN (рішення власника 2026-11-19 і 2026-11-25, п. 7).
#[test]
fn old_version_files_open_with_no_pin() {
    for (vectors, version) in [
        (include_str!("vectors/qrier-pin-slots-v1.json"), 1),
        (include_str!("vectors/qrier-pin-slots-v1-r2.json"), 1),
        (include_str!("vectors/qrier-pin-slots-v2.json"), 2),
    ] {
        for case in cases(vectors) {
            let pepper: [u8; 32] = bytes(&case, "pepper").try_into().unwrap();
            let fixed = bytes(&case, "file");
            assert_eq!(fixed[0], version);
            let file = SlotFile::from_bytes(&fixed).unwrap();
            assert_eq!(&file.to_bytes()[..], &fixed[..]);
            for record in case["records"].as_array().unwrap() {
                assert_eq!(
                    file.unlock(&bytes(record, "pin"), &pepper).unwrap_err(),
                    CryptoError::WrongPin
                );
            }
        }
    }
}

#[test]
fn pin_slots() {
    for case in cases(include_str!("vectors/qrier-pin-slots-v3.json")) {
        let pepper: [u8; 32] = bytes(&case, "pepper").try_into().unwrap();
        let fixed = bytes(&case, "file");
        assert_eq!(fixed.len(), SlotFile::LEN);
        assert_eq!(fixed[0], 3);
        let records = case["records"].as_array().unwrap();

        // Зафіксований файл відкривається кожним живим PIN; замінений — як неправильний.
        let file = SlotFile::from_bytes(&fixed).unwrap();
        for record in records {
            let opened = file.unlock(&bytes(record, "pin"), &pepper).unwrap();
            assert_eq!(opened.kind(), slot_kind(record["kind"].as_str().unwrap()));
            assert_eq!(u64::from(opened.slot()), record["slot"].as_u64().unwrap());
            assert_eq!(
                &opened.profile_key().as_bytes()[..],
                &bytes(record, "profile_key")[..]
            );
            assert_eq!(&opened.claim()[..], &bytes(record, "claim")[..]);
        }
        for dead in case["dead"].as_array().unwrap() {
            let pin = hex::decode(dead.as_str().unwrap()).unwrap();
            assert_eq!(
                file.unlock(&pin, &pepper).unwrap_err(),
                CryptoError::WrongPin
            );
        }
        assert_eq!(
            file.unlock(b"not a pin", &pepper).unwrap_err(),
            CryptoError::WrongPin
        );

        // Ті самі кроки з тією самою випадковістю відтворюють файл байт-у-байт.
        let params = SlotParams {
            mem_kib: u32::try_from(case["mem_kib"].as_u64().unwrap()).unwrap(),
            iterations: u32::try_from(case["iterations"].as_u64().unwrap()).unwrap(),
            parallelism: u8::try_from(case["parallelism"].as_u64().unwrap()).unwrap(),
        };
        let mut rng = TestRng::new(case["rng_seed"].as_str().unwrap().as_bytes());
        let (mut rebuilt, _) =
            SlotFile::create(&bytes(&case, "first"), &pepper, params, &mut rng).unwrap();
        for step in case["steps"].as_array().unwrap() {
            let session = rebuilt.unlock(&bytes(step, "by"), &pepper).unwrap();
            let pin = bytes(step, "pin");
            if step["action"] == "peer" {
                let claim: [u8; CLAIM_LEN] = bytes(step, "claim").try_into().unwrap();
                rebuilt
                    .replace_peer(&session, &pin, &pepper, &claim, &mut rng)
                    .unwrap();
            } else {
                rebuilt.set_nuke(&session, &pin, &pepper, &mut rng).unwrap();
            }
        }
        assert_eq!(&rebuilt.to_bytes()[..], &fixed[..]);
    }
}

/// Робочі межі пам'яті, які модульні тести не бачать: там нижня межа знижена заради швидкості.
#[test]
fn pin_slots_production_memory_limits() {
    assert_eq!(MIN_MEM_KIB, 16 * 1024);
    let case = &cases(include_str!("vectors/qrier-pin-slots-v3.json"))[0];
    let fixed = bytes(case, "file");
    for bad in [MIN_MEM_KIB - 1, MAX_MEM_KIB + 1] {
        let mut patched = fixed.clone();
        patched[1..5].copy_from_slice(&bad.to_le_bytes());
        assert_eq!(
            SlotFile::from_bytes(&patched).unwrap_err(),
            CryptoError::InvalidEncoding
        );
    }
    let params = SlotParams {
        mem_kib: MIN_MEM_KIB - 1,
        iterations: 1,
        parallelism: 1,
    };
    let mut rng = TestRng::new(b"production limit");
    assert_eq!(
        SlotFile::create(b"123456", &[0u8; 32], params, &mut rng).unwrap_err(),
        CryptoError::InvalidEncoding
    );
}

/// Початок сесії і перший крок ratchet: стан відтворюється з зерен, а зафіксовані байти
/// приймаються незалежно від випадковості.
#[test]
fn session_init_and_first_ratchet_step() {
    let inits = cases(include_str!("vectors/qrier-session-init-v1.json"));
    let ratchets = cases(include_str!("vectors/qrier-ratchet-v1.json"));

    for (init, ratchet) in inits.iter().zip(&ratchets) {
        let alice_seed: [u8; IdentityKeys::SEED_LEN] =
            bytes(init, "alice_seed").try_into().unwrap();
        let bob_seed: [u8; IdentityKeys::SEED_LEN] = bytes(init, "bob_seed").try_into().unwrap();
        let tag_bytes: [u8; TagKey::LEN] = bytes(init, "tag_key").try_into().unwrap();
        let route_bytes: [u8; TagKey::LEN] = bytes(init, "route_key").try_into().unwrap();
        let text = |case: &Value, name: &str| case[name].as_str().unwrap().to_owned();
        let number = |name: &str| init[name].as_u64().unwrap();

        let alice = IdentityKeys::from_seed(&alice_seed);
        let bob = IdentityKeys::from_seed(&bob_seed);
        let tag = TagKey::from_bytes(&tag_bytes);
        let aad = bytes(init, "aad");
        let now = number("now");
        let config = SessionConfig {
            kem_every_k: u32::try_from(number("kem_every_k")).unwrap(),
            ..SessionConfig::default()
        };
        let form = match init["sender_form"].as_str().unwrap() {
            "NodeIdOnly" => SenderForm::NodeIdOnly,
            "FullIdentity" => SenderForm::FullIdentity,
            other => panic!("невідома форма {other}"),
        };

        // Картка і зобов'язання.
        let pool_rng = text(init, "pool_rng");
        let mut pool = PreKeyPool::new(&mut TestRng::new(pool_rng.as_bytes()));
        let prekey = pool
            .generate_one_time(&mut TestRng::new(pool_rng.as_bytes()))
            .unwrap();
        let card = PreKeyBundle::create(
            &bob,
            &prekey,
            &tag,
            &TagKey::from_bytes(&route_bytes),
            number("expires_at"),
            &mut TestRng::new(text(init, "card_rng").as_bytes()),
        )
        .unwrap();
        assert_eq!(card.to_bytes(), bytes(init, "card"));
        assert_eq!(
            &card.commitment().to_bytes()[..],
            &bytes(init, "commitment")[..]
        );
        let fixed_card = PreKeyBundle::from_bytes(&bytes(init, "card")).unwrap();
        assert!(
            ContactCommitment::from_bytes(&bytes(init, "commitment"))
                .unwrap()
                .matches(&fixed_card)
        );

        // Перше повідомлення A.
        let mut alice_rng = TestRng::new(text(init, "alice_rng").as_bytes());
        let mut alice_session = Session::initiate(
            &alice,
            &fixed_card.verify(now).unwrap(),
            config,
            form,
            &mut alice_rng,
        )
        .unwrap();
        let first_wire = bytes(init, "first_wire");
        assert_eq!(
            alice_session
                .encrypt(&bytes(init, "first_plaintext"), &aad, &mut alice_rng)
                .unwrap(),
            first_wire
        );
        assert_eq!(&alice_session.init_id()[..], &bytes(init, "init_id")[..]);

        // B приймає зафіксовані байти.
        let first = FirstMessage::open(&first_wire, &tag).unwrap();
        assert_eq!(&first.init_id()[..], &bytes(init, "init_id")[..]);
        let known = alice.public().clone();
        let responded =
            Session::respond(&bob, &mut pool, &first, |_| Some(known), &aad, config, now).unwrap();
        assert_eq!(
            &responded.plaintext[..],
            &bytes(init, "first_plaintext")[..]
        );
        assert_eq!(pool.one_time_count(), 0);
        let mut bob_session = responded.session;

        // Перша відповідь B: перший крок ratchet.
        let mut bob_rng = TestRng::new(text(ratchet, "bob_rng").as_bytes());
        let reply_wire = bytes(ratchet, "reply_wire");
        assert_eq!(
            bob_session
                .encrypt(&bytes(ratchet, "reply_plaintext"), &aad, &mut bob_rng)
                .unwrap(),
            reply_wire
        );
        assert_eq!(
            &alice_session.decrypt(&reply_wire, &aad, now).unwrap()[..],
            &bytes(ratchet, "reply_plaintext")[..]
        );

        // Наступний крок A.
        let second_wire = bytes(ratchet, "second_wire");
        assert_eq!(
            alice_session
                .encrypt(&bytes(ratchet, "second_plaintext"), &aad, &mut alice_rng)
                .unwrap(),
            second_wire
        );
        assert_eq!(
            &bob_session.decrypt(&second_wire, &aad, now).unwrap()[..],
            &bytes(ratchet, "second_plaintext")[..]
        );
    }
}
