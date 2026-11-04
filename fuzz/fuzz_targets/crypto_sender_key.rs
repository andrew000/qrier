//! Розбір розсилки й стану Sender Keys, довільні пакети, а також зловмисний власник ланцюга, який
//! підписує довільні лічильник і шифротекст. Без паніки, у разі помилки стан не змінюється.

#![no_main]

mod common;

use std::sync::OnceLock;

use common::{AAD, Input, NOW, TestRng, patched};
use ed25519_dalek::Signer as _;
use libfuzzer_sys::fuzz_target;
use qrier_crypto::sender_keys::chain_id_of;
use qrier_crypto::{SenderKeyChain, SenderKeyDistribution, SenderKeyReceiver};

const KEY_LEN: usize = 32;

struct Fixture {
    distribution: Vec<u8>,
    chain_state: Vec<u8>,
    receiver_state: Vec<u8>,
    chain_id: [u8; 16],
    signing: ed25519_dalek::SigningKey,
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let fixture = FIXTURE.get_or_init(|| {
        let mut rng = TestRng::new(b"sender key fixture");
        let chain = SenderKeyChain::generate(&mut rng);
        let distribution = chain.distribution().to_bytes().to_vec();
        let parsed = SenderKeyDistribution::from_bytes(&distribution).unwrap();
        let receiver = SenderKeyReceiver::from_distribution(&parsed);
        let chain_state = chain.to_bytes().to_vec();
        // Зерно ключа підпису є останнім полем стану.
        let seed: [u8; KEY_LEN] = chain_state[chain_state.len() - KEY_LEN..]
            .try_into()
            .unwrap();
        Fixture {
            distribution,
            chain_id: *chain.chain_id(),
            chain_state,
            receiver_state: receiver.to_bytes().to_vec(),
            signing: ed25519_dalek::SigningKey::from_bytes(&seed),
        }
    });

    // Розбір довільних і змінених даних.
    let _ = chain_id_of(data);
    let _ = SenderKeyDistribution::from_bytes(data);
    let _ = SenderKeyChain::from_bytes(data);
    let _ = SenderKeyReceiver::from_bytes(data);
    let _ = SenderKeyDistribution::from_bytes(&patched(&fixture.distribution, data));
    if let Ok(mut chain) = SenderKeyChain::from_bytes(&patched(&fixture.chain_state, data)) {
        let _ = chain.encrypt(data, AAD);
    }
    if let Ok(mut receiver) = SenderKeyReceiver::from_bytes(&patched(&fixture.receiver_state, data))
    {
        let _ = receiver.decrypt(data, AAD, NOW);
    }

    // Довільний пакет.
    let mut receiver = SenderKeyReceiver::from_bytes(&fixture.receiver_state).unwrap();
    let before = receiver.to_bytes();
    assert!(receiver.decrypt(data, AAD, NOW).is_err());
    assert_eq!(&*receiver.to_bytes(), &*before);

    // Зловмисний власник ланцюга: підпис чинний, вміст довільний. Послідовність пакетів.
    let mut input = Input(data);
    while !input.rest().is_empty() {
        let counter = input.u32();
        let length = usize::from(input.byte());
        let mut ciphertext = vec![0u8; length];
        input.fill(&mut ciphertext);

        let mut wire = Vec::with_capacity(20 + length + 64);
        wire.extend_from_slice(&fixture.chain_id);
        wire.extend_from_slice(&counter.to_le_bytes());
        wire.extend_from_slice(&ciphertext);
        let signature = fixture.signing.sign(&wire);
        wire.extend_from_slice(&signature.to_bytes());

        // Шифротекст без ключа повідомлення не проходить AEAD: стан не змінюється.
        let before = receiver.to_bytes();
        assert!(receiver.decrypt(&wire, AAD, NOW).is_err());
        assert_eq!(&*receiver.to_bytes(), &*before);
    }
});
