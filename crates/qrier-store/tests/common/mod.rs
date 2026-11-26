//! Спільне для інтеграційних тестів сховища.

#![allow(dead_code, unused_imports)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use qrier_bundle::{
    AckProof, Body, Bundle, BundleParams, Envelope, Flags, Kind, SizeClass, pad, unpad,
};
use qrier_crypto::tags::DestTag;
use qrier_crypto::{
    AckSecret, FirstMessage, IdentityKeys, PreKeyBundle, PreKeyPool, SenderForm, Session,
    SessionConfig, TagKey,
};
use qrier_store::{Delivered, Delivery, Outgoing, OwnAck, Store, StoreError};
use zeroize::Zeroizing;

#[path = "../../../qrier-crypto/src/test_rng.rs"]
pub mod test_rng;
pub use test_rng::TestRng;

pub const NOW: u64 = 1_800_000_000;
pub const KEY_A: [u8; 32] = [0xa1; 32];
pub const KEY_B: [u8; 32] = [0xb2; 32];

/// Тимчасовий каталог, що видаляється разом зі значенням.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        // Мітка буває назвою точки падіння (`duress:after_head`), а символи `<>:"/\|?*` Windows у
        // назвах файлів не допускає: «The directory name is invalid» (os error 267).
        let label: String = label
            .chars()
            .map(|c| if "<>:\"/\\|?*".contains(c) { '-' } else { c })
            .collect();
        let path = std::env::temp_dir().join(format!(
            "qrier-store-{label}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Чи дочірній процес завершився через `std::process::abort` у точці падіння. На Unix це сигнал `SIGABRT`
/// без коду виходу. На Windows `abort` іде через `__fastfail`, і процес завершується з кодом
/// `STATUS_STACK_BUFFER_OVERRUN` (`0xC0000409`): коду виходу не бракує, тож перевірка `code() == None` там
/// хибна. Властивість та сама — процес обірвано в точці падіння, без розгортання стеку й без деструкторів.
#[allow(dead_code)]
pub fn aborted(status: &std::process::ExitStatus) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal() == Some(6)
    }
    #[cfg(windows)]
    {
        // Порівняння бітів коду NTSTATUS: `0xC0000409` як `i32`.
        status.code() == Some(i32::from_ne_bytes(0xC000_0409_u32.to_ne_bytes()))
    }
}

/// Заповнює буфер відтворюваними байтами.
pub fn rand_fill(rng: &mut TestRng, out: &mut [u8]) {
    let Ok(()) = rand_core::TryRng::try_fill_bytes(rng, out);
}

/// Секрет ACK із номера: той самий номер дає той самий секрет.
pub fn secret(seed: u64) -> AckSecret {
    let mut bytes = [0u8; 32];
    rand_fill(&mut TestRng::new(&seed.to_le_bytes()), &mut bytes);
    AckSecret::from_bytes(&bytes)
}

/// Опис тестового bundle.
#[derive(Clone, Copy, Debug)]
pub struct Spec {
    /// Номер, з якого виводяться випадкові поля.
    pub seed: u64,
    /// Номер секрету ACK. Варіанти мають той самий номер.
    pub secret: u64,
    pub class: SizeClass,
    pub created_at: u64,
    pub ttl: u32,
    pub no_relay: bool,
}

impl Spec {
    pub const fn new(seed: u64, secret: u64) -> Self {
        Self {
            seed,
            secret,
            class: SizeClass::K1,
            created_at: NOW,
            ttl: 7 * 86_400,
            no_relay: false,
        }
    }
}

/// Будує чинний bundle `direct`.
pub fn bundle(spec: Spec) -> Bundle {
    bundle_of_kind(spec, Kind::Direct)
}

/// Будує чинний bundle заданого виду. Вид `ack` будує лише [`ack_bundle`].
pub fn bundle_of_kind(spec: Spec, kind: Kind) -> Bundle {
    let mut rng = TestRng::new(&spec.seed.to_le_bytes());
    let mut tag = [0u8; 16];
    rand_fill(&mut rng, &mut tag);
    let prepared = BundleParams {
        kind,
        flags: if spec.no_relay {
            Flags::NO_RELAY
        } else {
            Flags::NONE
        },
        dest_tag: DestTag::from_bytes(tag),
        route_hint: None,
        ack_commit: Some(secret(spec.secret).commit()),
        created_at: spec.created_at,
        ttl: spec.ttl,
        priority: 3,
        size_class: spec.class,
    }
    .prepare(&mut rng)
    .unwrap();
    let mut payload = vec![0u8; prepared.payload_capacity()];
    rand_fill(&mut rng, &mut payload);
    prepared.seal(payload, &mut rng).unwrap()
}

/// Доказ для секрету з цим номером.
pub fn proof(secret_seed: u64) -> AckProof {
    AckProof::from_secret(&secret(secret_seed))
}

/// Bundle підтвердження для секрету з цим номером.
pub fn ack_bundle(secret_seed: u64, created_at: u64) -> Bundle {
    let mut rng = TestRng::new(&secret_seed.to_le_bytes());
    let mut tag = [0u8; 16];
    rand_fill(&mut rng, &mut tag);
    proof(secret_seed)
        .to_bundle(DestTag::from_bytes(tag), created_at, 2 * 86_400, &mut rng)
        .unwrap()
}

/// Мітка peer із номера.
pub const fn label(number: u8) -> qrier_store::PeerLabel {
    qrier_store::PeerLabel([number; 16])
}

/// Секрет ACK, поля повідомлення і тіло. `Message` належить `qrier-core`, тому тести мають власний
/// найпростіший формат: `lamport (8) ‖ sent_at (8) ‖ номер секрету (8) ‖ тіло`.
#[derive(Clone, Copy, Debug)]
pub struct Text<'a> {
    pub lamport: u64,
    pub sent_at: u64,
    pub secret: u64,
    pub body: &'a [u8],
}

/// Шифрує повідомлення сесії в bundle найменшого класу, куди воно вміщується.
pub fn seal_text(
    session: &mut Session,
    text: Text<'_>,
    created_at: u64,
    rng: &mut TestRng,
) -> Bundle {
    let mut inner = Vec::with_capacity(24 + text.body.len());
    inner.extend_from_slice(&text.lamport.to_le_bytes());
    inner.extend_from_slice(&text.sent_at.to_le_bytes());
    inner.extend_from_slice(&text.secret.to_le_bytes());
    inner.extend_from_slice(text.body);
    let envelope = Envelope::opaque(secret(text.secret), &inner)
        .to_bytes()
        .unwrap();

    let overhead = session.next_overhead();
    let mut tag = [0u8; 16];
    rand_fill(rng, &mut tag);
    for class in [SizeClass::K1, SizeClass::K4, SizeClass::K16, SizeClass::K64] {
        let prepared = BundleParams {
            kind: Kind::Direct,
            flags: Flags::NONE,
            dest_tag: DestTag::from_bytes(tag),
            route_hint: None,
            ack_commit: Some(secret(text.secret).commit()),
            created_at,
            ttl: 7 * 86_400,
            priority: 3,
            size_class: class,
        }
        .prepare(rng)
        .unwrap();
        let Some(room) = prepared.payload_capacity().checked_sub(overhead) else {
            continue;
        };
        let Ok(padded) = pad(&envelope, room) else {
            continue;
        };
        let wire = session.encrypt(&padded, &prepared.aad(), rng).unwrap();
        return prepared.seal(wire, rng).unwrap();
    }
    panic!("повідомлення не вміщується в жоден клас");
}

/// Розбирає текст, зашифрований [`seal_text`]. Bundle підтвердження детермінований за номером секрету.
pub fn open_text(plaintext: &[u8], now: u64, with_ack: bool) -> Result<Delivered, StoreError> {
    let envelope = Envelope::from_bytes(unpad(plaintext).map_err(StoreError::Bundle)?)
        .map_err(StoreError::Bundle)?;
    let Body::Opaque(inner) = &envelope.body else {
        return Err(StoreError::InvalidArgument("body"));
    };
    let field = |at: usize| u64::from_le_bytes(inner[at..at + 8].try_into().unwrap());
    let ack = with_ack.then(|| OwnAck {
        proof: AckProof::from_secret(&envelope.ack_secret),
        bundle: ack_bundle(field(16), now),
        copies: 1,
    });
    Ok(Delivered {
        lamport: field(0),
        sent_at: field(8),
        body: Zeroizing::new(inner[24..].to_vec()),
        ack,
    })
}

/// Власне повідомлення вузла: той самий формат, новий секрет за номером.
pub fn own_outgoing(
    session: &mut Session,
    lamport: u64,
    now: u64,
    secret_seed: u64,
    rng: &mut TestRng,
) -> Outgoing {
    let text = Text {
        lamport,
        sent_at: now,
        secret: secret_seed,
        body: b"reply",
    };
    Outgoing {
        bundle: seal_text(session, text, now, rng),
        copies: 4,
    }
}

/// Сторона розмови поза сховищем і картка вузла, що зберігається в сховищі.
pub struct Keys {
    pub me: IdentityKeys,
    pub pool: PreKeyPool,
    pub tag_key: TagKey,
    pub one_time_card: PreKeyBundle,
    pub last_resort_card: PreKeyBundle,
}

/// Детерміновані ключі: дочірній процес тесту падіння відновлює ті самі.
pub fn node_keys(label: &[u8]) -> Keys {
    let mut rng = TestRng::new(label);
    let me = IdentityKeys::generate(&mut rng);
    let mut pool = PreKeyPool::new(&mut rng);
    let tag_key = TagKey::generate(&mut rng);
    let expires = NOW + 10 * 365 * 86_400;
    let one_time = pool.generate_one_time(&mut rng).unwrap();
    let one_time_card = PreKeyBundle::create(
        &me,
        &one_time,
        &tag_key,
        &TagKey::from_bytes(&[0x52; 32]),
        expires,
        &mut rng,
    )
    .unwrap();
    let last_resort = pool.last_resort_public();
    let last_resort_card = PreKeyBundle::create(
        &me,
        &last_resort,
        &tag_key,
        &TagKey::from_bytes(&[0x52; 32]),
        expires,
        &mut rng,
    )
    .unwrap();
    Keys {
        me,
        pool,
        tag_key,
        one_time_card,
        last_resort_card,
    }
}

/// Починає сесію ініціатора за карткою.
pub fn initiate(me: &IdentityKeys, card: &PreKeyBundle, rng: &mut TestRng) -> Session {
    Session::initiate(
        me,
        &card.clone().verify(NOW).unwrap(),
        SessionConfig::default(),
        SenderForm::FullIdentity,
        rng,
    )
    .unwrap()
}

/// Доставляє повідомлення з `Initiation` так, як це зробить викликач.
pub fn deliver_first_text(
    store: &mut Store,
    bundle: &Bundle,
    tag_key: &TagKey,
    now: u64,
) -> Result<Delivery, StoreError> {
    let first = FirstMessage::open(bundle.payload(), tag_key).map_err(StoreError::Crypto)?;
    store.deliver_first(bundle, &first, SessionConfig::default(), now, |_, plain| {
        open_text(plain, now, true)
    })
}
