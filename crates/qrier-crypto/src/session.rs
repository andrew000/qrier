//! Асинхронний початок сесії: гібридний аналог X3DH/PQXDH і обгортка над ratchet.
//!
//! Ініціатор A інкапсулює на identity-ключ і pre-key адресата B, а автентифікується
//! deniable-обміном X25519. Перше повідомлення додатково несе `Initiation`, зашифрований ключем
//! із `first_contact_tag_key`: кур'єр без картки B не може прочитати чи зв'язати повторні
//! надсилання (ADR-0007). Усі повідомлення A до першої відповіді повторюють `Initiation`.
//!
//! **Автентифікація ініціатора лише класична.** Постквантовий підпис A зламав би deniability.
//!
//! # Приклад
//!
//! ```
//! use qrier_crypto::{
//!     FirstMessage, IdentityKeys, PreKeyBundle, PreKeyPool, SenderForm, Session, SessionConfig,
//!     TagKey,
//! };
//! use rand_core::UnwrapErr;
//!
//! let mut rng = UnwrapErr(getrandom::SysRng);
//! let alice = IdentityKeys::generate(&mut rng);
//! let bob = IdentityKeys::generate(&mut rng);
//! let mut pool = PreKeyPool::new(&mut rng);
//! let tag_key = TagKey::generate(&mut rng);
//!
//! // B публікує картку, A її перевіряє.
//! let prekey = pool.generate_one_time(&mut rng)?;
//! let route_key = TagKey::generate(&mut rng);
//! let card = PreKeyBundle::create(&bob, &prekey, &tag_key, &route_key, 2_000_000_000, &mut rng)?;
//! let card = PreKeyBundle::from_bytes(&card.to_bytes())?.verify(1_800_000_000)?;
//!
//! // A надсилає перше повідомлення, B приймає його.
//! let config = SessionConfig::default();
//! let mut a = Session::initiate(&alice, &card, config, SenderForm::FullIdentity, &mut rng)?;
//! let wire = a.encrypt(b"hello", b"", &mut rng)?;
//!
//! let first = FirstMessage::open(&wire, &tag_key)?;
//! let responded = Session::respond(&bob, &mut pool, &first, |_| None, b"", config, 1_800_000_000)?;
//! assert_eq!(&responded.plaintext[..], b"hello");
//! assert_eq!(responded.peer.node_id(), alice.node_id());
//! assert_eq!(pool.one_time_count(), 0);
//! # Ok::<(), qrier_crypto::CryptoError>(())
//! ```
//!
//! Непідписану картку передати до [`Session::initiate`] неможливо:
//!
//! ```compile_fail
//! # use qrier_crypto::*;
//! # fn f(me: &IdentityKeys, card: &PreKeyBundle, rng: &mut impl rand_core::CryptoRng) {
//! let _ = Session::initiate(me, card, SessionConfig::default(), SenderForm::FullIdentity, rng);
//! # }
//! ```

use core::fmt;

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::aead;
use crate::hash::tagged;
use crate::identity::{IdentityKeys, IdentityPublic, NodeId};
use crate::kdf::{
    CONTEXT_INIT_ID, CONTEXT_INIT_WRAP, CONTEXT_SENDER_BOX, CONTEXT_SESSION_KEYS,
    CONTEXT_SESSION_TRANSCRIPT, derive_key, hkdf, key_at, length_mask,
};
use crate::kem::x25519_dh;
use crate::prekey::{PreKeyId, PreKeyKind, PreKeyPool, VerifiedPreKeyBundle};
use crate::ratchet::{MAX_KEM_EVERY_K, Ratchet, RatchetInit, Reader, SessionConfig};
use crate::tags::TagKey;
use crate::xwing::HybridCiphertext;

/// Версія 2: стан ratchet версії 2 і ключі X-Wing (рішення власника 2026-11-25).
const SESSION_VERSION: u8 = 2;
const WRAP_NONCE_LEN: usize = 24;
const WRAP_AAD: &[u8] = b"qrier init v1";
const SENDER_NODE_ID: u8 = 0;
const SENDER_FULL: u8 = 1;
const INNER_FIXED_LEN: usize = PreKeyId::LEN + 2 * HybridCiphertext::LEN;
/// Найдовший відкритий запис про відправника: `k (4) ‖ flag (1) ‖ identity`.
const SENDER_MAX_LEN: usize = 4 + 1 + IdentityPublic::LEN;
const INNER_MAX_LEN: usize = INNER_FIXED_LEN + SENDER_MAX_LEN + aead::TAG_LEN;

/// Як ініціатор називає себе в `Initiation`. Обидві форми зашифровані й видимі лише адресату.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderForm {
    /// Лише Node ID: адресат уже має ключі ініціатора. Менший розмір.
    NodeIdOnly,
    /// Уся публічна ідентичність: адресат може не знати ініціатора (QR відсканував лише один бік).
    FullIdentity,
}

/// Сіль HKDF без природної солі (RFC 5869 §2.2).
const ZERO_SALT: [u8; 32] = [0; 32];

fn init_id_of(ct_1: &HybridCiphertext, ct_2: &HybridCiphertext) -> [u8; 32] {
    tagged(CONTEXT_INIT_ID, &[&ct_1.to_bytes(), &ct_2.to_bytes()])
}

fn wrap_key_of(tag_key: &TagKey) -> Zeroizing<[u8; 32]> {
    derive_key(CONTEXT_INIT_WRAP, &[tag_key.as_bytes()])
}

/// `HKDF(0, ss_1 ‖ ss_2, «session-sender» ‖ node_id_B ‖ prekey_id ‖ init_id)`; `init_id` прив'язує обидва
/// шифротексти.
fn sender_box_key(
    ss_1: &[u8; 32],
    ss_2: &[u8; 32],
    responder: &NodeId,
    prekey_id: &PreKeyId,
    init_id: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf(
        &ZERO_SALT,
        &[ss_1, ss_2],
        &[
            CONTEXT_SENDER_BOX.as_bytes(),
            responder.as_bytes(),
            prekey_id.as_bytes(),
            init_id,
        ],
        &mut key[..],
    );
    key
}

struct SessionKeys {
    root: Zeroizing<[u8; 32]>,
    header_initiator: Zeroizing<[u8; 32]>,
    header_responder: Zeroizing<[u8; 32]>,
    tag_initiator: TagKey,
    tag_responder: TagKey,
}

#[allow(clippy::too_many_arguments)]
fn session_keys(
    ss_1: &[u8; 32],
    ss_2: &[u8; 32],
    dh_initiator: &[u8; 32],
    initiator: &NodeId,
    responder: &NodeId,
    prekey_id: &PreKeyId,
    k: u32,
    ct_1: &HybridCiphertext,
    ct_2: &HybridCiphertext,
) -> SessionKeys {
    // Секрети — у вхід Extract, відкритий прозапис — у `info` (RFC 5869 §3.4: сіль не залежить від входу).
    let transcript = tagged(
        CONTEXT_SESSION_TRANSCRIPT,
        &[
            initiator.as_bytes(),
            responder.as_bytes(),
            prekey_id.as_bytes(),
            &k.to_le_bytes(),
            &ct_1.to_bytes(),
            &ct_2.to_bytes(),
        ],
    );
    let mut material = Zeroizing::new([0u8; 160]);
    hkdf(
        &ZERO_SALT,
        &[ss_1, ss_2, dh_initiator],
        &[CONTEXT_SESSION_KEYS.as_bytes(), &transcript],
        &mut material[..],
    );
    SessionKeys {
        root: key_at(&material, 0),
        header_initiator: key_at(&material, 1),
        header_responder: key_at(&material, 2),
        tag_initiator: TagKey::from_bytes(&key_at(&material, 3)),
        tag_responder: TagKey::from_bytes(&key_at(&material, 4)),
    }
}

fn associated_data(initiator: &NodeId, responder: &NodeId) -> [u8; 64] {
    let mut ad = [0u8; 64];
    ad[..32].copy_from_slice(initiator.as_bytes());
    ad[32..].copy_from_slice(responder.as_bytes());
    ad
}

struct PendingInitiation {
    wrap_key: Zeroizing<[u8; 32]>,
    inner: Zeroizing<Vec<u8>>,
}

/// Сесія 1:1. Копіювання заборонено; стан очищається при знищенні.
///
/// Автентифікація повідомлень виконується AEAD на сесійних ключах, без підпису (deniability).
pub struct Session {
    ratchet: Ratchet,
    init_id: [u8; 32],
    peer: NodeId,
    send_tag: TagKey,
    recv_tag: TagKey,
    /// `Box`, як ключі ratchet (`ratchet.rs`, `OptKey`): у `None` варіанта без `Box` неініційоване місце
    /// під ключ обгортки, куди переміщення копіює рештки стека.
    pending: Option<Box<PendingInitiation>>,
}

/// Результат успішного [`Session::respond`].
pub struct Responded {
    /// Нова сесія.
    pub session: Session,
    /// Відкритий текст першого повідомлення.
    pub plaintext: Zeroizing<Vec<u8>>,
    /// Ідентичність ініціатора. Чи довіряти їй, вирішує викликач.
    pub peer: IdentityPublic,
    /// Вид використаного pre-key.
    pub prekey_kind: PreKeyKind,
}

impl fmt::Debug for Responded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Responded")
            .field("peer", &self.peer)
            .field("prekey_kind", &self.prekey_kind)
            .finish_non_exhaustive()
    }
}

/// Розібране повідомлення до першої відповіді: `Initiation` і повідомлення ratchet.
pub struct FirstMessage {
    prekey_id: PreKeyId,
    ct_1: HybridCiphertext,
    ct_2: HybridCiphertext,
    sender_box: Vec<u8>,
    init_id: [u8; 32],
    ratchet_wire: Vec<u8>,
}

impl FirstMessage {
    /// Знімає зовнішнє шифрування ключем `first_contact_tag_key` адресата.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`], якщо вхід коротший за поля довжини й nonce;
    /// [`CryptoError::Aead`], якщо повідомлення не призначене цьому ключу або підмінене. Довжина
    /// замаскована ключем (ADR-0016), тому чужий ключ завжди дає саме цю помилку.
    pub fn open(wire: &[u8], first_contact_tag_key: &TagKey) -> Result<Self, CryptoError> {
        let mut reader = Reader::new(wire);
        let masked_len = reader.u16()?;
        let nonce = reader.array::<WRAP_NONCE_LEN>()?;
        let wrap_key = wrap_key_of(first_contact_tag_key);
        let sealed_len = usize::from(masked_len ^ length_mask(&wrap_key, &nonce));
        if sealed_len > INNER_MAX_LEN + aead::TAG_LEN || sealed_len > reader.rest().len() {
            return Err(CryptoError::Aead);
        }
        let sealed = reader.take(sealed_len)?;
        let inner = aead::xopen(&wrap_key, &nonce, WRAP_AAD, sealed)?;

        let mut inner_reader = Reader::new(&inner);
        let prekey_id = PreKeyId(inner_reader.array::<{ PreKeyId::LEN }>()?);
        let ct_1 = HybridCiphertext::from_bytes(inner_reader.take(HybridCiphertext::LEN)?)?;
        let ct_2 = HybridCiphertext::from_bytes(inner_reader.take(HybridCiphertext::LEN)?)?;
        let init_id = init_id_of(&ct_1, &ct_2);
        Ok(Self {
            prekey_id,
            ct_1,
            ct_2,
            sender_box: inner_reader.rest().to_vec(),
            init_id,
            ratchet_wire: reader.rest().to_vec(),
        })
    }

    /// Ідентифікатор початку сесії: `H_tag(«init-id», ct_1 ‖ ct_2)`. Однаковий для всіх повторних
    /// надсилань одного `Initiation`.
    #[must_use]
    pub const fn init_id(&self) -> &[u8; 32] {
        &self.init_id
    }

    /// Ідентифікатор використаного pre-key.
    #[must_use]
    pub const fn prekey_id(&self) -> PreKeyId {
        self.prekey_id
    }

    /// Повідомлення ratchet. Якщо сесія з таким `init_id` уже існує, викликач передає його
    /// до [`Session::decrypt`].
    #[must_use]
    pub fn ratchet_wire(&self) -> &[u8] {
        &self.ratchet_wire
    }
}

impl fmt::Debug for FirstMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstMessage")
            .field("prekey_id", &self.prekey_id)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Починає сесію за перевіреною карткою адресата.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`], якщо `kem_every_k` поза межами `1..=MAX_KEM_EVERY_K`;
    /// [`CryptoError::KemFailure`], якщо ключ X25519 у картці є точкою малого порядку.
    pub fn initiate<R: CryptoRng + ?Sized>(
        me: &IdentityKeys,
        peer: &VerifiedPreKeyBundle,
        config: SessionConfig,
        sender: SenderForm,
        rng: &mut R,
    ) -> Result<Self, CryptoError> {
        Self::initiate_claiming(me, me.public(), peer, config, sender, rng)
    }

    /// Секрет обміну X25519 береться з `me`, а заявлена ідентичність із `claimed`. Вони
    /// відрізняються лише в тесті на спробу видати себе за іншого ініціатора.
    fn initiate_claiming<R: CryptoRng + ?Sized>(
        me: &IdentityKeys,
        claimed: &IdentityPublic,
        peer: &VerifiedPreKeyBundle,
        config: SessionConfig,
        sender: SenderForm,
        rng: &mut R,
    ) -> Result<Self, CryptoError> {
        if config.kem_every_k == 0 || config.kem_every_k > MAX_KEM_EVERY_K {
            return Err(CryptoError::InvalidEncoding);
        }
        let identity = peer.identity();
        let prekey = peer.prekey();
        let responder = identity.node_id();
        let initiator = claimed.node_id();
        let prekey_id = prekey.id();

        let (ct_1, ss_1) = identity.kem_public().encapsulate(rng)?;
        let (ct_2, ss_2) = prekey.key().encapsulate(rng)?;
        let dh = x25519_dh(&me.kem_secret().auth_secret(), prekey.key().auth_bytes())?;

        let mut sender_plain = Zeroizing::new(Vec::with_capacity(SENDER_MAX_LEN));
        sender_plain.extend_from_slice(&config.kem_every_k.to_le_bytes());
        match sender {
            SenderForm::NodeIdOnly => {
                sender_plain.push(SENDER_NODE_ID);
                sender_plain.extend_from_slice(initiator.as_bytes());
            }
            SenderForm::FullIdentity => {
                sender_plain.push(SENDER_FULL);
                sender_plain.extend_from_slice(&claimed.to_bytes());
            }
        }
        let init_id = init_id_of(&ct_1, &ct_2);
        let box_key = sender_box_key(
            ss_1.as_bytes(),
            ss_2.as_bytes(),
            &responder,
            &prekey_id,
            &init_id,
        );
        // Ключ унікальний для пари ciphertext, тому нульовий nonce безпечний.
        let sender_box = aead::seal(&box_key, &[0u8; 12], &init_id, &sender_plain)?;

        let mut inner = Zeroizing::new(Vec::with_capacity(INNER_MAX_LEN));
        inner.extend_from_slice(prekey_id.as_bytes());
        inner.extend_from_slice(&ct_1.to_bytes());
        inner.extend_from_slice(&ct_2.to_bytes());
        inner.extend_from_slice(&sender_box);

        let keys = session_keys(
            ss_1.as_bytes(),
            ss_2.as_bytes(),
            &dh,
            &initiator,
            &responder,
            &prekey_id,
            config.kem_every_k,
            &ct_1,
            &ct_2,
        );

        let ratchet = Ratchet::new(RatchetInit {
            k: config.kem_every_k,
            max_skip: config.max_skip,
            max_skipped_total: config.max_skipped_total,
            ad: associated_data(&initiator, &responder),
            root: keys.root,
            next_send_header: keys.header_initiator,
            next_recv_header: keys.header_responder,
            // Ключ створить перший `encrypt`: до нього в стані немає приватного ключа X25519.
            dh_secret: None,
            dh_remote: Some(*prekey.key().auth_bytes()),
            pending_send: true,
        });

        Ok(Self {
            ratchet,
            init_id,
            peer: responder,
            send_tag: keys.tag_initiator,
            recv_tag: keys.tag_responder,
            pending: Some(Box::new(PendingInitiation {
                wrap_key: wrap_key_of(&peer.first_contact_tag_key()),
                inner,
            })),
        })
    }

    /// Приймає перше повідомлення і створює сесію.
    ///
    /// **Ідемпотентність за `init_id`.** Функція детермінована і не змінює пул до успішного
    /// AEAD, тому невдала спроба нічого не витрачає: одноразовий pre-key видаляється лише
    /// разом із поверненням сесії. Повторний `Initiation` після успіху повертає
    /// [`CryptoError::AlreadyResponded`] без жодних змін і без витрати ще одного ключа, а
    /// викликач передає `first.ratchet_wire()` до [`Session::decrypt`] наявної сесії.
    ///
    /// `known_peer` повертає ключі ініціатора, якщо він назвав себе лише Node ID. Значення
    /// `kem_every_k` обирає ініціатор, тому `config.kem_every_k` тут не використовується, а
    /// `config.max_kem_every_k` задає найбільше значення, яке приймає відповідач: більший K
    /// уповільнив би відновлення сесії після компрометації (ADR-0007). Пул і сесію викликач
    /// зберігає в одній транзакції.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::AlreadyResponded`], [`CryptoError::PreKeyUnknown`],
    /// [`CryptoError::UnknownSender`], [`CryptoError::KemFailure`], [`CryptoError::Policy`],
    /// а [`CryptoError::Aead`], якщо будь-яка частина підмінена. В усіх випадках пул не
    /// змінюється.
    pub fn respond(
        me: &IdentityKeys,
        pool: &mut PreKeyPool,
        first: &FirstMessage,
        known_peer: impl FnOnce(&NodeId) -> Option<IdentityPublic>,
        aad: &[u8],
        config: SessionConfig,
        now: u64,
    ) -> Result<Responded, CryptoError> {
        if pool.has_responded(&first.init_id) {
            return Err(CryptoError::AlreadyResponded);
        }
        let (prekey, prekey_kind) = pool
            .find(first.prekey_id)
            .ok_or(CryptoError::PreKeyUnknown)?;
        let responder = me.node_id();

        let ss_1 = me.kem_secret().decapsulate(&first.ct_1)?;
        let ss_2 = prekey.decapsulate(&first.ct_2)?;
        let box_key = sender_box_key(
            ss_1.as_bytes(),
            ss_2.as_bytes(),
            &responder,
            &first.prekey_id,
            &first.init_id,
        );
        // Неявне відхилення ML-KEM стає помилкою саме тут.
        let sender_plain = aead::open(&box_key, &[0u8; 12], &first.init_id, &first.sender_box)?;

        let mut reader = Reader::new(&sender_plain);
        let k = reader.u32()?;
        if k == 0 || k > MAX_KEM_EVERY_K {
            return Err(CryptoError::InvalidEncoding);
        }
        if k > config.max_kem_every_k {
            return Err(CryptoError::Policy);
        }
        let peer = match reader.u8()? {
            SENDER_NODE_ID => {
                let node_id = NodeId::from_bytes(reader.array::<{ NodeId::LEN }>()?);
                let peer = known_peer(&node_id).ok_or(CryptoError::UnknownSender)?;
                if peer.node_id() != node_id {
                    return Err(CryptoError::UnknownSender);
                }
                peer
            }
            SENDER_FULL => IdentityPublic::from_bytes(reader.take(IdentityPublic::LEN)?)?,
            _ => return Err(CryptoError::InvalidEncoding),
        };
        reader.finish()?;

        let initiator = peer.node_id();
        let prekey_secret = prekey.auth_secret();
        let dh = x25519_dh(&prekey_secret, peer.kem_public().auth_bytes())?;
        let keys = session_keys(
            ss_1.as_bytes(),
            ss_2.as_bytes(),
            &dh,
            &initiator,
            &responder,
            &first.prekey_id,
            k,
            &first.ct_1,
            &first.ct_2,
        );

        let mut ratchet = Ratchet::new(RatchetInit {
            k,
            max_skip: config.max_skip,
            max_skipped_total: config.max_skipped_total,
            ad: associated_data(&initiator, &responder),
            root: keys.root,
            next_send_header: keys.header_responder,
            next_recv_header: keys.header_initiator,
            dh_secret: Some(prekey_secret),
            dh_remote: None,
            pending_send: false,
        });
        let plaintext = ratchet.decrypt(&first.ratchet_wire, aad, now)?;

        // Лише тепер: AEAD успішний, тож pre-key можна витратити.
        pool.mark_responded(first.prekey_id, first.init_id);
        Ok(Responded {
            session: Self {
                ratchet,
                init_id: first.init_id,
                peer: initiator,
                send_tag: keys.tag_responder,
                recv_tag: keys.tag_initiator,
                pending: None,
            },
            plaintext,
            peer,
            prekey_kind,
        })
    }

    /// Шифрує повідомлення. До першої відповіді результат містить `Initiation` і призначений
    /// для [`FirstMessage::open`]; [`Self::awaiting_reply`] підказує, який `dest_tag` обрати.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::KemFailure`] та інші помилки кроку ratchet. Стан при цьому не змінюється.
    pub fn encrypt<R: CryptoRng + ?Sized>(
        &mut self,
        plaintext: &[u8],
        aad: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, CryptoError> {
        let ratchet_wire = self.ratchet.encrypt(plaintext, aad, rng)?;
        let Some(pending) = &self.pending else {
            return Ok(ratchet_wire);
        };
        // Новий nonce щоразу: повторні `Initiation` зовні не пов'язані між собою.
        let mut nonce = [0u8; WRAP_NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        let sealed = aead::xseal(&pending.wrap_key, &nonce, WRAP_AAD, &pending.inner)?;
        let sealed_len = u16::try_from(sealed.len()).map_err(|_| CryptoError::InvalidEncoding)?
            ^ length_mask(&pending.wrap_key, &nonce);

        let mut wire = Vec::with_capacity(2 + WRAP_NONCE_LEN + sealed.len() + ratchet_wire.len());
        wire.extend_from_slice(&sealed_len.to_le_bytes());
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&sealed);
        wire.extend_from_slice(&ratchet_wire);
        Ok(wire)
    }

    /// Перевіряє і розшифровує повідомлення. У разі помилки стан не змінюється.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::Aead`] для підміни, [`CryptoError::Replay`] для вже прочитаного
    /// повідомлення, [`CryptoError::TooManySkipped`] за перевищення `max_skip`.
    pub fn decrypt(
        &mut self,
        wire: &[u8],
        aad: &[u8],
        now: u64,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let plaintext = self.ratchet.decrypt(wire, aad, now)?;
        self.pending = None;
        Ok(plaintext)
    }

    /// Чи чекає ініціатор на першу відповідь. Доки так, повідомлення мають `dest_tag` першого
    /// контакту.
    #[must_use]
    pub const fn awaiting_reply(&self) -> bool {
        self.pending.is_some()
    }

    /// Ідентифікатор початку цієї сесії.
    #[must_use]
    pub const fn init_id(&self) -> &[u8; 32] {
        &self.init_id
    }

    /// Id pre-key картки адресата, за якою ініціатор почав сесію, доки він чекає на першу відповідь; після
    /// неї — `None`. За ним `qrier-core` бачить, що сесію почато за іншою карткою, ніж збережена зараз
    /// (знахідка №25, ADR-0104).
    #[must_use]
    pub fn pending_prekey_id(&self) -> Option<PreKeyId> {
        let pending = self.pending.as_ref()?;
        let bytes = pending.inner.get(..PreKeyId::LEN)?;
        Some(PreKeyId(bytes.try_into().ok()?))
    }

    /// Node ID співрозмовника.
    #[must_use]
    pub const fn peer(&self) -> NodeId {
        self.peer
    }

    /// Ключ тегів для надсилання.
    #[must_use]
    pub const fn send_tag_key(&self) -> &TagKey {
        &self.send_tag
    }

    /// Ключ тегів для отримання.
    #[must_use]
    pub const fn recv_tag_key(&self) -> &TagKey {
        &self.recv_tag
    }

    /// Скільки байтів наступний [`Self::encrypt`] додасть до відкритого тексту, зокрема
    /// `Initiation`, доки немає відповіді. Значення залежить від кроку ratchet і потрібне, щоб
    /// доповнити відкритий текст до класу розміру bundle ще до шифрування.
    #[must_use]
    pub fn next_overhead(&self) -> usize {
        let ratchet = self.ratchet.next_overhead();
        match &self.pending {
            Some(pending) => ratchet + 2 + WRAP_NONCE_LEN + pending.inner.len() + aead::TAG_LEN,
            None => ratchet,
        }
    }

    /// Кількість збережених ключів пропущених повідомлень.
    #[must_use]
    pub fn skipped_keys(&self) -> usize {
        self.ratchet.skipped_count()
    }

    /// Лише для фаззингу: шифрує довільний заголовок ключем отримання, як може зробити лише
    /// співрозмовник. Перевірок не вимикає.
    #[cfg(fuzzing)]
    #[must_use]
    pub fn fuzz_seal_header(
        &self,
        current_chain: bool,
        header: &[u8],
        nonce: &[u8; WRAP_NONCE_LEN],
    ) -> Option<Vec<u8>> {
        self.ratchet.fuzz_seal_header(current_chain, header, nonce)
    }

    /// Видаляє ключі пропущених повідомлень, старші за
    /// [`crate::ratchet::SKIPPED_KEY_TTL_SECONDS`].
    pub fn expire_skipped(&mut self, now: u64) {
        self.ratchet.expire_skipped(now);
    }

    /// Серіалізує стан. Результат містить секрети і очищається при знищенні.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let ratchet = self.ratchet.to_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(ratchet.len() + INNER_MAX_LEN + 256));
        out.push(SESSION_VERSION);
        out.extend_from_slice(&self.init_id);
        out.extend_from_slice(self.peer.as_bytes());
        out.extend_from_slice(self.send_tag.as_bytes());
        out.extend_from_slice(self.recv_tag.as_bytes());
        match &self.pending {
            Some(pending) => {
                out.push(1);
                out.extend_from_slice(&pending.wrap_key[..]);
                // Довжина обмежена INNER_MAX_LEN.
                out.extend_from_slice(&(pending.inner.len() as u16).to_le_bytes());
                out.extend_from_slice(&pending.inner);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&ratchet);
        out
    }

    /// Відновлює стан із результату [`Self::to_bytes`].
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильного формату.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = Reader::new(bytes);
        if reader.u8()? != SESSION_VERSION {
            return Err(CryptoError::InvalidEncoding);
        }
        let init_id = reader.array::<32>()?;
        let peer = NodeId::from_bytes(reader.array::<{ NodeId::LEN }>()?);
        let send_tag = TagKey::from_bytes(&*reader.key()?);
        let recv_tag = TagKey::from_bytes(&*reader.key()?);
        let pending = if reader.present()? {
            let wrap_key = reader.key()?;
            let length = usize::from(reader.u16()?);
            if length > INNER_MAX_LEN {
                return Err(CryptoError::InvalidEncoding);
            }
            Some(Box::new(PendingInitiation {
                wrap_key,
                inner: Zeroizing::new(reader.take(length)?.to_vec()),
            }))
        } else {
            None
        };
        let ratchet = Ratchet::from_reader(&mut reader)?;
        reader.finish()?;
        Ok(Self {
            ratchet,
            init_id,
            peer,
            send_tag,
            recv_tag,
            pending,
        })
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("peer", &self.peer)
            .field("awaiting_reply", &self.awaiting_reply())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prekey::PreKeyBundle;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;

    const NOW: u64 = 1_800_000_000;
    const EXPIRES: u64 = 1_900_000_000;

    struct World {
        alice: IdentityKeys,
        bob: IdentityKeys,
        pool: PreKeyPool,
        tag_key: TagKey,
        card: VerifiedPreKeyBundle,
        rng: TestRng,
    }

    fn world(label: &[u8], kind: PreKeyKind) -> World {
        let mut rng = TestRng::new(label);
        let alice = IdentityKeys::generate(&mut rng);
        let bob = IdentityKeys::generate(&mut rng);
        let mut pool = PreKeyPool::new(&mut rng);
        let tag_key = TagKey::generate(&mut rng);
        let prekey = match kind {
            PreKeyKind::OneTime => pool.generate_one_time(&mut rng).unwrap(),
            PreKeyKind::LastResort => pool.last_resort_public(),
        };
        let card = PreKeyBundle::create(
            &bob,
            &prekey,
            &tag_key,
            &TagKey::from_bytes(&[0x52; 32]),
            EXPIRES,
            &mut rng,
        )
        .unwrap()
        .verify(NOW)
        .unwrap();
        World {
            alice,
            bob,
            pool,
            tag_key,
            card,
            rng,
        }
    }

    fn initiate(w: &mut World, form: SenderForm) -> Session {
        Session::initiate(
            &w.alice,
            &w.card,
            SessionConfig::default(),
            form,
            &mut w.rng,
        )
        .unwrap()
    }

    fn respond(w: &mut World, first: &FirstMessage) -> Result<Responded, CryptoError> {
        Session::respond(
            &w.bob,
            &mut w.pool,
            first,
            |_| None,
            b"aad",
            SessionConfig::default(),
            NOW,
        )
    }

    #[test]
    fn first_exchange_works_in_both_directions() {
        let mut w = world(b"exchange", PreKeyKind::OneTime);
        let mut a = initiate(&mut w, SenderForm::FullIdentity);
        assert!(a.awaiting_reply());
        let wire = a.encrypt(b"hello", b"aad", &mut w.rng).unwrap();

        let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
        assert_eq!(first.init_id(), a.init_id());
        let responded = respond(&mut w, &first).unwrap();
        assert_eq!(&responded.plaintext[..], b"hello");
        assert_eq!(responded.peer.node_id(), w.alice.node_id());
        assert_eq!(responded.prekey_kind, PreKeyKind::OneTime);
        let mut b = responded.session;
        assert_eq!(b.peer(), w.alice.node_id());
        assert_eq!(a.peer(), w.bob.node_id());
        assert_eq!(a.send_tag_key().as_bytes(), b.recv_tag_key().as_bytes());
        assert_eq!(a.recv_tag_key().as_bytes(), b.send_tag_key().as_bytes());
        assert!(!a.send_tag_key().ct_eq(a.recv_tag_key()));

        let reply = b.encrypt(b"hi", b"aad", &mut w.rng).unwrap();
        assert_eq!(&a.decrypt(&reply, b"aad", NOW).unwrap()[..], b"hi");
        assert!(!a.awaiting_reply(), "відповідь завершує фазу Initiation");

        // Після відповіді повідомлення вже без `Initiation`.
        let next = a.encrypt(b"next", b"aad", &mut w.rng).unwrap();
        assert!(FirstMessage::open(&next, &w.tag_key).is_err());
        assert_eq!(&b.decrypt(&next, b"aad", NOW).unwrap()[..], b"next");
    }

    #[test]
    fn node_id_form_requires_a_known_peer() {
        let mut w = world(b"node id form", PreKeyKind::OneTime);
        let mut a = initiate(&mut w, SenderForm::NodeIdOnly);
        let wire = a.encrypt(b"hello", b"aad", &mut w.rng).unwrap();
        let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
        let before = w.pool.to_bytes();

        assert_eq!(
            respond(&mut w, &first).unwrap_err(),
            CryptoError::UnknownSender
        );
        assert_eq!(&*w.pool.to_bytes(), &*before);

        // Чужі ключі під правильним Node ID не приймаються.
        let foreign = w.bob.public().clone();
        let result = Session::respond(
            &w.bob,
            &mut w.pool,
            &first,
            |_| Some(foreign),
            b"aad",
            SessionConfig::default(),
            NOW,
        );
        assert_eq!(result.unwrap_err(), CryptoError::UnknownSender);
        assert_eq!(&*w.pool.to_bytes(), &*before);

        let known = w.alice.public().clone();
        let responded = Session::respond(
            &w.bob,
            &mut w.pool,
            &first,
            |id| (*id == known.node_id()).then_some(known.clone()),
            b"aad",
            SessionConfig::default(),
            NOW,
        )
        .unwrap();
        assert_eq!(&responded.plaintext[..], b"hello");
    }

    /// Обов'язкова вимога власника: pre-key не споживається до успішного AEAD.
    #[test]
    fn prekey_is_not_consumed_until_aead_succeeds() {
        let mut w = world(b"not consumed", PreKeyKind::OneTime);
        let mut a = initiate(&mut w, SenderForm::FullIdentity);
        let wire = a.encrypt(b"hello", b"aad", &mut w.rng).unwrap();
        let before = w.pool.to_bytes();

        // Підміна тіла ratchet: зовнішній шар і Initiation справні.
        let mut tampered = wire.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let first = FirstMessage::open(&tampered, &w.tag_key).unwrap();
        assert_eq!(respond(&mut w, &first).unwrap_err(), CryptoError::Aead);
        assert_eq!(&*w.pool.to_bytes(), &*before);
        assert_eq!(w.pool.one_time_count(), 1);

        // Інший aad.
        let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
        let wrong_aad = Session::respond(
            &w.bob,
            &mut w.pool,
            &first,
            |_| None,
            b"other",
            SessionConfig::default(),
            NOW,
        );
        assert_eq!(wrong_aad.unwrap_err(), CryptoError::Aead);
        assert_eq!(&*w.pool.to_bytes(), &*before);

        // Справжнє повідомлення після всіх спроб проходить і витрачає ключ.
        respond(&mut w, &first).unwrap();
        assert_eq!(w.pool.one_time_count(), 0);
    }

    /// Підміна всередині `Initiation`, яку ML-KEM не помічає (неявне відхилення).
    #[test]
    fn tampered_ciphertext_is_caught_and_consumes_nothing() {
        let mut w = world(b"tampered ct", PreKeyKind::OneTime);
        let mut a = initiate(&mut w, SenderForm::FullIdentity);
        let wire = a.encrypt(b"hello", b"aad", &mut w.rng).unwrap();
        let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
        let before = w.pool.to_bytes();

        let mut bytes = first.ct_2.to_bytes();
        bytes[100] ^= 1;
        let forged = FirstMessage {
            prekey_id: first.prekey_id,
            ct_1: first.ct_1.clone(),
            ct_2: HybridCiphertext::from_bytes(&bytes).unwrap(),
            sender_box: first.sender_box.clone(),
            init_id: first.init_id,
            ratchet_wire: first.ratchet_wire.clone(),
        };
        assert_eq!(respond(&mut w, &forged).unwrap_err(), CryptoError::Aead);
        assert_eq!(&*w.pool.to_bytes(), &*before);
    }

    /// Без секрету X25519 ідентичності A неможливо видати себе за A, навіть маючи картку B:
    /// `dh_a` входить до спільного секрету. Це і є автентифікація ініціатора.
    #[test]
    fn initiator_cannot_be_impersonated_without_its_key() {
        for form in [SenderForm::FullIdentity, SenderForm::NodeIdOnly] {
            let mut w = world(b"impersonation", PreKeyKind::OneTime);
            let mallory = IdentityKeys::generate(&mut w.rng);
            let alice = w.alice.public().clone();

            let mut forged = Session::initiate_claiming(
                &mallory,
                &alice,
                &w.card,
                SessionConfig::default(),
                form,
                &mut w.rng,
            )
            .unwrap();
            let wire = forged.encrypt(b"I am Alice", b"aad", &mut w.rng).unwrap();
            let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
            let before = w.pool.to_bytes();
            let known = alice.clone();
            let result = Session::respond(
                &w.bob,
                &mut w.pool,
                &first,
                |_| Some(known),
                b"aad",
                SessionConfig::default(),
                NOW,
            );
            assert_eq!(result.unwrap_err(), CryptoError::Aead, "{form:?}");
            assert_eq!(&*w.pool.to_bytes(), &*before, "ключ не витрачено");

            // Контроль: та сама функція з власною ідентичністю Меллорі проходить.
            let own = mallory.public().clone();
            let mut honest = Session::initiate_claiming(
                &mallory,
                &own,
                &w.card,
                SessionConfig::default(),
                form,
                &mut w.rng,
            )
            .unwrap();
            let wire = honest.encrypt(b"I am Mallory", b"aad", &mut w.rng).unwrap();
            let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
            let responded = Session::respond(
                &w.bob,
                &mut w.pool,
                &first,
                |_| Some(own),
                b"aad",
                SessionConfig::default(),
                NOW,
            )
            .unwrap();
            assert_eq!(responded.peer.node_id(), mallory.node_id());
        }
    }

    /// Приватний ключ X25519 ratchet є в стані лише від надсилання до наступного отримання.
    #[test]
    fn ratchet_secret_exists_only_between_send_and_receive() {
        let mut w = world(b"secret lifetime", PreKeyKind::OneTime);
        let mut a = initiate(&mut w, SenderForm::FullIdentity);
        assert!(
            !a.ratchet.has_dh_secret(),
            "ініціатор до першого надсилання"
        );
        let wire = a.encrypt(b"x", b"aad", &mut w.rng).unwrap();
        assert!(a.ratchet.has_dh_secret());

        let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
        let mut b = respond(&mut w, &first).unwrap().session;
        assert!(!b.ratchet.has_dh_secret(), "відповідач до першої відповіді");

        let reply = b.encrypt(b"y", b"aad", &mut w.rng).unwrap();
        assert!(b.ratchet.has_dh_secret());
        a.decrypt(&reply, b"aad", NOW).unwrap();
        assert!(!a.ratchet.has_dh_secret());

        // Стан ініціатора до першого надсилання переживає збереження.
        let fresh = initiate(&mut w, SenderForm::NodeIdOnly);
        let restored = Session::from_bytes(&fresh.to_bytes()).unwrap();
        assert!(!restored.ratchet.has_dh_secret());
    }

    /// Копія секрету X25519 одноразового pre-key не лишається в стані сесії до першої відповіді.
    #[test]
    fn prekey_secret_does_not_stay_in_the_session_state() {
        let mut w = world(b"prekey erased", PreKeyKind::OneTime);
        let mut a = initiate(&mut w, SenderForm::FullIdentity);
        let wire = a.encrypt(b"x", b"aad", &mut w.rng).unwrap();
        let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
        let secret = w.pool.find(first.prekey_id).unwrap().0.auth_secret();

        let state = respond(&mut w, &first).unwrap().session.to_bytes();
        assert!(!state.windows(32).any(|window| window == &secret[..]));
    }

    /// Обов'язкова вимога власника: ідемпотентність за `init_id`.
    #[test]
    fn respond_is_idempotent_by_init_id() {
        let mut w = world(b"idempotent", PreKeyKind::OneTime);
        let mut a = initiate(&mut w, SenderForm::FullIdentity);
        let wire_1 = a.encrypt(b"one", b"aad", &mut w.rng).unwrap();
        let wire_2 = a.encrypt(b"two", b"aad", &mut w.rng).unwrap();
        // Повторні `Initiation` зовні різні, але мають той самий init_id.
        assert_ne!(wire_1[..26], wire_2[..26]);
        let first_1 = FirstMessage::open(&wire_1, &w.tag_key).unwrap();
        let first_2 = FirstMessage::open(&wire_2, &w.tag_key).unwrap();
        assert_eq!(first_1.init_id(), first_2.init_id());

        // Детермінованість: той самий вхід дає той самий стан, доки пул не збережено.
        let pool_bytes = w.pool.to_bytes();
        let once = respond(&mut w, &first_1).unwrap().session.to_bytes();
        w.pool = PreKeyPool::from_bytes(&pool_bytes).unwrap();
        let responded = respond(&mut w, &first_1).unwrap();
        assert_eq!(&*responded.session.to_bytes(), &*once);
        let mut b = responded.session;

        // Повтор після успіху: нічого не змінюється і не витрачається.
        let after = w.pool.to_bytes();
        assert_eq!(
            respond(&mut w, &first_1).unwrap_err(),
            CryptoError::AlreadyResponded
        );
        assert_eq!(
            respond(&mut w, &first_2).unwrap_err(),
            CryptoError::AlreadyResponded
        );
        assert_eq!(&*w.pool.to_bytes(), &*after);

        // Друге повідомлення йде через наявну сесію.
        assert_eq!(b.init_id(), first_2.init_id());
        assert_eq!(
            &b.decrypt(first_2.ratchet_wire(), b"aad", NOW).unwrap()[..],
            b"two"
        );
        // Точний повтор уже прочитаного не змінює стану.
        let state = b.to_bytes();
        assert_eq!(
            b.decrypt(first_1.ratchet_wire(), b"aad", NOW).unwrap_err(),
            CryptoError::Replay
        );
        assert_eq!(&*b.to_bytes(), &*state);
    }

    #[test]
    fn last_resort_key_survives_and_is_idempotent() {
        let mut w = world(b"last resort", PreKeyKind::LastResort);
        let mut a = initiate(&mut w, SenderForm::FullIdentity);
        let wire = a.encrypt(b"hello", b"aad", &mut w.rng).unwrap();
        let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
        let responded = respond(&mut w, &first).unwrap();
        assert_eq!(responded.prekey_kind, PreKeyKind::LastResort);
        assert_eq!(
            respond(&mut w, &first).unwrap_err(),
            CryptoError::AlreadyResponded
        );

        // Запасний ключ лишається доступним для іншої сесії.
        let mut other = initiate(&mut w, SenderForm::FullIdentity);
        let wire = other.encrypt(b"again", b"aad", &mut w.rng).unwrap();
        let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
        assert_eq!(&respond(&mut w, &first).unwrap().plaintext[..], b"again");
    }

    #[test]
    fn consumed_or_foreign_prekey_is_unknown() {
        let mut w = world(b"unknown", PreKeyKind::OneTime);
        let mut a = initiate(&mut w, SenderForm::FullIdentity);
        let wire = a.encrypt(b"x", b"aad", &mut w.rng).unwrap();
        let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
        let mut empty = PreKeyPool::new(&mut w.rng);
        let result = Session::respond(
            &w.bob,
            &mut empty,
            &first,
            |_| None,
            b"aad",
            SessionConfig::default(),
            NOW,
        );
        assert_eq!(result.unwrap_err(), CryptoError::PreKeyUnknown);
    }

    /// Кур'єр без картки не може прочитати `Initiation` і відрізнити повторні надсилання.
    #[test]
    fn initiation_is_hidden_without_the_card() {
        let mut w = world(b"hidden", PreKeyKind::OneTime);
        let mut a = initiate(&mut w, SenderForm::FullIdentity);
        let wire_1 = a.encrypt(b"same", b"aad", &mut w.rng).unwrap();
        let wire_2 = a.encrypt(b"same", b"aad", &mut w.rng).unwrap();

        let wrong = TagKey::generate(&mut w.rng);
        assert_eq!(
            FirstMessage::open(&wire_1, &wrong).unwrap_err(),
            CryptoError::Aead
        );
        // Спільні байти обох повідомлень, довші за випадковий збіг, відсутні.
        let ct_1 = FirstMessage::open(&wire_1, &w.tag_key)
            .unwrap()
            .ct_1
            .to_bytes();
        assert!(!wire_1.windows(32).any(|window| window == &ct_1[..32]));
        assert!(
            !wire_1[28..]
                .windows(32)
                .any(|window| wire_2.windows(32).any(|other| other == window))
        );
    }

    /// Довжина `Initiation` замаскована: кур'єр не впізнає перше повідомлення за нею, а чужий
    /// ключ завжди дає ту саму помилку незалежно від того, яку довжину він вивів.
    #[test]
    fn initiation_length_is_masked_and_a_foreign_key_gives_aead() {
        let mut w = world(b"masked initiation", PreKeyKind::OneTime);
        let mut a = initiate(&mut w, SenderForm::NodeIdOnly);
        let plain = (INNER_FIXED_LEN + 4 + 1 + NodeId::LEN + 2 * aead::TAG_LEN) as u16;
        let mut fields = Vec::new();
        for _ in 0..32 {
            let wire = a.encrypt(b"x", b"aad", &mut w.rng).unwrap();
            let field = u16::from_le_bytes([wire[0], wire[1]]);
            assert_ne!(field, plain);
            fields.push(field);
        }
        let mut distinct = fields.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert!(distinct.len() > 24, "{}", distinct.len());

        let wire = a.encrypt(b"x", b"aad", &mut w.rng).unwrap();
        for _ in 0..256 {
            let foreign = TagKey::generate(&mut w.rng);
            assert_eq!(
                FirstMessage::open(&wire, &foreign).unwrap_err(),
                CryptoError::Aead
            );
        }
        assert_eq!(
            FirstMessage::open(&wire[..10], &w.tag_key).unwrap_err(),
            CryptoError::InvalidEncoding
        );
        assert_eq!(
            FirstMessage::open(&wire[..100], &w.tag_key).unwrap_err(),
            CryptoError::Aead,
            "зрізане повідомлення"
        );
    }

    /// Ідентичність відправника не видна навіть власнику картки: вона під ключем із KEM.
    #[test]
    fn sender_identity_is_hidden_from_card_holders() {
        let mut w = world(b"sender hidden", PreKeyKind::OneTime);
        let mut a = initiate(&mut w, SenderForm::FullIdentity);
        let wire = a.encrypt(b"x", b"aad", &mut w.rng).unwrap();
        let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
        let public = w.alice.public().to_bytes();
        assert!(
            !first
                .sender_box
                .windows(32)
                .any(|window| window == &public[..32])
        );
        assert!(
            !first
                .sender_box
                .windows(32)
                .any(|window| window == w.alice.node_id().as_bytes())
        );
    }

    #[test]
    fn peer_adopts_the_initiators_k() {
        for k in [1, 2, 4, 8] {
            let mut w = world(b"adopt k", PreKeyKind::OneTime);
            let config = SessionConfig {
                kem_every_k: k,
                ..SessionConfig::default()
            };
            let mut a = Session::initiate(
                &w.alice,
                &w.card,
                config,
                SenderForm::NodeIdOnly,
                &mut w.rng,
            )
            .unwrap();
            let wire = a.encrypt(b"x", b"aad", &mut w.rng).unwrap();
            let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
            let known = w.alice.public().clone();
            // Локальний K відповідача інший: розбіжність не повинна ламати сесію.
            let mut b = Session::respond(
                &w.bob,
                &mut w.pool,
                &first,
                |_| Some(known),
                b"aad",
                SessionConfig::default(),
                NOW,
            )
            .unwrap()
            .session;
            for round in 0..(2 * k + 2) {
                let wire = b.encrypt(b"b", b"", &mut w.rng).unwrap();
                a.decrypt(&wire, b"", NOW).unwrap();
                let wire = a.encrypt(b"a", b"", &mut w.rng).unwrap();
                let wire = if a.awaiting_reply() {
                    unreachable!("{round}")
                } else {
                    wire
                };
                b.decrypt(&wire, b"", NOW).unwrap();
            }
        }
    }

    /// Обов'язкова вимога власника: K понад політику відповідача відхиляється без змін стану.
    #[test]
    fn k_above_the_responder_policy_is_rejected_without_changes() {
        let mut w = world(b"k policy", PreKeyKind::OneTime);
        let config = SessionConfig {
            kem_every_k: 16,
            ..SessionConfig::default()
        };
        assert_eq!(SessionConfig::default().max_kem_every_k, 8);
        let mut a = Session::initiate(
            &w.alice,
            &w.card,
            config,
            SenderForm::FullIdentity,
            &mut w.rng,
        )
        .unwrap();
        let wire = a.encrypt(b"x", b"aad", &mut w.rng).unwrap();
        let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
        let before = w.pool.to_bytes();

        assert_eq!(respond(&mut w, &first).unwrap_err(), CryptoError::Policy);
        assert_eq!(&*w.pool.to_bytes(), &*before, "пул не змінюється");
        assert_eq!(w.pool.one_time_count(), 1);
        assert!(!w.pool.has_responded(first.init_id()));

        // Межа включна: той самий K за вищої політики проходить, pre-key не втрачено.
        let result = Session::respond(
            &w.bob,
            &mut w.pool,
            &first,
            |_| None,
            b"aad",
            SessionConfig {
                max_kem_every_k: 16,
                ..SessionConfig::default()
            },
            NOW,
        );
        assert_eq!(&result.unwrap().plaintext[..], b"x");
    }

    /// Абсолютну межу не можна розширити політикою, навіть якщо запис про відправника справний.
    #[test]
    fn k_outside_the_hard_limit_is_rejected_by_the_responder() {
        for k in [0, MAX_KEM_EVERY_K + 1] {
            let mut w = world(b"k limit", PreKeyKind::OneTime);
            let mut a = initiate(&mut w, SenderForm::FullIdentity);
            let wire = a.encrypt(b"x", b"aad", &mut w.rng).unwrap();
            let first = FirstMessage::open(&wire, &w.tag_key).unwrap();

            // Ініціатор-порушник переписує K у власному записі про відправника.
            let (prekey, _) = w.pool.find(first.prekey_id).unwrap();
            let box_key = sender_box_key(
                w.bob
                    .kem_secret()
                    .decapsulate(&first.ct_1)
                    .unwrap()
                    .as_bytes(),
                prekey.decapsulate(&first.ct_2).unwrap().as_bytes(),
                &w.bob.node_id(),
                &first.prekey_id,
                &first.init_id,
            );
            let mut plain =
                aead::open(&box_key, &[0u8; 12], &first.init_id, &first.sender_box).unwrap();
            plain[..4].copy_from_slice(&k.to_le_bytes());
            let sender_box = aead::seal(&box_key, &[0u8; 12], &first.init_id, &plain).unwrap();
            let forged = FirstMessage {
                prekey_id: first.prekey_id,
                ct_1: first.ct_1.clone(),
                ct_2: first.ct_2.clone(),
                sender_box,
                init_id: first.init_id,
                ratchet_wire: first.ratchet_wire.clone(),
            };

            let result = Session::respond(
                &w.bob,
                &mut w.pool,
                &forged,
                |_| None,
                b"aad",
                SessionConfig {
                    max_kem_every_k: u32::MAX,
                    ..SessionConfig::default()
                },
                NOW,
            );
            assert_eq!(result.unwrap_err(), CryptoError::InvalidEncoding, "K = {k}");
        }
    }

    /// Кожен вхід впливає на `SK`. Між чесними сторонами це не спостерігається ззовні, бо обидві
    /// обчислюють ті самі значення, тому перевірка йде на рівні функції
    /// (`docs/crates/qrier-crypto.md`).
    #[test]
    fn every_input_changes_the_session_keys() {
        let (x, y) = ([1u8; 32], [2u8; 32]);
        let (id_1, id_2) = (NodeId::from_bytes([3u8; 32]), NodeId::from_bytes([4u8; 32]));
        let (pk_1, pk_2) = (PreKeyId([5u8; 8]), PreKeyId([6u8; 8]));
        let ct_1 = HybridCiphertext::from_bytes(&[7u8; HybridCiphertext::LEN]).unwrap();
        let ct_2 = HybridCiphertext::from_bytes(&[8u8; HybridCiphertext::LEN]).unwrap();

        let base = session_keys(&x, &x, &x, &id_1, &id_1, &pk_1, 4, &ct_1, &ct_1);
        let variants = [
            (
                "ss_1",
                session_keys(&y, &x, &x, &id_1, &id_1, &pk_1, 4, &ct_1, &ct_1),
            ),
            (
                "ss_2",
                session_keys(&x, &y, &x, &id_1, &id_1, &pk_1, 4, &ct_1, &ct_1),
            ),
            (
                "dh",
                session_keys(&x, &x, &y, &id_1, &id_1, &pk_1, 4, &ct_1, &ct_1),
            ),
            (
                "initiator",
                session_keys(&x, &x, &x, &id_2, &id_1, &pk_1, 4, &ct_1, &ct_1),
            ),
            (
                "responder",
                session_keys(&x, &x, &x, &id_1, &id_2, &pk_1, 4, &ct_1, &ct_1),
            ),
            (
                "prekey_id",
                session_keys(&x, &x, &x, &id_1, &id_1, &pk_2, 4, &ct_1, &ct_1),
            ),
            (
                "k",
                session_keys(&x, &x, &x, &id_1, &id_1, &pk_1, 8, &ct_1, &ct_1),
            ),
            (
                "ct_1",
                session_keys(&x, &x, &x, &id_1, &id_1, &pk_1, 4, &ct_2, &ct_1),
            ),
            (
                "ct_2",
                session_keys(&x, &x, &x, &id_1, &id_1, &pk_1, 4, &ct_1, &ct_2),
            ),
        ];
        for (name, keys) in &variants {
            assert_ne!(*keys.root, *base.root, "{name}");
        }
    }

    /// Те саме для ключа запису про відправника.
    #[test]
    fn every_input_changes_the_sender_box_key() {
        let (x, y) = ([1u8; 32], [2u8; 32]);
        let (id_1, id_2) = (NodeId::from_bytes([3u8; 32]), NodeId::from_bytes([4u8; 32]));
        let (pk_1, pk_2) = (PreKeyId([5u8; 8]), PreKeyId([6u8; 8]));
        let (init_1, init_2) = ([7u8; 32], [8u8; 32]);

        let base = sender_box_key(&x, &x, &id_1, &pk_1, &init_1);
        for (name, key) in [
            ("ss_1", sender_box_key(&y, &x, &id_1, &pk_1, &init_1)),
            ("ss_2", sender_box_key(&x, &y, &id_1, &pk_1, &init_1)),
            ("responder", sender_box_key(&x, &x, &id_2, &pk_1, &init_1)),
            ("prekey_id", sender_box_key(&x, &x, &id_1, &pk_2, &init_1)),
            ("init_id", sender_box_key(&x, &x, &id_1, &pk_1, &init_2)),
        ] {
            assert_ne!(*key, *base, "{name}");
        }
    }

    #[test]
    fn invalid_k_is_rejected() {
        let mut w = world(b"bad k", PreKeyKind::OneTime);
        for k in [0, MAX_KEM_EVERY_K + 1] {
            let config = SessionConfig {
                kem_every_k: k,
                ..SessionConfig::default()
            };
            assert_eq!(
                Session::initiate(
                    &w.alice,
                    &w.card,
                    config,
                    SenderForm::NodeIdOnly,
                    &mut w.rng
                )
                .unwrap_err(),
                CryptoError::InvalidEncoding
            );
        }
    }

    #[test]
    fn session_state_round_trip_on_both_sides() {
        let mut w = world(b"state", PreKeyKind::OneTime);
        let a = initiate(&mut w, SenderForm::FullIdentity);
        let mut a = Session::from_bytes(&a.to_bytes()).unwrap();
        assert!(a.awaiting_reply());
        let wire = a.encrypt(b"hello", b"aad", &mut w.rng).unwrap();
        let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
        let b = respond(&mut w, &first).unwrap().session;
        let bytes = b.to_bytes();
        let mut b = Session::from_bytes(&bytes).unwrap();
        assert_eq!(&*b.to_bytes(), &*bytes);
        let reply = b.encrypt(b"hi", b"", &mut w.rng).unwrap();
        assert_eq!(&a.decrypt(&reply, b"", NOW).unwrap()[..], b"hi");
    }

    #[test]
    fn debug_does_not_reveal_secrets() {
        let mut w = world(b"debug", PreKeyKind::OneTime);
        let a = initiate(&mut w, SenderForm::FullIdentity);
        let text = format!("{a:?}");
        assert!(text.starts_with("Session"));
        assert!(!text.contains(&format!("{:?}", a.send_tag_key().as_bytes())));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn parsers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..6000)) {
            let key = TagKey::from_bytes(&[1u8; 32]);
            let _ = FirstMessage::open(&bytes, &key);
            let _ = Session::from_bytes(&bytes);
        }

        #[test]
        fn arbitrary_packets_never_change_the_state(
            bytes in proptest::collection::vec(any::<u8>(), 0..3000)
        ) {
            let mut w = world(b"arbitrary", PreKeyKind::OneTime);
            let mut a = initiate(&mut w, SenderForm::FullIdentity);
            let wire = a.encrypt(b"x", b"aad", &mut w.rng).unwrap();
            let first = FirstMessage::open(&wire, &w.tag_key).unwrap();
            let mut b = respond(&mut w, &first).unwrap().session;
            let before = b.to_bytes();
            prop_assert!(b.decrypt(&bytes, b"", NOW).is_err());
            prop_assert_eq!(&*b.to_bytes(), &*before);
        }
    }
}
