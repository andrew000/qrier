//! Pre-key: пул секретних ключів, контактна картка і зобов'язання для QR.
//!
//! Картка (`PreKeyBundle`) містить усе потрібне для початку сесії й підписана identity-ключем.
//! У QR-код вона не вміщується (7926 байтів), тому QR містить 88-байтове зобов'язання
//! [`ContactCommitment`], а сама картка передається окремо і звіряється з ним.

use core::fmt;
use std::collections::{BTreeMap, VecDeque};

use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::hash::tagged;
use crate::identity::{IdentityKeys, IdentityPublic, NodeId};
use crate::kem::{AuthKemPublicKey, AuthKemSecretKey};
use crate::sig::{HybridSignature, SigDomain};
use crate::tags::TagKey;

const POOL_VERSION: u8 = 2;
/// Мітка тегованого хешу `prekey_id`.
const CONTEXT_PREKEY_ID: &str = "qrier 2026-11-25 prekey-id v1";
/// Мітка тегованого хешу картки в зобов'язанні QR.
const CONTEXT_CARD: &str = "qrier 2026-11-25 card v1";
/// Максимальна кількість одноразових ключів у пулі.
pub const MAX_ONE_TIME_PREKEYS: usize = 1024;
/// Скільки останніх `init_id` пам'ятає пул для ідемпотентності.
pub const MAX_RESPONDED_INITS: usize = 1024;

/// Ідентифікатор pre-key: `H_tag(«prekey-id», відкритий ключ)[0..8]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PreKeyId(pub(crate) [u8; Self::LEN]);

impl PreKeyId {
    /// Довжина ідентифікатора.
    pub const LEN: usize = 8;

    fn of(key: &AuthKemPublicKey) -> Self {
        let hash = tagged(CONTEXT_PREKEY_ID, &[&key.to_bytes()]);
        let mut id = [0u8; Self::LEN];
        id.copy_from_slice(&hash[..Self::LEN]);
        Self(id)
    }

    /// Байти ідентифікатора.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// Ідентифікатор із байтів (наприклад, зі сховища).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }
}

/// Вид pre-key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreKeyKind {
    /// Одноразовий: видаляється після першого успішного розшифрування.
    OneTime,
    /// Запасний: багаторазовий, без forward secrecy до наступного кроку ratchet.
    LastResort,
}

impl PreKeyKind {
    const fn as_byte(self) -> u8 {
        match self {
            Self::OneTime => 0,
            Self::LastResort => 1,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::OneTime),
            1 => Some(Self::LastResort),
            _ => None,
        }
    }
}

/// Публічна частина pre-key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreKeyPublic {
    kind: PreKeyKind,
    id: PreKeyId,
    key: AuthKemPublicKey,
}

impl PreKeyPublic {
    fn new(kind: PreKeyKind, key: AuthKemPublicKey) -> Self {
        Self {
            kind,
            id: PreKeyId::of(&key),
            key,
        }
    }

    /// Вид ключа.
    #[must_use]
    pub const fn kind(&self) -> PreKeyKind {
        self.kind
    }

    /// Ідентифікатор ключа.
    #[must_use]
    pub const fn id(&self) -> PreKeyId {
        self.id
    }

    /// Відкритий ключ KEM і автентифікації.
    #[must_use]
    pub const fn key(&self) -> &AuthKemPublicKey {
        &self.key
    }
}

/// Секретні pre-key вузла.
///
/// Викликач зберігає пул разом із сесіями в одній транзакції: одноразовий ключ видаляється лише
/// під час успішного [`crate::Session::respond`].
pub struct PreKeyPool {
    /// Секрети в `Box`: вузли `BTreeMap` тримають лише вказівники. Значення прямо у вузлах лишало б байти
    /// ключа у звільненій пам'яті вузла, коли мапу знищують чи значення виймають — `zeroize` затирає лише
    /// вийняту копію (аллокатор-свідок `qrier-core/tests/zeroize.rs`, ADR-0102).
    one_time: BTreeMap<PreKeyId, Box<AuthKemSecretKey>>,
    last_resort: AuthKemSecretKey,
    responded: VecDeque<[u8; 32]>,
}

impl PreKeyPool {
    /// Створює пул із новим запасним ключем.
    pub fn new<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self {
            one_time: BTreeMap::new(),
            last_resort: AuthKemSecretKey::generate(rng),
            responded: VecDeque::new(),
        }
    }

    /// Створює новий одноразовий ключ.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::PoolFull`], якщо досягнуто [`MAX_ONE_TIME_PREKEYS`].
    pub fn generate_one_time<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
    ) -> Result<PreKeyPublic, CryptoError> {
        if self.one_time.len() >= MAX_ONE_TIME_PREKEYS {
            return Err(CryptoError::PoolFull);
        }
        let key = AuthKemSecretKey::generate(rng);
        let public = PreKeyPublic::new(PreKeyKind::OneTime, key.public_key().clone());
        self.one_time.insert(public.id, Box::new(key));
        Ok(public)
    }

    /// Публічна частина запасного ключа.
    #[must_use]
    pub fn last_resort_public(&self) -> PreKeyPublic {
        PreKeyPublic::new(
            PreKeyKind::LastResort,
            self.last_resort.public_key().clone(),
        )
    }

    /// Кількість одноразових ключів, що лишилися.
    #[must_use]
    pub fn one_time_count(&self) -> usize {
        self.one_time.len()
    }

    /// Чи вже прийнято сесію з таким `init_id`.
    #[must_use]
    pub fn has_responded(&self, init_id: &[u8; 32]) -> bool {
        self.responded.iter().any(|known| known == init_id)
    }

    pub(crate) fn find(&self, id: PreKeyId) -> Option<(&AuthKemSecretKey, PreKeyKind)> {
        if let Some(key) = self.one_time.get(&id) {
            return Some((&**key, PreKeyKind::OneTime));
        }
        (PreKeyId::of(self.last_resort.public_key()) == id)
            .then_some((&self.last_resort, PreKeyKind::LastResort))
    }

    /// Чи є в пулі невитрачений одноразовий ключ із таким id.
    #[must_use]
    pub fn has_one_time(&self, id: PreKeyId) -> bool {
        self.one_time.contains_key(&id)
    }

    /// Прибирає невитрачений одноразовий ключ: його картку витіснено чи строк минув (ADR-0102). Повертає, чи
    /// ключ був у пулі. Запасного ключа не чіпає.
    pub fn discard_one_time(&mut self, id: PreKeyId) -> bool {
        self.one_time.remove(&id).is_some()
    }

    /// Викликається лише після успішного AEAD першого повідомлення.
    pub(crate) fn mark_responded(&mut self, id: PreKeyId, init_id: [u8; 32]) {
        self.one_time.remove(&id);
        if self.responded.len() >= MAX_RESPONDED_INITS {
            self.responded.pop_front();
        }
        self.responded.push_back(init_id);
    }

    /// Серіалізує пул. Результат містить секрети і очищається при знищенні.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let seed = AuthKemSecretKey::SEED_LEN;
        let mut out = Zeroizing::new(Vec::with_capacity(
            1 + seed + 2 + self.one_time.len() * seed + 2 + self.responded.len() * 32,
        ));
        out.push(POOL_VERSION);
        out.extend_from_slice(&*self.last_resort.to_seed());
        // Обмеження нижче гарантують, що кількості вміщаються в u16.
        out.extend_from_slice(&(self.one_time.len() as u16).to_le_bytes());
        for key in self.one_time.values() {
            out.extend_from_slice(&*key.to_seed());
        }
        out.extend_from_slice(&(self.responded.len() as u16).to_le_bytes());
        for init_id in &self.responded {
            out.extend_from_slice(init_id);
        }
        out
    }

    /// Відновлює пул із результату [`Self::to_bytes`].
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильного формату.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        fn take<'a>(input: &mut &'a [u8], count: usize) -> Result<&'a [u8], CryptoError> {
            if input.len() < count {
                return Err(CryptoError::InvalidEncoding);
            }
            let (head, tail) = input.split_at(count);
            *input = tail;
            Ok(head)
        }
        fn count(input: &mut &[u8], limit: usize) -> Result<usize, CryptoError> {
            let raw = take(input, 2)?;
            let value = usize::from(u16::from_le_bytes([raw[0], raw[1]]));
            if value > limit {
                return Err(CryptoError::InvalidEncoding);
            }
            Ok(value)
        }
        fn key(input: &mut &[u8]) -> Result<AuthKemSecretKey, CryptoError> {
            let seed: &[u8; AuthKemSecretKey::SEED_LEN] = take(input, AuthKemSecretKey::SEED_LEN)?
                .try_into()
                .map_err(|_| CryptoError::InvalidEncoding)?;
            Ok(AuthKemSecretKey::from_seed(seed))
        }

        let mut input = bytes;
        if take(&mut input, 1)? != [POOL_VERSION] {
            return Err(CryptoError::InvalidEncoding);
        }
        let last_resort = key(&mut input)?;

        let mut one_time = BTreeMap::new();
        for _ in 0..count(&mut input, MAX_ONE_TIME_PREKEYS)? {
            let secret = key(&mut input)?;
            one_time.insert(PreKeyId::of(secret.public_key()), Box::new(secret));
        }

        let mut responded = VecDeque::new();
        for _ in 0..count(&mut input, MAX_RESPONDED_INITS)? {
            let init_id: [u8; 32] = take(&mut input, 32)?
                .try_into()
                .map_err(|_| CryptoError::InvalidEncoding)?;
            responded.push_back(init_id);
        }
        if !input.is_empty() {
            return Err(CryptoError::InvalidEncoding);
        }
        Ok(Self {
            one_time,
            last_resort,
            responded,
        })
    }
}

impl fmt::Debug for PreKeyPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreKeyPool([REDACTED])")
    }
}

/// Контактна картка: підписаний identity-ключем набір для початку сесії.
///
/// Версія 3 (рішення власника 2026-11-25): `identity (3232) ‖ pre-key (1248) ‖ kind (1) ‖
/// first_contact_tag_key (32) ‖ route_hint_key (32) ‖ expires_at (8, LE) ‖ підпис (3373)`, разом 7926 байтів;
/// підпис у домені [`SigDomain::PreKeyBundle`]. Pre-key — X-Wing і ключ X25519 автентифікації. Ключ першого
/// контакту свій для кожної картки (одноразова, ADR-0102), `route_hint` дає окремий сталий ключ вузла. Картки
/// версій 1 і 2 не розбираються.
#[derive(Clone)]
pub struct PreKeyBundle {
    identity: IdentityPublic,
    prekey: PreKeyPublic,
    first_contact_tag_key: [u8; TagKey::LEN],
    route_hint_key: [u8; TagKey::LEN],
    expires_at: u64,
    signature: HybridSignature,
}

impl PreKeyBundle {
    /// Довжина закодованої картки.
    pub const LEN: usize = IdentityPublic::LEN
        + AuthKemPublicKey::LEN
        + 1
        + 2 * TagKey::LEN
        + 8
        + HybridSignature::LEN;

    /// Версія формату картки.
    pub const VERSION: u8 = 3;

    fn signed_bytes(
        identity: &IdentityPublic,
        prekey: &PreKeyPublic,
        first_contact_tag_key: &[u8; TagKey::LEN],
        route_hint_key: &[u8; TagKey::LEN],
        expires_at: u64,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN - HybridSignature::LEN);
        out.extend_from_slice(&identity.to_bytes());
        out.extend_from_slice(&prekey.key.to_bytes());
        out.push(prekey.kind.as_byte());
        out.extend_from_slice(first_contact_tag_key);
        out.extend_from_slice(route_hint_key);
        out.extend_from_slice(&expires_at.to_le_bytes());
        out
    }

    /// Створює і підписує картку: одноразовий ключ першого контакту й сталий ключ `route_hint`.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::SigningFailed`], якщо не вдалося створити підпис.
    pub fn create<R: CryptoRng + ?Sized>(
        identity: &IdentityKeys,
        prekey: &PreKeyPublic,
        first_contact_tag_key: &TagKey,
        route_hint_key: &TagKey,
        expires_at: u64,
        rng: &mut R,
    ) -> Result<Self, CryptoError> {
        let signed = Self::signed_bytes(
            identity.public(),
            prekey,
            first_contact_tag_key.as_bytes(),
            route_hint_key.as_bytes(),
            expires_at,
        );
        Ok(Self {
            identity: identity.public().clone(),
            prekey: prekey.clone(),
            first_contact_tag_key: *first_contact_tag_key.as_bytes(),
            route_hint_key: *route_hint_key.as_bytes(),
            expires_at,
            signature: identity.sign(SigDomain::PreKeyBundle, &signed, rng)?,
        })
    }

    /// Розбирає картку. Підпис перевіряє [`Self::verify`].
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильного формату (зокрема картки інших версій),
    /// [`CryptoError::InvalidKey`], якщо один із ключів не пройшов перевірку.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        let (identity, rest) = bytes.split_at(IdentityPublic::LEN);
        let (key, rest) = rest.split_at(AuthKemPublicKey::LEN);
        let (kind, rest) = rest.split_at(1);
        let (tag_key, rest) = rest.split_at(TagKey::LEN);
        let (route_hint_key, rest) = rest.split_at(TagKey::LEN);
        let (expires_at, signature) = rest.split_at(8);

        let kind = PreKeyKind::from_byte(kind[0]).ok_or(CryptoError::InvalidEncoding)?;
        Ok(Self {
            identity: IdentityPublic::from_bytes(identity)?,
            prekey: PreKeyPublic::new(kind, AuthKemPublicKey::from_bytes(key)?),
            first_contact_tag_key: tag_key
                .try_into()
                .map_err(|_| CryptoError::InvalidEncoding)?,
            route_hint_key: route_hint_key
                .try_into()
                .map_err(|_| CryptoError::InvalidEncoding)?,
            expires_at: u64::from_le_bytes(
                expires_at
                    .try_into()
                    .map_err(|_| CryptoError::InvalidEncoding)?,
            ),
            signature: HybridSignature::from_bytes(signature)?,
        })
    }

    /// Кодує картку.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Self::signed_bytes(
            &self.identity,
            &self.prekey,
            &self.first_contact_tag_key,
            &self.route_hint_key,
            self.expires_at,
        );
        out.extend_from_slice(&self.signature.to_bytes());
        out
    }

    /// Node ID власника картки.
    #[must_use]
    pub const fn node_id(&self) -> NodeId {
        self.identity.node_id()
    }

    /// Час, після якого картка недійсна (секунди Unix).
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Id pre-key картки: у кожної одноразової картки свій (ADR-0102).
    #[must_use]
    pub const fn prekey_id(&self) -> PreKeyId {
        self.prekey.id()
    }

    /// Перевіряє підпис і термін дії. Лише результат можна передати до
    /// [`crate::Session::initiate`].
    ///
    /// # Помилки
    ///
    /// [`CryptoError::Signature`], якщо підпис недійсний; [`CryptoError::PreKeyExpired`], якщо
    /// `now >= expires_at`.
    pub fn verify(self, now: u64) -> Result<VerifiedPreKeyBundle, CryptoError> {
        let signed = Self::signed_bytes(
            &self.identity,
            &self.prekey,
            &self.first_contact_tag_key,
            &self.route_hint_key,
            self.expires_at,
        );
        self.identity
            .verify(SigDomain::PreKeyBundle, &signed, &self.signature)?;
        if now >= self.expires_at {
            return Err(CryptoError::PreKeyExpired);
        }
        Ok(VerifiedPreKeyBundle(self))
    }

    /// Зобов'язання для QR-коду.
    #[must_use]
    pub fn commitment(&self) -> ContactCommitment {
        let hash = tagged(CONTEXT_CARD, &[&self.to_bytes()]);
        let mut card_hash = [0u8; 16];
        card_hash.copy_from_slice(&hash[..16]);
        ContactCommitment {
            node_id: self.node_id(),
            first_contact_tag_key: self.first_contact_tag_key,
            expires_at: self.expires_at,
            card_hash,
        }
    }
}

impl fmt::Debug for PreKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreKeyBundle")
            .field("node_id", &self.node_id())
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Картка, підпис і термін дії якої перевірено.
#[derive(Clone, Debug)]
pub struct VerifiedPreKeyBundle(PreKeyBundle);

impl VerifiedPreKeyBundle {
    pub(crate) const fn identity(&self) -> &IdentityPublic {
        &self.0.identity
    }

    pub(crate) const fn prekey(&self) -> &PreKeyPublic {
        &self.0.prekey
    }

    /// `first_contact_tag_key` адресата: дає `dest_tag` повідомлень до першої відповіді
    /// ([`TagKey::first_contact_tag`]).
    #[must_use]
    pub fn first_contact_tag_key(&self) -> TagKey {
        TagKey::from_bytes(&self.0.first_contact_tag_key)
    }

    /// Ключ `route_hint` адресата ([`TagKey::route_hint`]).
    #[must_use]
    pub fn route_hint_key(&self) -> TagKey {
        TagKey::from_bytes(&self.0.route_hint_key)
    }

    /// Вид pre-key: інтерфейс окремо позначає сесії на запасному ключі.
    #[must_use]
    pub const fn prekey_kind(&self) -> PreKeyKind {
        self.0.prekey.kind
    }
}

/// Зобов'язання для QR: `node_id (32) ‖ first_contact_tag_key (32) ‖ expires_at (8, LE) ‖
/// H_tag(«card», картка)[0..16]`.
#[derive(Clone)]
pub struct ContactCommitment {
    node_id: NodeId,
    first_contact_tag_key: [u8; TagKey::LEN],
    expires_at: u64,
    card_hash: [u8; 16],
}

impl ContactCommitment {
    /// Довжина закодованого зобов'язання.
    pub const LEN: usize = NodeId::LEN + TagKey::LEN + 8 + 16;

    /// Розбирає зобов'язання.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильної довжини.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: &[u8; Self::LEN] = bytes.try_into().map_err(|_| CryptoError::InvalidEncoding)?;
        let (node_id, rest) = bytes.split_at(NodeId::LEN);
        let (tag_key, rest) = rest.split_at(TagKey::LEN);
        let (expires_at, card_hash) = rest.split_at(8);
        let node_id: [u8; NodeId::LEN] = node_id
            .try_into()
            .map_err(|_| CryptoError::InvalidEncoding)?;
        Ok(Self {
            node_id: NodeId::from_bytes(node_id),
            first_contact_tag_key: tag_key
                .try_into()
                .map_err(|_| CryptoError::InvalidEncoding)?,
            expires_at: u64::from_le_bytes(
                expires_at
                    .try_into()
                    .map_err(|_| CryptoError::InvalidEncoding)?,
            ),
            card_hash: card_hash
                .try_into()
                .map_err(|_| CryptoError::InvalidEncoding)?,
        })
    }

    /// Кодує зобов'язання.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..NodeId::LEN].copy_from_slice(self.node_id.as_bytes());
        out[NodeId::LEN..NodeId::LEN + TagKey::LEN].copy_from_slice(&self.first_contact_tag_key);
        out[NodeId::LEN + TagKey::LEN..NodeId::LEN + TagKey::LEN + 8]
            .copy_from_slice(&self.expires_at.to_le_bytes());
        out[NodeId::LEN + TagKey::LEN + 8..].copy_from_slice(&self.card_hash);
        out
    }

    /// Звіряє повну картку зі зобов'язанням за сталий час. Підпис картки перевіряє
    /// [`PreKeyBundle::verify`].
    #[must_use]
    pub fn matches(&self, card: &PreKeyBundle) -> bool {
        let expected = card.commitment().to_bytes();
        expected[..].ct_eq(&self.to_bytes()[..]).into()
    }
}

impl fmt::Debug for ContactCommitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactCommitment")
            .field("node_id", &self.node_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;

    const EXPIRES: u64 = 1_800_000_000;

    fn fixture(label: &[u8]) -> (IdentityKeys, PreKeyPool, TagKey, PreKeyPublic, TestRng) {
        let mut rng = TestRng::new(label);
        let identity = IdentityKeys::generate(&mut rng);
        let mut pool = PreKeyPool::new(&mut rng);
        let tag_key = TagKey::generate(&mut rng);
        let prekey = pool.generate_one_time(&mut rng).unwrap();
        (identity, pool, tag_key, prekey, rng)
    }

    fn card(label: &[u8]) -> PreKeyBundle {
        card_keys(label).0
    }

    fn card_keys(label: &[u8]) -> (PreKeyBundle, TagKey, TagKey) {
        let (identity, _, first, prekey, mut rng) = fixture(label);
        let route = TagKey::generate(&mut rng);
        let card =
            PreKeyBundle::create(&identity, &prekey, &first, &route, EXPIRES, &mut rng).unwrap();
        (card, first, route)
    }

    #[test]
    fn sizes_match_the_specification() {
        assert_eq!(PreKeyBundle::LEN, 7926);
        assert_eq!(ContactCommitment::LEN, 88);
        assert_eq!(card(b"size").to_bytes().len(), PreKeyBundle::LEN);
    }

    #[test]
    fn card_keys_round_trip() {
        let (card, first, route) = card_keys(b"keys");
        let bytes = card.to_bytes();
        let parsed = PreKeyBundle::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.to_bytes(), bytes);
        let verified = parsed.verify(EXPIRES - 1).unwrap();
        assert_eq!(
            verified.first_contact_tag_key().as_bytes(),
            first.as_bytes()
        );
        assert_eq!(verified.route_hint_key().as_bytes(), route.as_bytes());
        assert_ne!(first.as_bytes(), route.as_bytes());
    }

    /// Підпис покриває ключ `route_hint`: підміна ключа не проходить перевірки.
    #[test]
    fn signature_covers_the_route_key() {
        let (card, _, _) = card_keys(b"route tamper");
        let mut bytes = card.to_bytes();
        let route_at = IdentityPublic::LEN + AuthKemPublicKey::LEN + 1 + TagKey::LEN;
        bytes[route_at] ^= 1;
        assert!(
            PreKeyBundle::from_bytes(&bytes)
                .unwrap()
                .verify(EXPIRES - 1)
                .is_err()
        );
    }

    /// Домен — частина підпису: тіло картки, підписане в іншому домені, не проходить перевірки.
    #[test]
    fn a_card_body_signed_in_another_domain_is_refused() {
        let (identity, _, first, prekey, mut rng) = fixture(b"domain");
        let route = TagKey::generate(&mut rng);
        let signed = PreKeyBundle::signed_bytes(
            identity.public(),
            &prekey,
            first.as_bytes(),
            route.as_bytes(),
            EXPIRES,
        );
        let card = PreKeyBundle {
            identity: identity.public().clone(),
            prekey: prekey.clone(),
            first_contact_tag_key: *first.as_bytes(),
            route_hint_key: *route.as_bytes(),
            expires_at: EXPIRES,
            signature: identity
                .sign(SigDomain::GroupOp, &signed, &mut rng)
                .unwrap(),
        };
        assert_eq!(
            card.verify(EXPIRES - 1).unwrap_err(),
            CryptoError::Signature
        );
    }

    /// Картки старих версій (7830 і 7862 байти) і будь-яка інша довжина не розбираються.
    #[test]
    fn other_lengths_and_old_versions_are_refused() {
        let bytes = card(b"lengths").to_bytes();
        for len in [7830, 7862, PreKeyBundle::LEN - 1, PreKeyBundle::LEN + 1] {
            let mut copy = bytes.clone();
            copy.resize(len, 0);
            assert_eq!(
                PreKeyBundle::from_bytes(&copy).unwrap_err(),
                CryptoError::InvalidEncoding,
                "{len}"
            );
        }
    }

    /// Витіснена чи прострочена картка забирає свій невитрачений pre-key з пулу (ADR-0102); запасний лишається.
    #[test]
    fn a_discarded_one_time_key_leaves_the_pool() {
        let (_, mut pool, _, prekey, mut rng) = fixture(b"discard");
        let other = pool.generate_one_time(&mut rng).unwrap();
        let id = PreKeyId::of(&prekey.key);
        assert!(pool.has_one_time(id));
        assert!(pool.discard_one_time(id));
        assert!(!pool.has_one_time(id));
        assert!(pool.find(id).is_none(), "ключа немає й для розшифрування");
        assert!(!pool.discard_one_time(id), "другий раз — нічого");
        assert!(pool.has_one_time(PreKeyId::of(&other.key)));
        let last_resort = PreKeyId::of(pool.last_resort.public_key());
        assert!(!pool.discard_one_time(last_resort));
        assert!(
            pool.find(last_resort).is_some(),
            "запасний ключ не чіпається"
        );
    }

    #[test]
    fn card_round_trip_and_verification() {
        let original = card(b"round trip");
        let parsed = PreKeyBundle::from_bytes(&original.to_bytes()).unwrap();
        assert_eq!(parsed.to_bytes(), original.to_bytes());
        assert_eq!(parsed.node_id(), original.node_id());
        parsed.verify(EXPIRES - 1).unwrap();
    }

    #[test]
    fn expired_card_is_rejected() {
        assert_eq!(
            card(b"expired").verify(EXPIRES).unwrap_err(),
            CryptoError::PreKeyExpired
        );
    }

    /// Підпис покриває кожне поле картки.
    #[test]
    fn tampering_with_any_signed_field_is_rejected() {
        let bytes = card(b"tamper").to_bytes();
        // pre-key, kind, ключ тега, expires_at
        for position in [
            IdentityPublic::LEN + 40,
            IdentityPublic::LEN + AuthKemPublicKey::LEN,
            IdentityPublic::LEN + AuthKemPublicKey::LEN + 1,
            IdentityPublic::LEN + AuthKemPublicKey::LEN + 1 + 2 * TagKey::LEN,
        ] {
            let mut bad = bytes.clone();
            bad[position] ^= 1;
            let parsed = PreKeyBundle::from_bytes(&bad);
            if let Ok(parsed) = parsed {
                assert_eq!(
                    parsed.verify(0).unwrap_err(),
                    CryptoError::Signature,
                    "позиція {position}"
                );
            }
        }
    }

    #[test]
    fn card_of_another_identity_is_rejected() {
        let alice = card(b"alice").to_bytes();
        let bob = card(b"bob").to_bytes();
        let mut mixed = alice;
        mixed[..IdentityPublic::LEN].copy_from_slice(&bob[..IdentityPublic::LEN]);
        let parsed = PreKeyBundle::from_bytes(&mixed).unwrap();
        assert_eq!(parsed.verify(0).unwrap_err(), CryptoError::Signature);
    }

    #[test]
    fn commitment_matches_only_its_card() {
        let original = card(b"commitment");
        let commitment = original.commitment();
        assert!(commitment.matches(&original));
        assert!(!commitment.matches(&card(b"other")));

        let bytes = commitment.to_bytes();
        for position in [
            0,
            NodeId::LEN,
            NodeId::LEN + TagKey::LEN,
            ContactCommitment::LEN - 1,
        ] {
            let mut bad = bytes;
            bad[position] ^= 1;
            let bad = ContactCommitment::from_bytes(&bad).unwrap();
            assert!(!bad.matches(&original), "позиція {position}");
        }
    }

    #[test]
    fn commitment_binds_the_published_fields() {
        let original = card(b"fields");
        let bytes = original.commitment().to_bytes();
        assert_eq!(&bytes[..NodeId::LEN], original.node_id().as_bytes());
        assert_eq!(
            &bytes[NodeId::LEN + TagKey::LEN..NodeId::LEN + TagKey::LEN + 8],
            &EXPIRES.to_le_bytes()
        );
        assert_eq!(
            &bytes[NodeId::LEN + TagKey::LEN + 8..],
            &tagged("qrier 2026-11-25 card v1", &[&original.to_bytes()])[..16]
        );
    }

    #[test]
    fn pool_keeps_one_time_keys_until_marked() {
        let (_, mut pool, _, prekey, mut rng) = fixture(b"pool");
        assert_eq!(pool.one_time_count(), 1);
        assert_eq!(pool.find(prekey.id()).unwrap().1, PreKeyKind::OneTime);

        pool.mark_responded(prekey.id(), [7u8; 32]);
        assert_eq!(pool.one_time_count(), 0);
        assert!(pool.find(prekey.id()).is_none());
        assert!(pool.has_responded(&[7u8; 32]));

        let last_resort = pool.last_resort_public();
        assert_eq!(
            pool.find(last_resort.id()).unwrap().1,
            PreKeyKind::LastResort
        );
        pool.mark_responded(last_resort.id(), [8u8; 32]);
        assert!(
            pool.find(last_resort.id()).is_some(),
            "запасний ключ лишається"
        );

        let again = pool.generate_one_time(&mut rng).unwrap();
        assert_ne!(again.id(), prekey.id());
    }

    #[test]
    fn pool_round_trip() {
        let (_, mut pool, _, prekey, mut rng) = fixture(b"pool bytes");
        pool.generate_one_time(&mut rng).unwrap();
        pool.mark_responded(PreKeyId([9u8; 8]), [3u8; 32]);
        let bytes = pool.to_bytes();
        let restored = PreKeyPool::from_bytes(&bytes).unwrap();
        assert_eq!(&*restored.to_bytes(), &*bytes);
        assert!(restored.find(prekey.id()).is_some());
        assert!(restored.has_responded(&[3u8; 32]));
    }

    #[test]
    fn pool_limits_are_enforced() {
        let (_, mut pool, _, _, mut rng) = fixture(b"limits");
        for i in 0..(MAX_RESPONDED_INITS + 5) {
            let mut init = [0u8; 32];
            init[..8].copy_from_slice(&(i as u64).to_le_bytes());
            pool.mark_responded(PreKeyId([0u8; 8]), init);
        }
        assert_eq!(pool.responded.len(), MAX_RESPONDED_INITS);
        assert!(
            !pool.has_responded(&[0u8; 32]),
            "найстаріший запис витіснено"
        );

        while pool.one_time_count() < MAX_ONE_TIME_PREKEYS {
            pool.generate_one_time(&mut rng).unwrap();
        }
        assert_eq!(
            pool.generate_one_time(&mut rng).unwrap_err(),
            CryptoError::PoolFull
        );
    }

    #[test]
    fn debug_does_not_reveal_secrets() {
        let (_, pool, tag_key, _, _) = fixture(b"debug");
        assert_eq!(format!("{pool:?}"), "PreKeyPool([REDACTED])");
        assert_eq!(format!("{tag_key:?}"), "TagKey([REDACTED])");
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn parsers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..9000)) {
            let _ = PreKeyBundle::from_bytes(&bytes);
            let _ = ContactCommitment::from_bytes(&bytes);
            let _ = PreKeyPool::from_bytes(&bytes);
        }
    }
}
