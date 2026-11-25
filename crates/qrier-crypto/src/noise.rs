//! Обгортка Noise без вводу-виводу: шифрування лінка між двома вузлами.
//!
//! Патерни `Noise_XX_25519_ChaChaPoly_SHA256` та `Noise_IK_25519_ChaChaPoly_SHA256`, реалізація
//! `snow` із власним резолвером: SHA-256 на `sha2` 0.11 і X25519, що відкидає нульовий результат обміну
//! (рішення власника 2026-11-25). До `prologue` входять версія протоколу і транспорт ([`NoisePrologue`]), тому будь-яка
//! розбіжність або підміна цих значень призводить до збою рукостискання.
//!
//! **Сам Noise тут класичний.** Постквантову властивість лінка дає `qrier-sync`: після рукостискання
//! вузли обмінюються гібридними KEM ciphertext і викликають [`NoiseTransport::rekey`] ключами,
//! виведеними з [`NoiseTransport::handshake_hash`] і гібридного секрету (ADR-0015).
//!
//! Ефемерні ключі Noise створює `snow` через `getrandom`, а не через параметр `rng`, тому ця частина
//! не детермінована (ADR-0014). Випадковість викликача використовує лише [`LinkKey::generate`].
//!
//! # Приклад
//!
//! ```
//! use qrier_crypto::noise::{
//!     InitiatorPattern, LinkKey, NoiseHandshake, NoisePrologue, ResponderPattern,
//! };
//! use rand_core::UnwrapErr;
//!
//! let mut rng = UnwrapErr(getrandom::SysRng);
//! let (a_key, b_key) = (LinkKey::generate(&mut rng), LinkKey::generate(&mut rng));
//! let prologue = NoisePrologue { protocol_version: 1, transport_id: 2 };
//!
//! let mut a = NoiseHandshake::initiator(InitiatorPattern::Xx, &a_key, prologue)?;
//! let mut b = NoiseHandshake::responder(ResponderPattern::Xx, &b_key, prologue)?;
//! let (mut wire, mut out) = ([0u8; 256], [0u8; 256]);
//!
//! let n = a.write_message(b"", &mut wire)?;
//! b.read_message(&wire[..n], &mut out)?;
//! let n = b.write_message(b"", &mut wire)?;
//! a.read_message(&wire[..n], &mut out)?;
//! let n = a.write_message(b"", &mut wire)?;
//! b.read_message(&wire[..n], &mut out)?;
//!
//! let mut a = a.into_transport()?;
//! let mut b = b.into_transport()?;
//! assert_eq!(a.handshake_hash(), b.handshake_hash());
//!
//! let n = a.write_message(b"hello", &mut wire)?;
//! let m = b.read_message(&wire[..n], &mut out)?;
//! assert_eq!(&out[..m], b"hello");
//! # Ok::<(), qrier_crypto::CryptoError>(())
//! ```
//!
//! Ключ лінка не можна скопіювати:
//!
//! ```compile_fail
//! # use qrier_crypto::noise::LinkKey;
//! # fn f(key: &LinkKey) {
//! let _: LinkKey = key.clone();
//! # }
//! ```

use core::fmt;

use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use snow::Builder;
use snow::params::{CipherChoice, DHChoice, HashChoice};
use snow::resolvers::CryptoResolver;
use snow::types::{Cipher, Dh, Hash, Random};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::aead;
use crate::kem::x25519_public;

const XX: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const IK: &str = "Noise_IK_25519_ChaChaPoly_SHA256";
const KEY_LEN: usize = 32;

/// SHA-256 на `sha2` 0.11 з дерева крейта: вбудований SHA-256 `snow` 0.10 тягнув би `sha2` 0.10 (рішення власника
/// 2026-11-25, питання 5).
#[derive(Default)]
struct Sha256Hash(Sha256);

impl Hash for Sha256Hash {
    fn name(&self) -> &'static str {
        "SHA256"
    }

    fn block_len(&self) -> usize {
        64
    }

    fn hash_len(&self) -> usize {
        32
    }

    fn reset(&mut self) {
        self.0 = Sha256::new();
    }

    fn input(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn result(&mut self, out: &mut [u8]) {
        out[..32].copy_from_slice(&self.0.finalize_reset());
    }
}

/// X25519 на `x25519-dalek`, як і решта крейта. Нульовий результат обміну — помилка `Dh` (рішення власника
/// 2026-11-25, питання 5): вбудований X25519 `snow` 0.10 його не відкидає. Секрет
/// затирається при знищенні.
#[derive(Default)]
struct X25519Dh {
    secret: Zeroizing<[u8; KEY_LEN]>,
    public: [u8; KEY_LEN],
}

impl Dh for X25519Dh {
    fn name(&self) -> &'static str {
        "25519"
    }

    fn pub_len(&self) -> usize {
        KEY_LEN
    }

    fn priv_len(&self) -> usize {
        KEY_LEN
    }

    fn set(&mut self, privkey: &[u8]) {
        self.secret.copy_from_slice(&privkey[..KEY_LEN]);
        self.public = x25519_public(&self.secret);
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        rng.try_fill_bytes(&mut self.secret[..])?;
        self.public = x25519_public(&self.secret);
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        &self.public
    }

    fn privkey(&self) -> &[u8] {
        &self.secret[..]
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        let remote: [u8; KEY_LEN] = pubkey
            .get(..KEY_LEN)
            .and_then(|key| key.try_into().ok())
            .ok_or(snow::Error::Dh)?;
        let shared = StaticSecret::from(*self.secret).diffie_hellman(&X25519Public::from(remote));
        if !shared.was_contributory() {
            return Err(snow::Error::Dh);
        }
        out[..KEY_LEN].copy_from_slice(shared.as_bytes());
        Ok(())
    }
}

/// ChaCha20-Poly1305 Noise (nonce — 4 нульові байти ‖ лічильник, LE; Noise §12.3) на `chacha20poly1305` 0.11
/// крейта. Ключ затирається при знищенні.
#[derive(Default)]
struct ChaChaPoly(Zeroizing<[u8; KEY_LEN]>);

impl ChaChaPoly {
    fn nonce(counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        nonce
    }
}

impl Cipher for ChaChaPoly {
    fn name(&self) -> &'static str {
        "ChaChaPoly"
    }

    fn set(&mut self, key: &[u8; KEY_LEN]) {
        self.0.copy_from_slice(key);
    }

    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        // Шифрування з дійсним ключем і nonce не має помилок; `snow` дає `out` потрібної довжини.
        let wire = aead::seal(&self.0, &Self::nonce(nonce), authtext, plaintext)
            .unwrap_or_else(|_| unreachable!("ChaCha20-Poly1305 шифрує завжди"));
        out[..wire.len()].copy_from_slice(&wire);
        wire.len()
    }

    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        let plain = aead::open(&self.0, &Self::nonce(nonce), authtext, ciphertext)
            .map_err(|_| snow::Error::Decrypt)?;
        out[..plain.len()].copy_from_slice(&plain);
        Ok(plain.len())
    }
}

/// Випадковість ефемерних ключів Noise — генератор ОС, як і раніше в `snow` (`getrandom`).
struct OsRandom;

impl Random for OsRandom {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
        getrandom::fill(dest).map_err(|_| snow::Error::Rng)
    }
}

/// Резолвер Qrier (рішення власника 2026-11-25, питання 5): SHA-256 на `sha2` 0.11, X25519 з перевіркою
/// нульового результату, ChaCha20-Poly1305 крейта, випадковість ОС. Вбудованого резолвера `snow` немає:
/// без нього `snow` не тягне ні `sha2` 0.10, ні `blake2`, ні власних `curve25519-dalek` і `chacha20poly1305`.
struct Resolver;

impl CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(OsRandom))
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        matches!(choice, DHChoice::Curve25519).then(|| Box::new(X25519Dh::default()) as Box<dyn Dh>)
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        matches!(choice, HashChoice::SHA256)
            .then(|| Box::new(Sha256Hash::default()) as Box<dyn Hash>)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        matches!(choice, CipherChoice::ChaChaPoly)
            .then(|| Box::new(ChaChaPoly::default()) as Box<dyn Cipher>)
    }
}

/// Довжина хешу рукостискання (SHA-256).
pub const HANDSHAKE_HASH_LEN: usize = 32;
/// Найбільша довжина одного повідомлення Noise [Noise §3].
pub const MAX_MESSAGE_LEN: usize = 65_535;

/// Статичний ключ X25519 лінка. Не є identity-ключем. Очищається при знищенні.
pub struct LinkKey {
    secret: Zeroizing<[u8; KEY_LEN]>,
    public: [u8; KEY_LEN],
}

impl LinkKey {
    /// Створює новий випадковий ключ.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut secret = Zeroizing::new([0u8; KEY_LEN]);
        rng.fill_bytes(&mut secret[..]);
        Self::from_secret(secret)
    }

    /// Відновлює ключ із байтів секрету.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        Self::from_secret(Zeroizing::new(*bytes))
    }

    fn from_secret(secret: Zeroizing<[u8; KEY_LEN]>) -> Self {
        let public = x25519_public(&secret);
        Self { secret, public }
    }

    /// Байти секрету.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.secret
    }

    /// Публічний ключ.
    #[must_use]
    pub const fn public(&self) -> &[u8; KEY_LEN] {
        &self.public
    }
}

impl fmt::Debug for LinkKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// Вміст `prologue`: `protocol_version (2, LE) ‖ transport_id (2, LE)`. Обидві сторони мають
/// передати однакові значення, інакше рукостискання завершиться помилкою.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoisePrologue {
    /// Версія протоколу зустрічі.
    pub protocol_version: u16,
    /// Ідентифікатор транспорту.
    pub transport_id: u16,
}

impl NoisePrologue {
    /// Кодування `prologue`.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 4] {
        let mut out = [0u8; 4];
        out[..2].copy_from_slice(&self.protocol_version.to_le_bytes());
        out[2..].copy_from_slice(&self.transport_id.to_le_bytes());
        out
    }
}

/// Патерн рукостискання ініціатора.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitiatorPattern<'a> {
    /// Співрозмовник невідомий: статичні ключі передаються зашифрованими.
    Xx,
    /// Статичний ключ співрозмовника відомий.
    Ik {
        /// Публічний статичний ключ відповідача.
        remote_static: &'a [u8; KEY_LEN],
    },
}

/// Патерн рукостискання відповідача.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponderPattern {
    /// Див. [`InitiatorPattern::Xx`].
    Xx,
    /// Див. [`InitiatorPattern::Ik`].
    Ik,
}

fn noise_error<T>(_: T) -> CryptoError {
    CryptoError::Noise
}

fn builder<'a>(
    name: &str,
    local: &'a [u8; KEY_LEN],
    remote: Option<&'a [u8; KEY_LEN]>,
    prologue: &'a [u8],
) -> Result<Builder<'a>, CryptoError> {
    let params = name.parse().map_err(noise_error)?;
    let builder = Builder::with_resolver(params, Box::new(Resolver))
        .local_private_key(&local[..])
        .map_err(noise_error)?
        .prologue(prologue)
        .map_err(noise_error)?;
    match remote {
        Some(key) => builder.remote_public_key(&key[..]).map_err(noise_error),
        None => Ok(builder),
    }
}

/// Рукостискання. Після будь-якої помилки об'єкт слід відкинути й почати спочатку.
pub struct NoiseHandshake {
    state: snow::HandshakeState,
}

impl NoiseHandshake {
    /// Починає рукостискання як ініціатор.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::Noise`], якщо `snow` не може створити стан.
    pub fn initiator(
        pattern: InitiatorPattern<'_>,
        local: &LinkKey,
        prologue: NoisePrologue,
    ) -> Result<Self, CryptoError> {
        let (name, remote) = match pattern {
            InitiatorPattern::Xx => (XX, None),
            InitiatorPattern::Ik { remote_static } => (IK, Some(remote_static)),
        };
        let prologue = prologue.to_bytes();
        let state = builder(name, &local.secret, remote, &prologue)?
            .build_initiator()
            .map_err(noise_error)?;
        Ok(Self { state })
    }

    /// Починає рукостискання як відповідач.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::Noise`], якщо `snow` не може створити стан.
    pub fn responder(
        pattern: ResponderPattern,
        local: &LinkKey,
        prologue: NoisePrologue,
    ) -> Result<Self, CryptoError> {
        let name = match pattern {
            ResponderPattern::Xx => XX,
            ResponderPattern::Ik => IK,
        };
        let prologue = prologue.to_bytes();
        let state = builder(name, &local.secret, None, &prologue)?
            .build_responder()
            .map_err(noise_error)?;
        Ok(Self { state })
    }

    /// Записує наступне повідомлення рукостискання в `out` і повертає його довжину.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::Noise`], якщо зараз не черга цієї сторони або `out` замалий.
    pub fn write_message(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        self.state.write_message(payload, out).map_err(noise_error)
    }

    /// Читає наступне повідомлення рукостискання і повертає довжину `payload` в `out`.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::Noise`], зокрема за підміни повідомлення чи розбіжності `prologue`.
    pub fn read_message(&mut self, message: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        self.state.read_message(message, out).map_err(noise_error)
    }

    /// Чи завершено рукостискання.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// Статичний ключ співрозмовника, якщо він уже відомий.
    #[must_use]
    pub fn remote_static(&self) -> Option<[u8; KEY_LEN]> {
        remote_static_of(self.state.get_remote_static())
    }

    /// Переходить до шифрування трафіку.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::Noise`], якщо рукостискання не завершено.
    pub fn into_transport(self) -> Result<NoiseTransport, CryptoError> {
        // Після переходу `snow` хешу вже не надає, тому його збережено тут.
        let handshake_hash: [u8; HANDSHAKE_HASH_LEN] = self
            .state
            .get_handshake_hash()
            .try_into()
            .map_err(noise_error)?;
        let state = self.state.into_transport_mode().map_err(noise_error)?;
        Ok(NoiseTransport {
            state,
            handshake_hash,
        })
    }
}

impl fmt::Debug for NoiseHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseHandshake")
            .field("finished", &self.is_finished())
            .finish_non_exhaustive()
    }
}

fn remote_static_of(bytes: Option<&[u8]>) -> Option<[u8; KEY_LEN]> {
    bytes.and_then(|key| key.try_into().ok())
}

/// Зашифрований лінк після рукостискання.
pub struct NoiseTransport {
    state: snow::TransportState,
    handshake_hash: [u8; HANDSHAKE_HASH_LEN],
}

impl NoiseTransport {
    /// Хеш рукостискання: однаковий в обох сторін і різний для кожного рукостискання. Вхід
    /// виведення ключів для PQ-rekey у `qrier-sync`.
    #[must_use]
    pub const fn handshake_hash(&self) -> &[u8; HANDSHAKE_HASH_LEN] {
        &self.handshake_hash
    }

    /// Замінює ключі обох напрямків: `initiator_key` шифрує трафік від ініціатора,
    /// `responder_key` від відповідача. Обидві сторони передають значення в тому самому порядку
    /// і викликають функцію між тими самими повідомленнями. Лічильники nonce не скидаються.
    pub fn rekey(&mut self, initiator_key: &[u8; KEY_LEN], responder_key: &[u8; KEY_LEN]) {
        self.state
            .rekey_manually(Some(initiator_key), Some(responder_key));
    }

    /// Шифрує `payload` в `out` і повертає довжину результату.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::Noise`], якщо `out` замалий або `payload` задовгий.
    pub fn write_message(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        self.state.write_message(payload, out).map_err(noise_error)
    }

    /// Розшифровує повідомлення в `out` і повертає довжину результату.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::Noise`] за підміни, неправильного порядку чи неправильного ключа.
    pub fn read_message(&mut self, message: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        self.state.read_message(message, out).map_err(noise_error)
    }

    /// Статичний ключ співрозмовника.
    #[must_use]
    pub fn remote_static(&self) -> Option<[u8; KEY_LEN]> {
        remote_static_of(self.state.get_remote_static())
    }

    /// Чи є ця сторона ініціатором.
    #[must_use]
    pub fn is_initiator(&self) -> bool {
        self.state.is_initiator()
    }
}

impl fmt::Debug for NoiseTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseTransport")
            .field("handshake_hash", &self.handshake_hash)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;
    use serde_json::Value;

    const PROLOGUE: NoisePrologue = NoisePrologue {
        protocol_version: 1,
        transport_id: 7,
    };

    fn keys(label: &[u8]) -> (LinkKey, LinkKey) {
        let mut rng = TestRng::new(label);
        (LinkKey::generate(&mut rng), LinkKey::generate(&mut rng))
    }

    /// Резолвер відкидає нульовий обмін X25519 (рішення власника 2026-11-25, питання 5): точка малого порядку від
    /// співрозмовника дає помилку, а не нульовий секрет. Вбудований X25519 `snow` 0.10 цього не робить.
    #[test]
    fn dh_with_a_small_order_point_is_refused() {
        let mut dh = X25519Dh::default();
        dh.set(&[7u8; KEY_LEN]);
        let mut out = [0u8; KEY_LEN];
        let mut order_eight = [0u8; KEY_LEN];
        order_eight.copy_from_slice(&[
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ]);
        let mut one = [0u8; KEY_LEN];
        one[0] = 1;
        for point in [[0u8; KEY_LEN], one, order_eight] {
            assert!(dh.dh(&point, &mut out).is_err(), "{point:02x?}");
        }
        // Звичайний ключ проходить.
        let other = x25519_public(&Zeroizing::new([9u8; KEY_LEN]));
        dh.dh(&other, &mut out).unwrap();
        assert_ne!(out, [0u8; KEY_LEN]);
    }

    /// Передає повідомлення рукостискання, перше помилкове читання повертає помилку.
    fn step(
        from: &mut NoiseHandshake,
        to: &mut NoiseHandshake,
        payload: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let (mut wire, mut out) = (vec![0u8; 1024], vec![0u8; 1024]);
        let n = from.write_message(payload, &mut wire)?;
        let m = to.read_message(&wire[..n], &mut out)?;
        out.truncate(m);
        Ok(out)
    }

    fn start_xx(
        a: &LinkKey,
        b: &LinkKey,
        pa: NoisePrologue,
        pb: NoisePrologue,
    ) -> (NoiseHandshake, NoiseHandshake) {
        (
            NoiseHandshake::initiator(InitiatorPattern::Xx, a, pa).unwrap(),
            NoiseHandshake::responder(ResponderPattern::Xx, b, pb).unwrap(),
        )
    }

    fn start_ik(
        a: &LinkKey,
        b: &LinkKey,
        pa: NoisePrologue,
        pb: NoisePrologue,
    ) -> (NoiseHandshake, NoiseHandshake) {
        let remote_static = b.public();
        (
            NoiseHandshake::initiator(InitiatorPattern::Ik { remote_static }, a, pa).unwrap(),
            NoiseHandshake::responder(ResponderPattern::Ik, b, pb).unwrap(),
        )
    }

    fn run_xx(
        mut a: NoiseHandshake,
        mut b: NoiseHandshake,
    ) -> Result<(NoiseTransport, NoiseTransport), CryptoError> {
        step(&mut a, &mut b, b"")?;
        step(&mut b, &mut a, b"")?;
        step(&mut a, &mut b, b"")?;
        Ok((a.into_transport()?, b.into_transport()?))
    }

    fn run_ik(
        mut a: NoiseHandshake,
        mut b: NoiseHandshake,
    ) -> Result<(NoiseTransport, NoiseTransport), CryptoError> {
        step(&mut a, &mut b, b"")?;
        step(&mut b, &mut a, b"")?;
        Ok((a.into_transport()?, b.into_transport()?))
    }

    fn send(
        from: &mut NoiseTransport,
        to: &mut NoiseTransport,
        payload: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let (mut wire, mut out) = (vec![0u8; 1024], vec![0u8; 1024]);
        let n = from.write_message(payload, &mut wire)?;
        let m = to.read_message(&wire[..n], &mut out)?;
        out.truncate(m);
        Ok(out)
    }

    #[test]
    fn both_patterns_agree_on_the_hash_and_the_static_keys() {
        let (a_key, b_key) = keys(b"patterns");
        let xx = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
        let ik = start_ik(&a_key, &b_key, PROLOGUE, PROLOGUE);
        for (mut a, mut b) in [run_xx(xx.0, xx.1).unwrap(), run_ik(ik.0, ik.1).unwrap()] {
            // Обов'язкова вимога власника: хеш рукостискання доступний на транспорті.
            assert_eq!(a.handshake_hash(), b.handshake_hash());
            assert_eq!(a.remote_static().unwrap(), *b_key.public());
            assert_eq!(b.remote_static().unwrap(), *a_key.public());
            assert!(a.is_initiator());
            assert!(!b.is_initiator());
            assert_eq!(send(&mut a, &mut b, b"from a").unwrap(), b"from a");
            assert_eq!(send(&mut b, &mut a, b"from b").unwrap(), b"from b");
        }
    }

    #[test]
    fn payload_in_handshake_messages_is_delivered() {
        let (a_key, b_key) = keys(b"payload");
        let (mut a, mut b) = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
        assert_eq!(step(&mut a, &mut b, b"one").unwrap(), b"one");
        assert!(!a.is_finished());
        assert_eq!(step(&mut b, &mut a, b"two").unwrap(), b"two");
        assert_eq!(a.remote_static().unwrap(), *b_key.public());
        assert_eq!(step(&mut a, &mut b, b"three").unwrap(), b"three");
        assert!(a.is_finished() && b.is_finished());
        assert_eq!(b.remote_static().unwrap(), *a_key.public());
    }

    /// Кожне рукостискання має власний хеш, навіть за тих самих статичних ключів.
    #[test]
    fn every_handshake_has_its_own_hash() {
        let (a_key, b_key) = keys(b"fresh hash");
        let first = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
        let second = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
        let (first, _) = run_xx(first.0, first.1).unwrap();
        let (second, _) = run_xx(second.0, second.1).unwrap();
        assert_ne!(first.handshake_hash(), second.handshake_hash());
    }

    /// Обов'язкова вимога власника: зміна версії або транспорту призводить до збою рукостискання.
    #[test]
    fn prologue_mismatch_fails_the_handshake() {
        let (a_key, b_key) = keys(b"prologue");
        let other_version = NoisePrologue {
            protocol_version: 2,
            ..PROLOGUE
        };
        let other_transport = NoisePrologue {
            transport_id: 8,
            ..PROLOGUE
        };
        for other in [other_version, other_transport] {
            for (left, right) in [(PROLOGUE, other), (other, PROLOGUE)] {
                let xx = start_xx(&a_key, &b_key, left, right);
                assert_eq!(run_xx(xx.0, xx.1).unwrap_err(), CryptoError::Noise);
                let ik = start_ik(&a_key, &b_key, left, right);
                assert_eq!(run_ik(ik.0, ik.1).unwrap_err(), CryptoError::Noise);
            }
        }
        // Контроль: однакові значення, відмінні від типових, проходять.
        let xx = start_xx(&a_key, &b_key, other_version, other_version);
        run_xx(xx.0, xx.1).unwrap();
        let ik = start_ik(&a_key, &b_key, other_transport, other_transport);
        run_ik(ik.0, ik.1).unwrap();
    }

    #[test]
    fn prologue_encoding_is_exact() {
        let prologue = NoisePrologue {
            protocol_version: 0x0201,
            transport_id: 0x0403,
        };
        assert_eq!(prologue.to_bytes(), [1, 2, 3, 4]);
    }

    #[test]
    fn ik_with_a_wrong_remote_key_fails() {
        let (a_key, b_key) = keys(b"ik wrong");
        let (other, _) = keys(b"ik other");
        let remote_static = other.public();
        let a = NoiseHandshake::initiator(InitiatorPattern::Ik { remote_static }, &a_key, PROLOGUE);
        let b = NoiseHandshake::responder(ResponderPattern::Ik, &b_key, PROLOGUE);
        assert_eq!(
            run_ik(a.unwrap(), b.unwrap()).unwrap_err(),
            CryptoError::Noise
        );
    }

    #[test]
    fn tampered_handshake_message_fails() {
        let (a_key, b_key) = keys(b"tamper");
        let (mut a, mut b) = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
        let (mut wire, mut out) = ([0u8; 512], [0u8; 512]);
        let n = a.write_message(b"", &mut wire).unwrap();
        b.read_message(&wire[..n], &mut out).unwrap();
        let n = b.write_message(b"", &mut wire).unwrap();
        wire[n - 1] ^= 1;
        assert_eq!(
            a.read_message(&wire[..n], &mut out).unwrap_err(),
            CryptoError::Noise
        );
    }

    #[test]
    fn transport_requires_a_finished_handshake() {
        let (a_key, b_key) = keys(b"unfinished");
        let (mut a, mut b) = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
        step(&mut a, &mut b, b"").unwrap();
        assert_eq!(a.into_transport().unwrap_err(), CryptoError::Noise);
    }

    #[test]
    fn messages_out_of_turn_and_short_buffers_are_errors() {
        let (a_key, b_key) = keys(b"turn");
        let (mut a, _) = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
        let mut small = [0u8; 4];
        assert_eq!(
            a.write_message(b"", &mut small).unwrap_err(),
            CryptoError::Noise
        );
        let (mut a, mut b) = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
        let mut wire = [0u8; 512];
        let n = a.write_message(b"", &mut wire).unwrap();
        assert_eq!(
            a.read_message(&wire[..n], &mut [0u8; 512]).unwrap_err(),
            CryptoError::Noise
        );
        assert_eq!(
            b.write_message(b"", &mut wire).unwrap_err(),
            CryptoError::Noise
        );
    }

    #[test]
    fn transport_rejects_tampering_replay_and_short_buffers() {
        let (a_key, b_key) = keys(b"transport");
        let xx = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
        let (mut a, mut b) = run_xx(xx.0, xx.1).unwrap();
        let (mut wire, mut out) = ([0u8; 512], [0u8; 512]);
        let n = a.write_message(b"message", &mut wire).unwrap();
        let mut tampered = wire;
        tampered[0] ^= 1;
        assert_eq!(
            b.read_message(&tampered[..n], &mut out).unwrap_err(),
            CryptoError::Noise
        );
        b.read_message(&wire[..n], &mut out).unwrap();
        assert_eq!(
            b.read_message(&wire[..n], &mut out).unwrap_err(),
            CryptoError::Noise,
            "повтор"
        );
        assert_eq!(
            a.write_message(b"message", &mut [0u8; 4]).unwrap_err(),
            CryptoError::Noise
        );
    }

    /// Обов'язкова вимога власника: rekey обох напрямків.
    #[test]
    fn rekey_replaces_both_directions() {
        let (a_key, b_key) = keys(b"rekey");
        let (k1, k2) = ([0x11u8; 32], [0x22u8; 32]);
        let xx = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
        let (mut a, mut b) = run_xx(xx.0, xx.1).unwrap();
        a.rekey(&k1, &k2);
        b.rekey(&k1, &k2);
        assert_eq!(send(&mut a, &mut b, b"from a").unwrap(), b"from a");
        assert_eq!(send(&mut b, &mut a, b"from b").unwrap(), b"from b");
    }

    /// Кожен ключ стосується свого напрямку: відправник-ініціатор використовує перший ключ.
    #[test]
    fn rekey_keys_belong_to_their_directions() {
        let (a_key, b_key) = keys(b"rekey directions");
        let (k1, k2, wrong) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);

        // Лише ключ ініціатора розбігається: напрямок від відповідача працює.
        let xx = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
        let (mut a, mut b) = run_xx(xx.0, xx.1).unwrap();
        a.rekey(&k1, &k2);
        b.rekey(&wrong, &k2);
        assert_eq!(send(&mut b, &mut a, b"from b").unwrap(), b"from b");
        assert_eq!(
            send(&mut a, &mut b, b"from a").unwrap_err(),
            CryptoError::Noise
        );

        // Лише ключ відповідача розбігається: напрямок від ініціатора працює.
        let xx = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
        let (mut a, mut b) = run_xx(xx.0, xx.1).unwrap();
        a.rekey(&k1, &k2);
        b.rekey(&k1, &wrong);
        assert_eq!(send(&mut a, &mut b, b"from a").unwrap(), b"from a");
        assert_eq!(
            send(&mut b, &mut a, b"from b").unwrap_err(),
            CryptoError::Noise
        );
    }

    /// Після rekey старі ключі більше не діють: зловмисник зі зламаним Noise втрачає лінк.
    #[test]
    fn rekey_removes_the_old_keys() {
        let (a_key, b_key) = keys(b"rekey old");
        let xx = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
        let (mut a, mut b) = run_xx(xx.0, xx.1).unwrap();
        a.rekey(&[0x11; 32], &[0x22; 32]);
        assert_eq!(
            send(&mut a, &mut b, b"x").unwrap_err(),
            CryptoError::Noise,
            "b ще зі старими ключами"
        );
    }

    #[test]
    fn link_key_round_trip_and_debug() {
        let (key, _) = keys(b"link key");
        let restored = LinkKey::from_bytes(key.as_bytes());
        assert_eq!(restored.public(), key.public());
        let secret = format!("{:?}", &key.as_bytes()[..4]);
        assert!(!format!("{key:?}").contains(&secret[1..secret.len() - 1]));

        let xx = start_xx(&key, &restored, PROLOGUE, PROLOGUE);
        assert!(format!("{:?}", xx.0).starts_with("NoiseHandshake"));
        let (transport, _) = run_xx(xx.0, xx.1).unwrap();
        assert!(format!("{transport:?}").starts_with("NoiseTransport"));
    }

    fn hex_of(vector: &Value, name: &str) -> Vec<u8> {
        hex::decode(vector[name].as_str().unwrap()).unwrap()
    }

    /// Повний вектор cacophony: рукостискання, хеш і транспортні повідомлення збігаються з
    /// опублікованими за зафіксованих ефемерних ключів.
    fn run_cacophony(vector: &Value) {
        let name = vector["protocol_name"].as_str().unwrap();
        let (init_static, init_ephemeral) = (
            hex_of(vector, "init_static"),
            hex_of(vector, "init_ephemeral"),
        );
        let (resp_static, resp_ephemeral) = (
            hex_of(vector, "resp_static"),
            hex_of(vector, "resp_ephemeral"),
        );
        let init_prologue = hex_of(vector, "init_prologue");
        let resp_prologue = hex_of(vector, "resp_prologue");
        let init_key: [u8; 32] = init_static.try_into().unwrap();
        let resp_key: [u8; 32] = resp_static.try_into().unwrap();

        let remote: Option<[u8; 32]> = vector
            .get("init_remote_static")
            .map(|_| hex_of(vector, "init_remote_static").try_into().unwrap());
        let mut initiator = NoiseHandshake {
            state: builder(name, &init_key, remote.as_ref(), &init_prologue)
                .unwrap()
                .fixed_ephemeral_key_for_testing_only(&init_ephemeral)
                .build_initiator()
                .unwrap(),
        };
        let mut responder = NoiseHandshake {
            state: builder(name, &resp_key, None, &resp_prologue)
                .unwrap()
                .fixed_ephemeral_key_for_testing_only(&resp_ephemeral)
                .build_responder()
                .unwrap(),
        };

        let messages = vector["messages"].as_array().unwrap();
        let (mut wire, mut out) = (vec![0u8; 4096], vec![0u8; 4096]);
        let mut index = 0;
        while !initiator.is_finished() {
            let payload = hex_of(&messages[index], "payload");
            let expected = hex_of(&messages[index], "ciphertext");
            let (from, to) = if index % 2 == 0 {
                (&mut initiator, &mut responder)
            } else {
                (&mut responder, &mut initiator)
            };
            let n = from.write_message(&payload, &mut wire).unwrap();
            assert_eq!(&wire[..n], &expected[..], "{name}, повідомлення {index}");
            let m = to.read_message(&wire[..n], &mut out).unwrap();
            assert_eq!(&out[..m], &payload[..]);
            index += 1;
        }
        assert!(responder.is_finished());
        assert!(index > 0);

        let mut initiator = initiator.into_transport().unwrap();
        let mut responder = responder.into_transport().unwrap();
        let hash = hex_of(vector, "handshake_hash");
        assert_eq!(&initiator.handshake_hash()[..], &hash[..], "{name}");
        assert_eq!(&responder.handshake_hash()[..], &hash[..], "{name}");

        assert!(index < messages.len());
        for (offset, message) in messages.iter().enumerate().skip(index) {
            let payload = hex_of(message, "payload");
            let expected = hex_of(message, "ciphertext");
            let (from, to) = if offset % 2 == 0 {
                (&mut initiator, &mut responder)
            } else {
                (&mut responder, &mut initiator)
            };
            let n = from.write_message(&payload, &mut wire).unwrap();
            assert_eq!(&wire[..n], &expected[..], "{name}, повідомлення {offset}");
            let m = to.read_message(&wire[..n], &mut out).unwrap();
            assert_eq!(&out[..m], &payload[..]);
        }
    }

    #[test]
    fn cacophony_vectors() {
        let document: Value =
            serde_json::from_str(include_str!("../tests/vectors/noise-cacophony.json")).unwrap();
        let vectors = document["vectors"].as_array().unwrap();
        let names: Vec<&str> = vectors
            .iter()
            .map(|vector| vector["protocol_name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&XX) && names.contains(&IK), "{names:?}");
        for vector in vectors {
            run_cacophony(vector);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_messages_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let (a_key, b_key) = keys(b"arbitrary");
            let (_, mut b) = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
            let mut out = vec![0u8; 4096];
            let _ = b.read_message(&bytes, &mut out);
            let ik = start_ik(&a_key, &b_key, PROLOGUE, PROLOGUE);
            let mut responder = ik.1;
            prop_assert!(responder.read_message(&bytes, &mut out).is_err());
            let xx = start_xx(&a_key, &b_key, PROLOGUE, PROLOGUE);
            let (_, mut transport) = run_xx(xx.0, xx.1).unwrap();
            prop_assert!(transport.read_message(&bytes, &mut out).is_err());
        }
    }
}
