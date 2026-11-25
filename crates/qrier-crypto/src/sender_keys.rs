//! Sender Keys: симетричний ланцюг кожного відправника групи.
//!
//! Відправник створює [`SenderKeyChain`] і розсилає [`SenderKeyDistribution`] учасникам через
//! 1:1-сесії. Кожне повідомлення підписане ефемерним ключем Ed25519 цього ланцюга, тому учасник,
//! який знає ключ ланцюга, не може видати себе за відправника (ADR-0010). Цей ключ не є
//! identity-ключем і не прив'язаний до нього, а розходиться лише через deniable-сесії.
//!
//! ```text
//! ck' = HMAC-SHA-256(ck, 0x02),  mk = HMAC-SHA-256(ck, 0x01)
//! body_key   = HKDF-SHA-256(0, mk, "qrier 2026-11-25 sender-key-body v1" ‖ chain_id (16) ‖ counter (4, LE) ‖
//!                  H_tag("qrier 2026-11-25 sender-key-aad v1", aad))
//! ciphertext = ChaCha20-Poly1305(body_key, nonce = 0, aad = "", plaintext)
//! signature  = Ed25519(chain_id ‖ counter ‖ ciphertext)
//! wire       = chain_id ‖ counter ‖ ciphertext ‖ signature
//! ```
//!
//! **Властивості.** Forward secrecy всередині ланцюга: старі ключі стираються. Відновлення після
//! компрометації немає: його дає лише новий ланцюг, а ротацію виконує викликач, зокрема після
//! виключення учасника. **Стан відправника слід зберегти до передачі `wire`:** відкат стану
//! повторно використав би той самий ключ повідомлення.
//!
//! # Приклад
//!
//! ```
//! use qrier_crypto::sender_keys::{SenderKeyChain, SenderKeyDistribution, SenderKeyReceiver};
//! use rand_core::UnwrapErr;
//!
//! let mut rng = UnwrapErr(getrandom::SysRng);
//! let mut chain = SenderKeyChain::generate(&mut rng);
//!
//! // Ці байти йдуть учасникам через 1:1-сесії.
//! let bytes = chain.distribution().to_bytes();
//! let mut receiver = SenderKeyReceiver::from_distribution(&SenderKeyDistribution::from_bytes(&bytes[..])?);
//!
//! let wire = chain.encrypt(b"group message", b"header")?;
//! assert_eq!(&receiver.decrypt(&wire, b"header", 1_800_000_000)?[..], b"group message");
//! # Ok::<(), qrier_crypto::CryptoError>(())
//! ```
//!
//! Ланцюг, розсилку й стан отримувача не можна скопіювати:
//!
//! ```compile_fail
//! # use qrier_crypto::sender_keys::SenderKeyChain;
//! # fn f(chain: &SenderKeyChain) {
//! let _: SenderKeyChain = chain.clone();
//! # }
//! ```
//!
//! ```compile_fail
//! # use qrier_crypto::sender_keys::SenderKeyDistribution;
//! # fn f(value: &SenderKeyDistribution) {
//! let _: SenderKeyDistribution = value.clone();
//! # }
//! ```
//!
//! ```compile_fail
//! # use qrier_crypto::sender_keys::SenderKeyReceiver;
//! # fn f(value: &SenderKeyReceiver) {
//! let _: SenderKeyReceiver = value.clone();
//! # }
//! ```

use core::fmt;

use ed25519_dalek::Signer as _;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::aead;
use crate::hash::tagged;
use crate::kdf::{CONTEXT_SENDER_KEY_AAD, CONTEXT_SENDER_KEY_BODY, hkdf, kdf_chain};
use crate::ratchet::{Reader, SKIPPED_KEY_TTL_SECONDS};

const STATE_VERSION: u8 = 1;
const DISTRIBUTION_VERSION: u8 = 1;
const BODY_NONCE: [u8; 12] = [0u8; 12];
const KEY_LEN: usize = 32;
const SIGNATURE_LEN: usize = 64;
const SKIPPED_ENTRY_LEN: usize = 4 + KEY_LEN + 8;

/// Довжина ідентифікатора ланцюга.
pub const CHAIN_ID_LEN: usize = 16;
/// Скільки повідомлень ланцюга можна пропустити за один крок.
pub const MAX_SKIP: u32 = 1000;
/// Скільки ключів пропущених повідомлень зберігати. Найстаріші витісняються.
pub const MAX_SKIPPED_TOTAL: usize = 2000;
/// Накладні витрати повідомлення: `chain_id ‖ counter ‖ тег AEAD ‖ підпис`.
pub const OVERHEAD: usize = CHAIN_ID_LEN + 4 + aead::TAG_LEN + SIGNATURE_LEN;

type Key = Zeroizing<[u8; KEY_LEN]>;

/// Обчислює ключ тіла. Усі частини мають фіксовану довжину. `aad` входить до ключа, а не до
/// додаткових даних AEAD: учасник знає `mk` і міг би підібрати інший `aad` із тим самим тегом
/// Poly1305, бо для того, хто знає ключ, Poly1305 не стійкий (ADR-0010). Тоді підпис лишився б
/// чинним для іншого `aad`.
fn body_key(
    message_key: &[u8; KEY_LEN],
    chain_id: &[u8; CHAIN_ID_LEN],
    counter: u32,
    aad: &[u8],
) -> Key {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf(
        &[0u8; 32],
        &[message_key],
        &[
            CONTEXT_SENDER_KEY_BODY.as_bytes(),
            chain_id,
            &counter.to_le_bytes(),
            &tagged(CONTEXT_SENDER_KEY_AAD, &[aad]),
        ],
        &mut key[..],
    );
    key
}

/// Те, що підписує ефемерний ключ ланцюга: `chain_id ‖ counter ‖ ciphertext`. Цей ключ не підписує
/// нічого іншого, тому мітка домену не потрібна.
fn signed_message(chain_id: &[u8; CHAIN_ID_LEN], counter: u32, ciphertext: &[u8]) -> Vec<u8> {
    let mut signed = Vec::with_capacity(CHAIN_ID_LEN + 4 + ciphertext.len());
    signed.extend_from_slice(chain_id);
    signed.extend_from_slice(&counter.to_le_bytes());
    signed.extend_from_slice(ciphertext);
    signed
}

fn parse_verifying_key(bytes: &[u8; KEY_LEN]) -> Result<ed25519_dalek::VerifyingKey, CryptoError> {
    let key =
        ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidKey)?;
    // Ключ малого порядку дозволив би підробляти підписи без секрету.
    if key.is_weak() {
        return Err(CryptoError::InvalidKey);
    }
    Ok(key)
}

/// Ланцюг відправника. Очищається при знищенні.
pub struct SenderKeyChain {
    chain_id: [u8; CHAIN_ID_LEN],
    chain_key: Key,
    counter: u32,
    signing: ed25519_dalek::SigningKey,
}

impl SenderKeyChain {
    const STATE_LEN: usize = 1 + CHAIN_ID_LEN + 4 + KEY_LEN + KEY_LEN;

    /// Створює новий ланцюг із новим ефемерним ключем підпису.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut chain_id = [0u8; CHAIN_ID_LEN];
        rng.fill_bytes(&mut chain_id);
        let mut chain_key = Zeroizing::new([0u8; KEY_LEN]);
        rng.fill_bytes(&mut chain_key[..]);
        let mut seed = Zeroizing::new([0u8; KEY_LEN]);
        rng.fill_bytes(&mut seed[..]);
        Self {
            chain_id,
            chain_key,
            counter: 0,
            signing: ed25519_dalek::SigningKey::from_bytes(&seed),
        }
    }

    /// Ідентифікатор ланцюга.
    #[must_use]
    pub const fn chain_id(&self) -> &[u8; CHAIN_ID_LEN] {
        &self.chain_id
    }

    /// Розсилка для нових отримувачів: з поточного лічильника. Новий учасник не зможе прочитати
    /// вже надісланих повідомлень. Секрет, тому передається лише через 1:1-сесію.
    #[must_use]
    pub fn distribution(&self) -> SenderKeyDistribution {
        SenderKeyDistribution {
            chain_id: self.chain_id,
            counter: self.counter,
            chain_key: self.chain_key.clone(),
            verifying_key: self.signing.verifying_key(),
        }
    }

    /// Шифрує і підписує повідомлення. Випадковість не потрібна: ключ повідомлення унікальний, а
    /// підпис Ed25519 детермінований. У разі помилки стан не змінюється.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::TooManySkipped`], якщо лічильник ланцюга вичерпано; тоді потрібен новий
    /// ланцюг.
    pub fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let next_counter = self
            .counter
            .checked_add(1)
            .ok_or(CryptoError::TooManySkipped)?;
        let (next_chain, message_key) = kdf_chain(&self.chain_key);
        let key = body_key(&message_key, &self.chain_id, self.counter, aad);
        let ciphertext = aead::seal(&key, &BODY_NONCE, b"", plaintext)?;
        let signed = signed_message(&self.chain_id, self.counter, &ciphertext);
        let signature = self.signing.sign(&signed);

        let mut wire = signed;
        wire.extend_from_slice(&signature.to_bytes());

        self.chain_key = next_chain;
        self.counter = next_counter;
        Ok(wire)
    }

    /// Серіалізує стан. Результат містить секрети і очищається при знищенні.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(Self::STATE_LEN));
        out.push(STATE_VERSION);
        out.extend_from_slice(&self.chain_id);
        out.extend_from_slice(&self.counter.to_le_bytes());
        out.extend_from_slice(&self.chain_key[..]);
        out.extend_from_slice(&*Zeroizing::new(self.signing.to_bytes()));
        out
    }

    /// Відновлює стан із результату [`Self::to_bytes`].
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильного формату.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = Reader::new(bytes);
        if reader.u8()? != STATE_VERSION {
            return Err(CryptoError::InvalidEncoding);
        }
        let chain_id = reader.array::<CHAIN_ID_LEN>()?;
        let counter = reader.u32()?;
        let chain_key = reader.key()?;
        let seed = reader.key()?;
        reader.finish()?;
        Ok(Self {
            chain_id,
            chain_key,
            counter,
            signing: ed25519_dalek::SigningKey::from_bytes(&seed),
        })
    }
}

impl fmt::Debug for SenderKeyChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SenderKeyChain")
            .field("chain_id", &self.chain_id)
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

/// Розсилка ланцюга: `version (1) ‖ chain_id (16) ‖ counter (4, LE) ‖ chain_key (32) ‖
/// verifying_key (32)`. Містить секретний ключ ланцюга, очищається при знищенні.
pub struct SenderKeyDistribution {
    chain_id: [u8; CHAIN_ID_LEN],
    counter: u32,
    chain_key: Key,
    verifying_key: ed25519_dalek::VerifyingKey,
}

impl SenderKeyDistribution {
    /// Довжина закодованої розсилки.
    pub const LEN: usize = 1 + CHAIN_ID_LEN + 4 + KEY_LEN + KEY_LEN;

    /// Розбирає розсилку.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильного формату, [`CryptoError::InvalidKey`],
    /// якщо ключ підпису не є точкою кривої або має малий порядок.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = Reader::new(bytes);
        if reader.u8()? != DISTRIBUTION_VERSION {
            return Err(CryptoError::InvalidEncoding);
        }
        let chain_id = reader.array::<CHAIN_ID_LEN>()?;
        let counter = reader.u32()?;
        let chain_key = reader.key()?;
        let verifying_key = parse_verifying_key(&reader.array::<KEY_LEN>()?)?;
        reader.finish()?;
        Ok(Self {
            chain_id,
            counter,
            chain_key,
            verifying_key,
        })
    }

    /// Кодує розсилку. Результат містить секрет і очищається при знищенні.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(Self::LEN));
        out.push(DISTRIBUTION_VERSION);
        out.extend_from_slice(&self.chain_id);
        out.extend_from_slice(&self.counter.to_le_bytes());
        out.extend_from_slice(&self.chain_key[..]);
        out.extend_from_slice(self.verifying_key.as_bytes());
        out
    }
}

impl fmt::Debug for SenderKeyDistribution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SenderKeyDistribution")
            .field("chain_id", &self.chain_id)
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

struct SkippedKey {
    counter: u32,
    message_key: Key,
    stored_at: u64,
}

/// Читає `chain_id` з повідомлення, щоб обрати потрібного отримувача.
///
/// # Помилки
///
/// [`CryptoError::InvalidEncoding`], якщо повідомлення коротше за [`OVERHEAD`].
pub fn chain_id_of(wire: &[u8]) -> Result<[u8; CHAIN_ID_LEN], CryptoError> {
    if wire.len() < OVERHEAD {
        return Err(CryptoError::InvalidEncoding);
    }
    Reader::new(wire).array::<CHAIN_ID_LEN>()
}

/// Стан отримувача одного ланцюга. Очищається при знищенні.
pub struct SenderKeyReceiver {
    chain_id: [u8; CHAIN_ID_LEN],
    next_counter: u32,
    chain_key: Key,
    verifying_key: ed25519_dalek::VerifyingKey,
    skipped: Vec<SkippedKey>,
}

impl SenderKeyReceiver {
    /// Створює отримувача з розсилки.
    #[must_use]
    pub fn from_distribution(distribution: &SenderKeyDistribution) -> Self {
        Self {
            chain_id: distribution.chain_id,
            next_counter: distribution.counter,
            chain_key: distribution.chain_key.clone(),
            verifying_key: distribution.verifying_key,
            skipped: Vec::new(),
        }
    }

    /// Перевіряє підпис і розшифровує повідомлення. Порядок довільний, повтор відхиляється. Підпис
    /// перевіряється першим, тому учасник без ключа підпису не змінить стан і не змусить
    /// виводити ключі. У разі помилки стан не змінюється.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильного формату; [`CryptoError::Signature`] для
    /// чужого ланцюга або підробки; [`CryptoError::Replay`], якщо повідомлення вже прочитане або
    /// його ключ більше не зберігається; [`CryptoError::TooManySkipped`] за перевищення
    /// [`MAX_SKIP`]; [`CryptoError::Aead`], якщо підпис чинний, але тіло чи `aad` не сходяться.
    pub fn decrypt(
        &mut self,
        wire: &[u8],
        aad: &[u8],
        now: u64,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if wire.len() < OVERHEAD {
            return Err(CryptoError::InvalidEncoding);
        }
        let (signed, signature) = wire.split_at(wire.len() - SIGNATURE_LEN);
        let mut reader = Reader::new(signed);
        let chain_id = reader.array::<CHAIN_ID_LEN>()?;
        let counter = reader.u32()?;
        let ciphertext = reader.rest();
        if chain_id != self.chain_id {
            return Err(CryptoError::Signature);
        }
        let signature: &[u8; SIGNATURE_LEN] = signature
            .try_into()
            .map_err(|_| CryptoError::InvalidEncoding)?;
        self.verifying_key
            .verify_strict(signed, &ed25519_dalek::Signature::from_bytes(signature))
            .map_err(|_| CryptoError::Signature)?;

        if counter < self.next_counter {
            return self.decrypt_skipped(counter, ciphertext, aad, now);
        }
        self.decrypt_ahead(counter, ciphertext, aad, now)
    }

    fn decrypt_skipped(
        &mut self,
        counter: u32,
        ciphertext: &[u8],
        aad: &[u8],
        now: u64,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let position = self
            .skipped
            .iter()
            .position(|entry| entry.counter == counter && is_fresh(entry.stored_at, now))
            .ok_or(CryptoError::Replay)?;
        let key = body_key(
            &self.skipped[position].message_key,
            &self.chain_id,
            counter,
            aad,
        );
        let plaintext = aead::open(&key, &BODY_NONCE, b"", ciphertext)?;
        self.skipped.remove(position);
        self.expire_skipped(now);
        Ok(plaintext)
    }

    fn decrypt_ahead(
        &mut self,
        counter: u32,
        ciphertext: &[u8],
        aad: &[u8],
        now: u64,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let gap = counter - self.next_counter;
        if gap > MAX_SKIP {
            return Err(CryptoError::TooManySkipped);
        }
        let next_counter = counter.checked_add(1).ok_or(CryptoError::TooManySkipped)?;

        // Усе обчислюється окремо і застосовується лише після успішного AEAD.
        let mut chain = self.chain_key.clone();
        let mut new_skipped = Vec::with_capacity(gap as usize);
        for number in self.next_counter..counter {
            let (next_chain, message_key) = kdf_chain(&chain);
            new_skipped.push(SkippedKey {
                counter: number,
                message_key,
                stored_at: now,
            });
            chain = next_chain;
        }
        let (next_chain, message_key) = kdf_chain(&chain);
        let key = body_key(&message_key, &self.chain_id, counter, aad);
        let plaintext = aead::open(&key, &BODY_NONCE, b"", ciphertext)?;

        self.chain_key = next_chain;
        self.next_counter = next_counter;
        self.skipped.append(&mut new_skipped);
        self.expire_skipped(now);
        if self.skipped.len() > MAX_SKIPPED_TOTAL {
            self.skipped.drain(..self.skipped.len() - MAX_SKIPPED_TOTAL);
        }
        Ok(plaintext)
    }

    /// Ідентифікатор ланцюга.
    #[must_use]
    pub const fn chain_id(&self) -> &[u8; CHAIN_ID_LEN] {
        &self.chain_id
    }

    /// Кількість збережених ключів пропущених повідомлень.
    #[must_use]
    pub fn skipped_keys(&self) -> usize {
        self.skipped.len()
    }

    /// Видаляє ключі пропущених повідомлень, старші за [`SKIPPED_KEY_TTL_SECONDS`].
    pub fn expire_skipped(&mut self, now: u64) {
        self.skipped.retain(|entry| is_fresh(entry.stored_at, now));
    }

    /// Серіалізує стан. Результат містить секрети і очищається при знищенні.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(
            1 + CHAIN_ID_LEN + 4 + KEY_LEN + KEY_LEN + 4 + self.skipped.len() * SKIPPED_ENTRY_LEN,
        ));
        out.push(STATE_VERSION);
        out.extend_from_slice(&self.chain_id);
        out.extend_from_slice(&self.next_counter.to_le_bytes());
        out.extend_from_slice(&self.chain_key[..]);
        out.extend_from_slice(self.verifying_key.as_bytes());
        // Довжина обмежена MAX_SKIPPED_TOTAL.
        out.extend_from_slice(&(self.skipped.len() as u32).to_le_bytes());
        for entry in &self.skipped {
            out.extend_from_slice(&entry.counter.to_le_bytes());
            out.extend_from_slice(&entry.message_key[..]);
            out.extend_from_slice(&entry.stored_at.to_le_bytes());
        }
        out
    }

    /// Відновлює стан із результату [`Self::to_bytes`].
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильного формату, [`CryptoError::InvalidKey`] за
    /// недійсного ключа підпису.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = Reader::new(bytes);
        if reader.u8()? != STATE_VERSION {
            return Err(CryptoError::InvalidEncoding);
        }
        let chain_id = reader.array::<CHAIN_ID_LEN>()?;
        let next_counter = reader.u32()?;
        let chain_key = reader.key()?;
        let verifying_key = parse_verifying_key(&reader.array::<KEY_LEN>()?)?;
        let count = reader.u32()? as usize;
        // Перевірка перед виділенням пам'яті: довжина задана недовіреними даними.
        if count > MAX_SKIPPED_TOTAL
            || count.saturating_mul(SKIPPED_ENTRY_LEN) != reader.rest().len()
        {
            return Err(CryptoError::InvalidEncoding);
        }
        let mut skipped = Vec::with_capacity(count);
        for _ in 0..count {
            skipped.push(SkippedKey {
                counter: reader.u32()?,
                message_key: reader.key()?,
                stored_at: reader.u64()?,
            });
        }
        reader.finish()?;
        Ok(Self {
            chain_id,
            next_counter,
            chain_key,
            verifying_key,
            skipped,
        })
    }
}

const fn is_fresh(stored_at: u64, now: u64) -> bool {
    now.saturating_sub(stored_at) < SKIPPED_KEY_TTL_SECONDS
}

impl fmt::Debug for SenderKeyReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SenderKeyReceiver")
            .field("chain_id", &self.chain_id)
            .field("next_counter", &self.next_counter)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;

    const NOW: u64 = 1_800_000_000;
    const AAD: &[u8] = b"group header";

    fn setup(label: &[u8]) -> (SenderKeyChain, SenderKeyReceiver, TestRng) {
        let mut rng = TestRng::new(label);
        let chain = SenderKeyChain::generate(&mut rng);
        let distribution = SenderKeyDistribution::from_bytes(&chain.distribution().to_bytes()[..]);
        let receiver = SenderKeyReceiver::from_distribution(&distribution.unwrap());
        (chain, receiver, rng)
    }

    /// Просуває відправника без підписів: тести лімітів не потребують тисяч операцій Ed25519.
    fn advance(chain: &mut SenderKeyChain, count: u32) {
        for _ in 0..count {
            chain.chain_key = kdf_chain(&chain.chain_key).0;
            chain.counter += 1;
        }
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    #[test]
    fn messages_arrive_in_order() {
        let (mut chain, mut receiver, _) = setup(b"order");
        for number in 0u32..20 {
            let plaintext = number.to_le_bytes();
            let wire = chain.encrypt(&plaintext, AAD).unwrap();
            assert_eq!(wire.len(), plaintext.len() + OVERHEAD);
            assert_eq!(
                &receiver.decrypt(&wire, AAD, NOW).unwrap()[..],
                &plaintext[..]
            );
        }
        assert_eq!(receiver.skipped_keys(), 0);
    }

    #[test]
    fn out_of_order_and_lost_messages_are_handled() {
        let (mut chain, mut receiver, _) = setup(b"reorder");
        let wires: Vec<Vec<u8>> = (0u8..6)
            .map(|n| chain.encrypt(&[n], AAD).unwrap())
            .collect();
        assert_eq!(&receiver.decrypt(&wires[5], AAD, NOW).unwrap()[..], &[5]);
        assert_eq!(receiver.skipped_keys(), 5);
        assert_eq!(&receiver.decrypt(&wires[1], AAD, NOW).unwrap()[..], &[1]);
        assert_eq!(&receiver.decrypt(&wires[0], AAD, NOW).unwrap()[..], &[0]);
        assert_eq!(receiver.skipped_keys(), 3);
        // Повідомлення 2, 3 і 4 втрачено: наступні читаються, ключі чекають.
        let next = chain.encrypt(b"next", AAD).unwrap();
        assert_eq!(&receiver.decrypt(&next, AAD, NOW).unwrap()[..], b"next");
        assert_eq!(receiver.skipped_keys(), 3);
    }

    #[test]
    fn duplicates_are_rejected_without_changing_the_state() {
        let (mut chain, mut receiver, _) = setup(b"duplicate");
        let first = chain.encrypt(b"first", AAD).unwrap();
        let second = chain.encrypt(b"second", AAD).unwrap();
        let third = chain.encrypt(b"third", AAD).unwrap();
        receiver.decrypt(&first, AAD, NOW).unwrap();
        receiver.decrypt(&third, AAD, NOW).unwrap();

        let state = receiver.to_bytes();
        for wire in [&first, &third] {
            assert_eq!(
                receiver.decrypt(wire, AAD, NOW).unwrap_err(),
                CryptoError::Replay
            );
            assert_eq!(&*receiver.to_bytes(), &*state);
        }
        // Пропущене читається один раз.
        receiver.decrypt(&second, AAD, NOW).unwrap();
        assert_eq!(
            receiver.decrypt(&second, AAD, NOW).unwrap_err(),
            CryptoError::Replay
        );
    }

    /// Обов'язкова вимога плану: учасник із ключем ланцюга, але без ключа підпису, не може
    /// видати себе за відправника.
    #[test]
    fn member_with_the_chain_key_cannot_forge_a_message() {
        let (chain, mut receiver, mut rng) = setup(b"forge");
        let state = receiver.to_bytes();

        // Меллорі знає ключ ланцюга з розсилки й шифрує правильним ключем повідомлення.
        let distribution = chain.distribution();
        let (_, message_key) = kdf_chain(&distribution.chain_key);
        let key = body_key(&message_key, &distribution.chain_id, 0, AAD);
        let ciphertext = aead::seal(&key, &BODY_NONCE, b"", b"forged").unwrap();
        let signed = signed_message(&distribution.chain_id, 0, &ciphertext);

        // Власний ключ Меллорі.
        let mallory = SenderKeyChain::generate(&mut rng);
        let mut wire = signed.clone();
        wire.extend_from_slice(&mallory.signing.sign(&signed).to_bytes());
        assert_eq!(
            receiver.decrypt(&wire, AAD, NOW).unwrap_err(),
            CryptoError::Signature
        );
        assert_eq!(&*receiver.to_bytes(), &*state);

        // Контроль: та сама збірка з ключем відправника проходить, тож відмова йде лише від підпису.
        let mut wire = signed.clone();
        wire.extend_from_slice(&chain.signing.sign(&signed).to_bytes());
        assert_eq!(&receiver.decrypt(&wire, AAD, NOW).unwrap()[..], b"forged");
    }

    /// Обов'язкова вимога власника: підпис покриває `chain_id`, `counter` і `ciphertext`.
    #[test]
    fn signature_covers_every_field() {
        let (mut chain, mut receiver, _) = setup(b"fields");
        let wire = chain.encrypt(b"message", AAD).unwrap();
        let state = receiver.to_bytes();
        let positions = [
            ("chain_id", 0),
            ("counter", CHAIN_ID_LEN),
            ("ciphertext", CHAIN_ID_LEN + 4),
            ("tag", wire.len() - SIGNATURE_LEN - 1),
            ("signature", wire.len() - 1),
        ];
        for (name, position) in positions {
            let mut tampered = wire.clone();
            tampered[position] ^= 1;
            assert_eq!(
                receiver.decrypt(&tampered, AAD, NOW).unwrap_err(),
                CryptoError::Signature,
                "{name}"
            );
            assert_eq!(&*receiver.to_bytes(), &*state, "{name}");
        }
        receiver.decrypt(&wire, AAD, NOW).unwrap();
    }

    /// Підписано саме `chain_id ‖ counter ‖ ciphertext`: чинний підпис проходить без `aad` у
    /// підписаних даних, а `aad` перевіряє ключ тіла.
    #[test]
    fn aad_is_bound_through_the_body_key() {
        let (mut chain, mut receiver, _) = setup(b"aad");
        let wire = chain.encrypt(b"message", AAD).unwrap();
        let state = receiver.to_bytes();
        for other in [&b"group headeR"[..], &b"other"[..], &b""[..]] {
            assert_eq!(
                receiver.decrypt(&wire, other, NOW).unwrap_err(),
                CryptoError::Aead
            );
            assert_eq!(&*receiver.to_bytes(), &*state);
        }
        let (_, message_key) = kdf_chain(&chain.distribution().chain_key);
        assert_ne!(
            *body_key(&message_key, chain.chain_id(), 0, b"a"),
            *body_key(&message_key, chain.chain_id(), 0, b"b")
        );
        assert_ne!(
            *body_key(&message_key, chain.chain_id(), 0, b"a"),
            *body_key(&message_key, chain.chain_id(), 1, b"a")
        );
        assert_ne!(
            *body_key(&message_key, chain.chain_id(), 0, b"a"),
            *body_key(&message_key, &[9u8; CHAIN_ID_LEN], 0, b"a")
        );
        receiver.decrypt(&wire, AAD, NOW).unwrap();
    }

    #[test]
    fn message_of_another_chain_is_rejected() {
        let (mut chain, _, _) = setup(b"chain one");
        let (_, mut other, _) = setup(b"chain two");
        let wire = chain.encrypt(b"message", AAD).unwrap();
        assert_ne!(other.chain_id(), chain.chain_id());
        assert_eq!(chain_id_of(&wire).unwrap(), *chain.chain_id());
        let state = other.to_bytes();
        assert_eq!(
            other.decrypt(&wire, AAD, NOW).unwrap_err(),
            CryptoError::Signature
        );
        assert_eq!(&*other.to_bytes(), &*state);
    }

    /// Навіть чинний підпис ключем цього ланцюга не приймається з іншим `chain_id`.
    #[test]
    fn foreign_chain_id_signed_by_the_right_key_is_rejected() {
        let (chain, mut receiver, _) = setup(b"foreign id");
        let foreign = [7u8; CHAIN_ID_LEN];
        let distribution = chain.distribution();
        let (_, message_key) = kdf_chain(&distribution.chain_key);
        let key = body_key(&message_key, &foreign, 0, AAD);
        let ciphertext = aead::seal(&key, &BODY_NONCE, b"", b"x").unwrap();
        let signed = signed_message(&foreign, 0, &ciphertext);
        let mut wire = signed.clone();
        wire.extend_from_slice(&chain.signing.sign(&signed).to_bytes());
        assert_eq!(
            receiver.decrypt(&wire, AAD, NOW).unwrap_err(),
            CryptoError::Signature
        );
    }

    #[test]
    fn signed_message_is_exactly_the_three_fields() {
        let signed = signed_message(&[1u8; CHAIN_ID_LEN], 0x0403_0201, b"ct");
        let mut expected = vec![1u8; CHAIN_ID_LEN];
        expected.extend_from_slice(&[1, 2, 3, 4]);
        expected.extend_from_slice(b"ct");
        assert_eq!(signed, expected);
    }

    #[test]
    fn late_joiner_cannot_read_earlier_messages() {
        let (mut chain, _, _) = setup(b"late");
        let early = chain.encrypt(b"early", AAD).unwrap();
        let bytes = chain.distribution().to_bytes();
        let distribution = SenderKeyDistribution::from_bytes(&bytes[..]).unwrap();
        let mut late = SenderKeyReceiver::from_distribution(&distribution);
        assert_eq!(
            late.decrypt(&early, AAD, NOW).unwrap_err(),
            CryptoError::Replay
        );
        let next = chain.encrypt(b"next", AAD).unwrap();
        assert_eq!(&late.decrypt(&next, AAD, NOW).unwrap()[..], b"next");
    }

    /// Forward secrecy: стан не містить ключа ланцюга, яким уже прочитано повідомлення.
    #[test]
    fn state_does_not_keep_used_chain_keys() {
        let (mut chain, mut receiver, _) = setup(b"forward secrecy");
        let first_key = *chain.chain_key;
        let wire = chain.encrypt(b"first", AAD).unwrap();
        receiver.decrypt(&wire, AAD, NOW).unwrap();
        assert!(!contains(&chain.to_bytes(), &first_key));
        assert!(!contains(&receiver.to_bytes(), &first_key));
        // Копія поточного стану вже не читає прочитаного.
        let mut copy = SenderKeyReceiver::from_bytes(&receiver.to_bytes()).unwrap();
        assert_eq!(
            copy.decrypt(&wire, AAD, NOW).unwrap_err(),
            CryptoError::Replay
        );
    }

    #[test]
    fn skip_limit_is_enforced_without_changing_the_state() {
        let (mut chain, mut receiver, _) = setup(b"skip limit");
        advance(&mut chain, MAX_SKIP + 1);
        let too_far = chain.encrypt(b"too far", AAD).unwrap();
        let state = receiver.to_bytes();
        assert_eq!(
            receiver.decrypt(&too_far, AAD, NOW).unwrap_err(),
            CryptoError::TooManySkipped
        );
        assert_eq!(&*receiver.to_bytes(), &*state);

        // Рівно MAX_SKIP пропущених проходить.
        let (mut chain, mut receiver, _) = setup(b"skip limit exact");
        advance(&mut chain, MAX_SKIP);
        let wire = chain.encrypt(b"just right", AAD).unwrap();
        receiver.decrypt(&wire, AAD, NOW).unwrap();
        assert_eq!(receiver.skipped_keys(), MAX_SKIP as usize);
    }

    #[test]
    fn oldest_skipped_keys_are_evicted_at_the_total_limit() {
        let (mut chain, mut receiver, _) = setup(b"eviction");
        // Три кроки по MAX_SKIP пропущених: перша тисяча ключів витісняється повністю.
        advance(&mut chain, MAX_SKIP - 1);
        let last_evicted = chain.encrypt(b"evicted", AAD).unwrap();
        let read = chain.encrypt(b"read", AAD).unwrap();
        receiver.decrypt(&read, AAD, NOW).unwrap();

        let first_kept = chain.encrypt(b"kept", AAD).unwrap();
        advance(&mut chain, MAX_SKIP - 1);
        let read = chain.encrypt(b"read", AAD).unwrap();
        receiver.decrypt(&read, AAD, NOW).unwrap();
        assert_eq!(receiver.skipped_keys(), MAX_SKIPPED_TOTAL);

        advance(&mut chain, MAX_SKIP);
        let read = chain.encrypt(b"read", AAD).unwrap();
        receiver.decrypt(&read, AAD, NOW).unwrap();
        assert_eq!(receiver.skipped_keys(), MAX_SKIPPED_TOTAL);

        assert_eq!(
            receiver.decrypt(&last_evicted, AAD, NOW).unwrap_err(),
            CryptoError::Replay,
            "найстаріші ключі витіснено"
        );
        assert_eq!(
            &receiver.decrypt(&first_kept, AAD, NOW).unwrap()[..],
            b"kept"
        );
    }

    #[test]
    fn skipped_keys_expire() {
        let (mut chain, mut receiver, _) = setup(b"expire");
        let lost = chain.encrypt(b"lost", AAD).unwrap();
        let read = chain.encrypt(b"read", AAD).unwrap();
        receiver.decrypt(&read, AAD, NOW).unwrap();
        assert_eq!(receiver.skipped_keys(), 1);

        // Останній момент дії ключа.
        let mut copy = SenderKeyReceiver::from_bytes(&receiver.to_bytes()).unwrap();
        let last = NOW + SKIPPED_KEY_TTL_SECONDS - 1;
        assert_eq!(&copy.decrypt(&lost, AAD, last).unwrap()[..], b"lost");

        // Прострочений ключ не використовується, навіть якщо ще не видалений.
        let expired = NOW + SKIPPED_KEY_TTL_SECONDS;
        let state = receiver.to_bytes();
        assert_eq!(
            receiver.decrypt(&lost, AAD, expired).unwrap_err(),
            CryptoError::Replay
        );
        assert_eq!(&*receiver.to_bytes(), &*state);
        receiver.expire_skipped(expired - 1);
        assert_eq!(receiver.skipped_keys(), 1);
        receiver.expire_skipped(expired);
        assert_eq!(receiver.skipped_keys(), 0);
    }

    /// Успішне читання також прибирає прострочені ключі.
    #[test]
    fn reading_removes_expired_keys() {
        let (mut chain, mut receiver, _) = setup(b"expire on read");
        let _lost = chain.encrypt(b"lost", AAD).unwrap();
        let read = chain.encrypt(b"read", AAD).unwrap();
        receiver.decrypt(&read, AAD, NOW).unwrap();
        let next = chain.encrypt(b"next", AAD).unwrap();
        receiver
            .decrypt(&next, AAD, NOW + SKIPPED_KEY_TTL_SECONDS)
            .unwrap();
        assert_eq!(receiver.skipped_keys(), 0);
    }

    #[test]
    fn exhausted_counter_is_an_error_on_both_sides() {
        let (mut chain, mut receiver, _) = setup(b"exhausted");
        let distribution = chain.distribution();
        chain.counter = u32::MAX;
        let state = chain.to_bytes();
        assert_eq!(
            chain.encrypt(b"x", AAD).unwrap_err(),
            CryptoError::TooManySkipped
        );
        assert_eq!(&*chain.to_bytes(), &*state, "стан не змінюється");

        // Отримувач так само не приймає останнього значення лічильника.
        let (_, message_key) = kdf_chain(&distribution.chain_key);
        let key = body_key(&message_key, &distribution.chain_id, u32::MAX, AAD);
        let ciphertext = aead::seal(&key, &BODY_NONCE, b"", b"x").unwrap();
        let signed = signed_message(&distribution.chain_id, u32::MAX, &ciphertext);
        let mut wire = signed.clone();
        wire.extend_from_slice(&chain.signing.sign(&signed).to_bytes());
        receiver.next_counter = u32::MAX;
        assert_eq!(
            receiver.decrypt(&wire, AAD, NOW).unwrap_err(),
            CryptoError::TooManySkipped
        );
    }

    #[test]
    fn state_round_trip_on_both_sides() {
        let (chain, receiver, _) = setup(b"state");
        let mut chain = SenderKeyChain::from_bytes(&chain.to_bytes()).unwrap();
        let mut receiver = SenderKeyReceiver::from_bytes(&receiver.to_bytes()).unwrap();
        let lost = chain.encrypt(b"lost", AAD).unwrap();
        let read = chain.encrypt(b"read", AAD).unwrap();
        receiver.decrypt(&read, AAD, NOW).unwrap();

        let chain_state = chain.to_bytes();
        let mut chain = SenderKeyChain::from_bytes(&chain_state).unwrap();
        assert_eq!(&*chain.to_bytes(), &*chain_state);
        let receiver_state = receiver.to_bytes();
        let mut receiver = SenderKeyReceiver::from_bytes(&receiver_state).unwrap();
        assert_eq!(&*receiver.to_bytes(), &*receiver_state);

        assert_eq!(&receiver.decrypt(&lost, AAD, NOW).unwrap()[..], b"lost");
        let next = chain.encrypt(b"next", AAD).unwrap();
        assert_eq!(&receiver.decrypt(&next, AAD, NOW).unwrap()[..], b"next");
    }

    #[test]
    fn malformed_inputs_are_rejected() {
        let (chain, receiver, _) = setup(b"malformed");
        let bytes = chain.distribution().to_bytes();
        assert_eq!(bytes.len(), SenderKeyDistribution::LEN);
        assert!(SenderKeyDistribution::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert!(SenderKeyDistribution::from_bytes(&longer).is_err());
        let mut version = bytes.to_vec();
        version[0] = 2;
        assert_eq!(
            SenderKeyDistribution::from_bytes(&version).unwrap_err(),
            CryptoError::InvalidEncoding
        );

        // Кількість пропущених ключів не може вимагати виділення пам'яті понад межу.
        let mut state = receiver.to_bytes().to_vec();
        let count = state.len() - 4;
        state[count..].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            SenderKeyReceiver::from_bytes(&state).unwrap_err(),
            CryptoError::InvalidEncoding
        );
        assert_eq!(
            chain_id_of(&[0u8; OVERHEAD - 1]).unwrap_err(),
            CryptoError::InvalidEncoding
        );
    }

    /// Ключ малого порядку пройшов би будь-який підпис без знання секрету, якби його прийняти.
    #[test]
    fn weak_verifying_key_is_rejected() {
        let (chain, receiver, _) = setup(b"weak");
        // Кодування нейтрального елемента групи: точка порядку 1.
        let mut identity = [0u8; KEY_LEN];
        identity[0] = 1;
        let mut bytes = chain.distribution().to_bytes().to_vec();
        let offset = bytes.len() - KEY_LEN;
        bytes[offset..].copy_from_slice(&identity);
        assert_eq!(
            SenderKeyDistribution::from_bytes(&bytes).unwrap_err(),
            CryptoError::InvalidKey
        );

        let mut state = receiver.to_bytes().to_vec();
        let offset = 1 + CHAIN_ID_LEN + 4 + KEY_LEN;
        state[offset..offset + KEY_LEN].copy_from_slice(&identity);
        assert_eq!(
            SenderKeyReceiver::from_bytes(&state).unwrap_err(),
            CryptoError::InvalidKey
        );
    }

    #[test]
    fn debug_does_not_reveal_secrets() {
        let (chain, receiver, _) = setup(b"debug");
        let distribution = chain.distribution();
        let key = format!("{:?}", &chain.chain_key[..4]);
        for text in [
            format!("{chain:?}"),
            format!("{receiver:?}"),
            format!("{distribution:?}"),
        ] {
            assert!(!text.contains(&key[1..key.len() - 1]));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn parsers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = SenderKeyDistribution::from_bytes(&bytes);
            let _ = SenderKeyChain::from_bytes(&bytes);
            let _ = SenderKeyReceiver::from_bytes(&bytes);
            let _ = chain_id_of(&bytes);
        }

        #[test]
        fn arbitrary_packets_never_change_the_state(
            bytes in proptest::collection::vec(any::<u8>(), 0..600)
        ) {
            let (_, mut receiver, _) = setup(b"arbitrary");
            let before = receiver.to_bytes();
            prop_assert!(receiver.decrypt(&bytes, AAD, NOW).is_err());
            prop_assert_eq!(&*receiver.to_bytes(), &*before);
        }
    }

    proptest! {
        // Кожна доставка коштує перевірки Ed25519, а тести працюють без оптимізації.
        #![proptest_config(ProptestConfig {
            cases: 16,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        /// Будь-який порядок із дублікатами: кожне доставлене прочитано рівно один раз.
        #[test]
        fn any_delivery_order_reads_each_message_once(
            order in proptest::collection::vec(0usize..12, 0..24)
        ) {
            let (mut chain, mut receiver, _) = setup(b"model");
            let wires: Vec<Vec<u8>> = (0u8..12)
                .map(|n| chain.encrypt(&[n], AAD).unwrap())
                .collect();
            let mut delivered = [false; 12];
            for index in order {
                let result = receiver.decrypt(&wires[index], AAD, NOW);
                if delivered[index] {
                    prop_assert_eq!(result.unwrap_err(), CryptoError::Replay);
                } else {
                    prop_assert_eq!(&result.unwrap()[..], &[index as u8][..]);
                    delivered[index] = true;
                }
            }
        }
    }
}
