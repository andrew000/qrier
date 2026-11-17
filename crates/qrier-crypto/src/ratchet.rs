//! PQ Double Ratchet із шифруванням заголовків.
//!
//! Основа: Double Ratchet із варіантом шифрування заголовків. Відмінності (ADR-0006, ADR-0008,
//! `docs/protocol/crypto.md`):
//!
//! - **Рідкісний PQ-крок.** Ланцюги нумеруються лічильником `g`. Ланцюг `g`, де `(g + 1) % K == 0`,
//!   публікує ключ ML-KEM; наступний ланцюг несе ciphertext і підмішує секрет у корінь через
//!   комбайнер гібридного KEM.
//! - **Стійкість до втрат.** `ek` і `ct` повторюються в кожному повідомленні ланцюга: у DTN
//!   перше повідомлення ланцюга може загубитися або прийти останнім.
//! - **Лінивий крок відправника.** Новий ключ X25519 і крок надсилання виконуються під час
//!   першого `encrypt` після отримання нового ланцюга. Тому `decrypt` не потребує випадковості
//!   і детермінований, що робить початок сесії ідемпотентним. Використаний секрет X25519
//!   стирається одразу в кроці отримання, тож до наступного надсилання в стані немає жодного
//!   приватного ключа X25519.
//! - **Атомарність.** Кожна операція працює над копією стану, яка замінює поточний лише після
//!   успіху. Підроблений пакет не може змінити стан.

use core::fmt;

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::aead;
use crate::kdf::{kdf_chain, kdf_root, length_mask};
use crate::kem::{
    ML_KEM_CT_LEN, ML_KEM_EK_LEN, ML_KEM_SEED_LEN, X25519_LEN, combine, ml_kem_check_ek,
    ml_kem_decapsulate, ml_kem_ek_from_seed, ml_kem_encapsulate, x25519_dh, x25519_public,
};

const STATE_VERSION: u8 = 1;
const NONCE_LEN: usize = 24;
const HEADER_BASE_LEN: usize = X25519_LEN + 4 + 4 + 1;
const FLAG_EK: u8 = 1;
const FLAG_CT: u8 = 2;
const AD_LEN: usize = 64;
const BODY_NONCE: [u8; 12] = [0u8; 12];

/// Найбільше припустиме значення `kem_every_k`.
pub const MAX_KEM_EVERY_K: u32 = 64;
/// Термін зберігання ключів пропущених повідомлень: максимальний TTL bundle, 30 діб.
pub const SKIPPED_KEY_TTL_SECONDS: u64 = 30 * 24 * 60 * 60;

type Key = Zeroizing<[u8; 32]>;

/// Параметри сесії.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionConfig {
    /// Період PQ-кроку в ланцюгах (рішення власника: 4). Обирає ініціатор, значення входить
    /// до спільного секрету.
    pub kem_every_k: u32,
    /// Політика відповідача: найбільший `kem_every_k` ініціатора, який він приймає (типово 8).
    /// Абсолютна межа [`MAX_KEM_EVERY_K`] діє незалежно від цього значення.
    pub max_kem_every_k: u32,
    /// Скільки повідомлень одного ланцюга можна пропустити за один крок.
    pub max_skip: u32,
    /// Скільки ключів пропущених повідомлень зберігати. Найстаріші витісняються.
    pub max_skipped_total: u32,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            kem_every_k: 4,
            max_kem_every_k: 8,
            max_skip: 1000,
            max_skipped_total: 2000,
        }
    }
}

const fn publishes_ek(chain: u64, k: u32) -> bool {
    (chain + 1).is_multiple_of(k as u64)
}

const fn carries_ct(chain: u64, k: u32) -> bool {
    chain >= 1 && chain.is_multiple_of(k as u64)
}

/// Початковий стан, виведений під час початку сесії.
pub(crate) struct RatchetInit {
    pub(crate) k: u32,
    pub(crate) max_skip: u32,
    pub(crate) max_skipped_total: u32,
    pub(crate) ad: [u8; AD_LEN],
    pub(crate) root: Key,
    pub(crate) next_send_header: Key,
    pub(crate) next_recv_header: Key,
    pub(crate) dh_secret: Option<Key>,
    pub(crate) dh_remote: Option<[u8; X25519_LEN]>,
    pub(crate) pending_send: bool,
}

#[derive(Clone)]
struct SkippedKey {
    header_key: Key,
    number: u32,
    message_key: Key,
    stored_at: u64,
}

struct Header {
    dh: [u8; X25519_LEN],
    previous: u32,
    number: u32,
    ek: Option<Box<[u8; ML_KEM_EK_LEN]>>,
    ct: Option<Box<[u8; ML_KEM_CT_LEN]>>,
}

impl Header {
    fn encode(&self) -> Vec<u8> {
        let mut flags = 0u8;
        let mut extra = 0;
        if self.ek.is_some() {
            flags |= FLAG_EK;
            extra += ML_KEM_EK_LEN;
        }
        if self.ct.is_some() {
            flags |= FLAG_CT;
            extra += ML_KEM_CT_LEN;
        }
        let mut out = Vec::with_capacity(HEADER_BASE_LEN + extra);
        out.extend_from_slice(&self.dh);
        out.extend_from_slice(&self.previous.to_le_bytes());
        out.extend_from_slice(&self.number.to_le_bytes());
        out.push(flags);
        if let Some(ek) = &self.ek {
            out.extend_from_slice(&ek[..]);
        }
        if let Some(ct) = &self.ct {
            out.extend_from_slice(&ct[..]);
        }
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = Reader::new(bytes);
        let dh = reader.array::<X25519_LEN>()?;
        let previous = reader.u32()?;
        let number = reader.u32()?;
        let flags = reader.u8()?;
        if flags & !(FLAG_EK | FLAG_CT) != 0 {
            return Err(CryptoError::InvalidEncoding);
        }
        let ek = if flags & FLAG_EK != 0 {
            Some(Box::new(reader.array::<ML_KEM_EK_LEN>()?))
        } else {
            None
        };
        let ct = if flags & FLAG_CT != 0 {
            Some(Box::new(reader.array::<ML_KEM_CT_LEN>()?))
        } else {
            None
        };
        reader.finish()?;
        Ok(Self {
            dh,
            previous,
            number,
            ek,
            ct,
        })
    }
}

/// Читання фіксованих полів без паніки на недовірених даних.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn take(&mut self, count: usize) -> Result<&'a [u8], CryptoError> {
        if self.0.len() < count {
            return Err(CryptoError::InvalidEncoding);
        }
        let (head, tail) = self.0.split_at(count);
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], CryptoError> {
        self.take(N)?
            .try_into()
            .map_err(|_| CryptoError::InvalidEncoding)
    }

    pub(crate) fn key(&mut self) -> Result<Key, CryptoError> {
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(self.take(32)?);
        Ok(key)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, CryptoError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, CryptoError> {
        Ok(u16::from_le_bytes(self.array::<2>()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, CryptoError> {
        Ok(u32::from_le_bytes(self.array::<4>()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, CryptoError> {
        Ok(u64::from_le_bytes(self.array::<8>()?))
    }

    /// Прапорець присутності поля: лише 0 або 1.
    pub(crate) fn present(&mut self) -> Result<bool, CryptoError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CryptoError::InvalidEncoding),
        }
    }

    pub(crate) const fn rest(&self) -> &'a [u8] {
        self.0
    }

    pub(crate) fn finish(&self) -> Result<(), CryptoError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(CryptoError::InvalidEncoding)
        }
    }
}

/// Необов'язковий ключ. `Box`, а не `Option<Key>`: у `None` варіанта `Option<Key>` 32 байти
/// неініційованого місця, і переміщення стану копіює туди рештки стека — зокрема старі ключі — у буфери
/// купи, що звільняються без затирання (аллокатор-свідок `qrier-core`, `tests/zeroize.rs`). `None` для
/// `Option<Box<_>>` — нульовий вказівник, а ключ живе в окремому блоці й затирається там.
type OptKey = Option<Box<Key>>;

/// Стан ratchet. Копіюється лише всередині операцій для їхньої атомарності.
#[derive(Clone)]
pub(crate) struct Ratchet {
    k: u32,
    max_skip: u32,
    max_skipped_total: u32,
    ad: [u8; AD_LEN],
    root: Key,
    send_header: OptKey,
    recv_header: OptKey,
    next_send_header: Key,
    next_recv_header: Key,
    send_chain: OptKey,
    recv_chain: OptKey,
    /// Секрет X25519 поточного ланцюга надсилання. Порожній до першого кроку надсилання та від
    /// кроку отримання до наступного кроку надсилання.
    dh_secret: OptKey,
    dh_remote: Option<[u8; X25519_LEN]>,
    send_number: u32,
    recv_number: u32,
    previous_send: u32,
    chain: u64,
    pending_send: bool,
    my_decapsulation: Option<Box<Zeroizing<[u8; ML_KEM_SEED_LEN]>>>,
    peer_ek: Option<Box<[u8; ML_KEM_EK_LEN]>>,
    send_ek: Option<Box<[u8; ML_KEM_EK_LEN]>>,
    send_ct: Option<Box<[u8; ML_KEM_CT_LEN]>>,
    skipped: Vec<SkippedKey>,
}

impl Ratchet {
    pub(crate) fn new(init: RatchetInit) -> Self {
        Self {
            k: init.k,
            max_skip: init.max_skip,
            max_skipped_total: init.max_skipped_total,
            ad: init.ad,
            root: init.root,
            send_header: None,
            recv_header: None,
            next_send_header: init.next_send_header,
            next_recv_header: init.next_recv_header,
            send_chain: None,
            recv_chain: None,
            dh_secret: init.dh_secret.map(Box::new),
            dh_remote: init.dh_remote,
            send_number: 0,
            recv_number: 0,
            previous_send: 0,
            chain: 0,
            pending_send: init.pending_send,
            my_decapsulation: None,
            peer_ek: None,
            send_ek: None,
            send_ct: None,
            skipped: Vec::new(),
        }
    }

    /// Крок надсилання: новий ключ X25519 і, за розкладом, PQ-складова.
    fn step_send<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), CryptoError> {
        let remote = self.dh_remote.ok_or(CryptoError::InvalidEncoding)?;
        let mut secret = Zeroizing::new([0u8; X25519_LEN]);
        rng.fill_bytes(&mut secret[..]);
        let public = x25519_public(&secret);
        let dh = x25519_dh(&secret, &remote)?;

        let input: Key = if carries_ct(self.chain, self.k) {
            let ek = self.peer_ek.take().ok_or(CryptoError::InvalidEncoding)?;
            let (ct, shared) = ml_kem_encapsulate(&ek, rng)?;
            let combined = combine(&shared, &dh, &ct, &public, &ek, &remote);
            self.send_ct = Some(Box::new(ct));
            Zeroizing::new(*combined.as_bytes())
        } else {
            self.send_ct = None;
            dh
        };

        self.send_ek = if publishes_ek(self.chain, self.k) {
            let mut seed = Zeroizing::new([0u8; ML_KEM_SEED_LEN]);
            rng.fill_bytes(&mut seed[..]);
            let ek = ml_kem_ek_from_seed(&seed);
            self.my_decapsulation = Some(Box::new(seed));
            Some(Box::new(ek))
        } else {
            None
        };

        let (root, chain, next_header) = kdf_root(&self.root, &input);
        self.root = root;
        self.send_header = Some(Box::new(core::mem::replace(
            &mut self.next_send_header,
            next_header,
        )));
        self.send_chain = Some(Box::new(chain));
        self.previous_send = self.send_number;
        self.send_number = 0;
        self.dh_secret = Some(Box::new(secret));
        self.chain += 1;
        self.pending_send = false;
        Ok(())
    }

    /// Шифрує повідомлення.
    pub(crate) fn encrypt<R: CryptoRng + ?Sized>(
        &mut self,
        plaintext: &[u8],
        aad: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, CryptoError> {
        let mut next = self.clone();
        let wire = next.encrypt_in_place(plaintext, aad, rng)?;
        *self = next;
        Ok(wire)
    }

    fn encrypt_in_place<R: CryptoRng + ?Sized>(
        &mut self,
        plaintext: &[u8],
        aad: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, CryptoError> {
        if self.pending_send {
            self.step_send(rng)?;
        }
        let chain = self
            .send_chain
            .as_ref()
            .ok_or(CryptoError::InvalidEncoding)?;
        let (next_chain, message_key) = kdf_chain(chain);
        let header_key = self
            .send_header
            .as_ref()
            .ok_or(CryptoError::InvalidEncoding)?;

        let dh_secret = self
            .dh_secret
            .as_ref()
            .ok_or(CryptoError::InvalidEncoding)?;

        let header = Header {
            dh: x25519_public(dh_secret),
            previous: self.previous_send,
            number: self.send_number,
            ek: self.send_ek.clone(),
            ct: self.send_ct.clone(),
        };
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        let sealed_header = aead::xseal(header_key, &nonce, &self.ad, &header.encode())?;
        let header_len =
            u16::try_from(sealed_header.len()).map_err(|_| CryptoError::InvalidEncoding)?;
        let masked_len = header_len ^ length_mask(header_key, &nonce);

        let body = aead::seal(
            &message_key,
            &BODY_NONCE,
            &body_aad(&self.ad, aad, &sealed_header),
            plaintext,
        )?;

        let mut wire = Vec::with_capacity(2 + NONCE_LEN + sealed_header.len() + body.len());
        wire.extend_from_slice(&masked_len.to_le_bytes());
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&sealed_header);
        wire.extend_from_slice(&body);

        self.send_chain = Some(Box::new(next_chain));
        self.send_number = self
            .send_number
            .checked_add(1)
            .ok_or(CryptoError::TooManySkipped)?;
        Ok(wire)
    }

    /// Перевіряє і розшифровує повідомлення. У разі помилки стан не змінюється.
    pub(crate) fn decrypt(
        &mut self,
        wire: &[u8],
        aad: &[u8],
        now: u64,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let mut next = self.clone();
        let plaintext = next.decrypt_in_place(wire, aad, now)?;
        *self = next;
        Ok(plaintext)
    }

    fn decrypt_in_place(
        &mut self,
        wire: &[u8],
        aad: &[u8],
        now: u64,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let mut reader = Reader::new(wire);
        let masked_len = reader.u16()?;
        let nonce = reader.array::<NONCE_LEN>()?;
        let rest = reader.rest();

        self.expire_skipped(now);

        // 1. Ключі пропущених повідомлень.
        let mut seen: Vec<Key> = Vec::new();
        for entry in &self.skipped {
            if !seen.iter().any(|key| **key == *entry.header_key) {
                seen.push(entry.header_key.clone());
            }
        }
        for header_key in &seen {
            let Some(opened) = open_header(header_key, &self.ad, masked_len, &nonce, rest) else {
                continue;
            };
            let header = Header::decode(&opened.plain)?;
            let position = self.skipped.iter().position(|entry| {
                *entry.header_key == **header_key && entry.number == header.number
            });
            if let Some(position) = position {
                let plaintext = aead::open(
                    &self.skipped[position].message_key,
                    &BODY_NONCE,
                    &body_aad(&self.ad, aad, opened.sealed),
                    opened.body,
                )?;
                self.skipped.remove(position);
                return Ok(plaintext);
            }
            // Ланцюг, за яким уже не буде нових повідомлень: ключ витрачено раніше.
            let current = self
                .recv_header
                .as_ref()
                .is_some_and(|key| ***key == **header_key);
            if !current {
                return Err(CryptoError::Replay);
            }
        }

        // 2. Поточний ланцюг отримання.
        if let Some(header_key) = self.recv_header.clone()
            && let Some(opened) = open_header(&header_key, &self.ad, masked_len, &nonce, rest)
        {
            let header = Header::decode(&opened.plain)?;
            if header.number < self.recv_number {
                return Err(CryptoError::Replay);
            }
            self.skip_to(header.number, now)?;
            let full_aad = body_aad(&self.ad, aad, opened.sealed);
            return self.open_current(&full_aad, opened.body);
        }

        // 3. Новий ланцюг.
        let next_key = self.next_recv_header.clone();
        let opened =
            open_header(&next_key, &self.ad, masked_len, &nonce, rest).ok_or(CryptoError::Aead)?;
        let header = Header::decode(&opened.plain)?;
        if self.pending_send {
            // Співрозмовник не може почати новий ланцюг, не отримавши нашого.
            return Err(CryptoError::InvalidEncoding);
        }
        self.skip_to(header.previous, now)?;
        self.step_receive(&header)?;
        self.skip_to(header.number, now)?;
        let full_aad = body_aad(&self.ad, aad, opened.sealed);
        self.open_current(&full_aad, opened.body)
    }

    /// Крок отримання. Наявність `ek` і `ct` звіряється з розкладом: без запасного режиму.
    fn step_receive(&mut self, header: &Header) -> Result<(), CryptoError> {
        if header.ek.is_some() != publishes_ek(self.chain, self.k)
            || header.ct.is_some() != carries_ct(self.chain, self.k)
        {
            return Err(CryptoError::InvalidEncoding);
        }
        // Секрет виконав свою роль і стирається тут: наступний крок надсилання створить новий.
        let secret = self.dh_secret.take().ok_or(CryptoError::InvalidEncoding)?;
        let dh = x25519_dh(&secret, &header.dh)?;
        let input: Key = if let Some(ct) = &header.ct {
            let seed = self
                .my_decapsulation
                .take()
                .ok_or(CryptoError::InvalidEncoding)?;
            let shared = ml_kem_decapsulate(&seed, ct);
            let ek = ml_kem_ek_from_seed(&seed);
            let public = x25519_public(&secret);
            let combined = combine(&shared, &dh, ct, &header.dh, &ek, &public);
            Zeroizing::new(*combined.as_bytes())
        } else {
            dh
        };
        if let Some(ek) = &header.ek {
            ml_kem_check_ek(ek)?;
            self.peer_ek = Some(ek.clone());
        }

        let (root, chain, next_header) = kdf_root(&self.root, &input);
        self.root = root;
        self.recv_header = Some(Box::new(core::mem::replace(
            &mut self.next_recv_header,
            next_header,
        )));
        self.recv_chain = Some(Box::new(chain));
        self.recv_number = 0;
        self.dh_remote = Some(header.dh);
        self.chain += 1;
        self.pending_send = true;
        Ok(())
    }

    /// Зберігає ключі повідомлень поточного ланцюга до номера `until`.
    fn skip_to(&mut self, until: u32, now: u64) -> Result<(), CryptoError> {
        let Some(header_key) = self.recv_header.clone() else {
            return if until == 0 {
                Ok(())
            } else {
                Err(CryptoError::InvalidEncoding)
            };
        };
        if until <= self.recv_number {
            return Ok(());
        }
        if until - self.recv_number > self.max_skip {
            return Err(CryptoError::TooManySkipped);
        }
        let mut chain = self
            .recv_chain
            .clone()
            .ok_or(CryptoError::InvalidEncoding)?;
        while self.recv_number < until {
            let (next_chain, message_key) = kdf_chain(&chain);
            self.skipped.push(SkippedKey {
                header_key: Key::clone(&header_key),
                number: self.recv_number,
                message_key,
                stored_at: now,
            });
            *chain = next_chain;
            self.recv_number += 1;
        }
        self.recv_chain = Some(chain);
        let limit = self.max_skipped_total as usize;
        if self.skipped.len() > limit {
            self.skipped.drain(..self.skipped.len() - limit);
        }
        Ok(())
    }

    fn open_current(
        &mut self,
        full_aad: &[u8],
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let chain = self
            .recv_chain
            .as_ref()
            .ok_or(CryptoError::InvalidEncoding)?;
        let (next_chain, message_key) = kdf_chain(chain);
        let plaintext = aead::open(&message_key, &BODY_NONCE, full_aad, body)?;
        self.recv_chain = Some(Box::new(next_chain));
        self.recv_number = self
            .recv_number
            .checked_add(1)
            .ok_or(CryptoError::TooManySkipped)?;
        Ok(plaintext)
    }

    /// Видаляє ключі пропущених повідомлень, старші за [`SKIPPED_KEY_TTL_SECONDS`].
    pub(crate) fn expire_skipped(&mut self, now: u64) {
        self.skipped
            .retain(|entry| now.saturating_sub(entry.stored_at) < SKIPPED_KEY_TTL_SECONDS);
    }

    pub(crate) fn skipped_count(&self) -> usize {
        self.skipped.len()
    }

    /// Скільки байтів наступний `encrypt` додасть до відкритого тексту.
    pub(crate) const fn next_overhead(&self) -> usize {
        let (ek, ct) = if self.pending_send {
            (
                publishes_ek(self.chain, self.k),
                carries_ct(self.chain, self.k),
            )
        } else {
            (self.send_ek.is_some(), self.send_ct.is_some())
        };
        let mut plain_header = HEADER_BASE_LEN;
        if ek {
            plain_header += ML_KEM_EK_LEN;
        }
        if ct {
            plain_header += ML_KEM_CT_LEN;
        }
        2 + NONCE_LEN + plain_header + aead::TAG_LEN + aead::TAG_LEN
    }

    /// Шифрує довільний заголовок ключем отримання, як це може зробити лише співрозмовник.
    /// Дає фаззеру змогу перевірити поведінку проти зловмисного співрозмовника: перевірок не вимикає.
    #[cfg(fuzzing)]
    pub(crate) fn fuzz_seal_header(
        &self,
        current_chain: bool,
        header: &[u8],
        nonce: &[u8; NONCE_LEN],
    ) -> Option<Vec<u8>> {
        let key = if current_chain {
            self.recv_header.as_ref()?
        } else {
            &self.next_recv_header
        };
        let sealed = aead::xseal(key, nonce, &self.ad, header).ok()?;
        let length = u16::try_from(sealed.len()).ok()? ^ length_mask(key, nonce);
        let mut wire = Vec::with_capacity(2 + NONCE_LEN + sealed.len());
        wire.extend_from_slice(&length.to_le_bytes());
        wire.extend_from_slice(nonce);
        wire.extend_from_slice(&sealed);
        Some(wire)
    }

    #[cfg(test)]
    pub(crate) const fn has_dh_secret(&self) -> bool {
        self.dh_secret.is_some()
    }

    pub(crate) fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        fn optional(out: &mut Vec<u8>, value: Option<&[u8]>) {
            match value {
                Some(bytes) => {
                    out.push(1);
                    out.extend_from_slice(bytes);
                }
                None => out.push(0),
            }
        }
        let mut out = Zeroizing::new(Vec::with_capacity(
            4096 + self.skipped.len() * (32 + 4 + 32 + 8),
        ));
        out.push(STATE_VERSION);
        out.extend_from_slice(&self.k.to_le_bytes());
        out.extend_from_slice(&self.max_skip.to_le_bytes());
        out.extend_from_slice(&self.max_skipped_total.to_le_bytes());
        out.extend_from_slice(&self.ad);
        out.extend_from_slice(&self.root[..]);
        optional(&mut out, self.send_header.as_deref().map(|key| &key[..]));
        optional(&mut out, self.recv_header.as_deref().map(|key| &key[..]));
        out.extend_from_slice(&self.next_send_header[..]);
        out.extend_from_slice(&self.next_recv_header[..]);
        optional(&mut out, self.send_chain.as_deref().map(|key| &key[..]));
        optional(&mut out, self.recv_chain.as_deref().map(|key| &key[..]));
        optional(&mut out, self.dh_secret.as_deref().map(|key| &key[..]));
        optional(&mut out, self.dh_remote.as_ref().map(|key| &key[..]));
        out.extend_from_slice(&self.send_number.to_le_bytes());
        out.extend_from_slice(&self.recv_number.to_le_bytes());
        out.extend_from_slice(&self.previous_send.to_le_bytes());
        out.extend_from_slice(&self.chain.to_le_bytes());
        out.push(u8::from(self.pending_send));
        optional(
            &mut out,
            self.my_decapsulation.as_deref().map(|seed| &seed[..]),
        );
        optional(&mut out, self.peer_ek.as_deref().map(|ek| &ek[..]));
        optional(&mut out, self.send_ek.as_deref().map(|ek| &ek[..]));
        optional(&mut out, self.send_ct.as_deref().map(|ct| &ct[..]));
        out.extend_from_slice(&(self.skipped.len() as u32).to_le_bytes());
        for entry in &self.skipped {
            out.extend_from_slice(&entry.header_key[..]);
            out.extend_from_slice(&entry.number.to_le_bytes());
            out.extend_from_slice(&entry.message_key[..]);
            out.extend_from_slice(&entry.stored_at.to_le_bytes());
        }
        out
    }

    pub(crate) fn from_reader(reader: &mut Reader<'_>) -> Result<Self, CryptoError> {
        if reader.u8()? != STATE_VERSION {
            return Err(CryptoError::InvalidEncoding);
        }
        let k = reader.u32()?;
        if k == 0 || k > MAX_KEM_EVERY_K {
            return Err(CryptoError::InvalidEncoding);
        }
        let max_skip = reader.u32()?;
        let max_skipped_total = reader.u32()?;
        let ad = reader.array::<AD_LEN>()?;
        let root = reader.key()?;
        let send_header = if reader.present()? {
            Some(reader.key()?)
        } else {
            None
        };
        let recv_header = if reader.present()? {
            Some(reader.key()?)
        } else {
            None
        };
        let next_send_header = reader.key()?;
        let next_recv_header = reader.key()?;
        let send_chain = if reader.present()? {
            Some(reader.key()?)
        } else {
            None
        };
        let recv_chain = if reader.present()? {
            Some(reader.key()?)
        } else {
            None
        };
        let dh_secret = if reader.present()? {
            Some(reader.key()?)
        } else {
            None
        };
        let dh_remote = if reader.present()? {
            Some(reader.array::<X25519_LEN>()?)
        } else {
            None
        };
        let send_number = reader.u32()?;
        let recv_number = reader.u32()?;
        let previous_send = reader.u32()?;
        let chain = reader.u64()?;
        let pending_send = reader.present()?;
        let my_decapsulation = if reader.present()? {
            let mut seed = Zeroizing::new([0u8; ML_KEM_SEED_LEN]);
            seed.copy_from_slice(reader.take(ML_KEM_SEED_LEN)?);
            Some(seed)
        } else {
            None
        };
        let peer_ek = if reader.present()? {
            Some(Box::new(reader.array::<ML_KEM_EK_LEN>()?))
        } else {
            None
        };
        let send_ek = if reader.present()? {
            Some(Box::new(reader.array::<ML_KEM_EK_LEN>()?))
        } else {
            None
        };
        let send_ct = if reader.present()? {
            Some(Box::new(reader.array::<ML_KEM_CT_LEN>()?))
        } else {
            None
        };
        let count = reader.u32()? as usize;
        // Перевірка перед виділенням пам'яті: довжина задана недовіреними даними.
        if count > max_skipped_total as usize
            || count.saturating_mul(32 + 4 + 32 + 8) > reader.rest().len()
        {
            return Err(CryptoError::InvalidEncoding);
        }
        let mut skipped = Vec::with_capacity(count);
        for _ in 0..count {
            skipped.push(SkippedKey {
                header_key: reader.key()?,
                number: reader.u32()?,
                message_key: reader.key()?,
                stored_at: reader.u64()?,
            });
        }
        Ok(Self {
            k,
            max_skip,
            max_skipped_total,
            ad,
            root,
            send_header: send_header.map(Box::new),
            recv_header: recv_header.map(Box::new),
            next_send_header,
            next_recv_header,
            send_chain: send_chain.map(Box::new),
            recv_chain: recv_chain.map(Box::new),
            dh_secret: dh_secret.map(Box::new),
            dh_remote,
            send_number,
            recv_number,
            previous_send,
            chain,
            pending_send,
            my_decapsulation: my_decapsulation.map(Box::new),
            peer_ek,
            send_ek,
            send_ct,
            skipped,
        })
    }
}

impl fmt::Debug for Ratchet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ratchet([REDACTED])")
    }
}

/// Відкритий заголовок і частини пакета, які залежать від його довжини.
struct OpenedHeader<'a> {
    plain: Zeroizing<Vec<u8>>,
    sealed: &'a [u8],
    body: &'a [u8],
}

/// Знімає маску довжини ключем-кандидатом і відкриває заголовок. Для чужого ключа довжина
/// псевдовипадкова, тому майже завжди відсіюється переліком, ще до AEAD.
fn open_header<'a>(
    key: &[u8; 32],
    ad: &[u8; AD_LEN],
    masked_len: u16,
    nonce: &[u8; NONCE_LEN],
    rest: &'a [u8],
) -> Option<OpenedHeader<'a>> {
    let header_len = usize::from(masked_len ^ length_mask(key, nonce));
    let plain_len = header_len.checked_sub(aead::TAG_LEN)?;
    if ![
        HEADER_BASE_LEN,
        HEADER_BASE_LEN + ML_KEM_EK_LEN,
        HEADER_BASE_LEN + ML_KEM_CT_LEN,
        HEADER_BASE_LEN + ML_KEM_EK_LEN + ML_KEM_CT_LEN,
    ]
    .contains(&plain_len)
        || rest.len() < header_len
    {
        return None;
    }
    let (sealed, body) = rest.split_at(header_len);
    let plain = aead::xopen(key, nonce, ad, sealed).ok()?;
    Some(OpenedHeader {
        plain,
        sealed,
        body,
    })
}

/// Однозначне кодування: `ad` має фіксовану довжину, а `aad` передує його довжина.
fn body_aad(ad: &[u8; AD_LEN], aad: &[u8], sealed_header: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(AD_LEN + 8 + aad.len() + sealed_header.len());
    out.extend_from_slice(ad);
    out.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    out.extend_from_slice(aad);
    out.extend_from_slice(sealed_header);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use rand_core::Rng as _;

    fn pair(k: u32, label: &[u8]) -> (Ratchet, Ratchet, TestRng) {
        let mut rng = TestRng::new(label);
        let mut bob_secret = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut bob_secret[..]);
        let bob_public = x25519_public(&bob_secret);

        let common = |dh_secret: Option<Key>, dh_remote, pending_send, send: u8, recv: u8| {
            Ratchet::new(RatchetInit {
                k,
                max_skip: 1000,
                max_skipped_total: 2000,
                ad: [9u8; AD_LEN],
                root: Zeroizing::new([1u8; 32]),
                next_send_header: Zeroizing::new([send; 32]),
                next_recv_header: Zeroizing::new([recv; 32]),
                dh_secret,
                dh_remote,
                pending_send,
            })
        };
        (
            common(None, Some(bob_public), true, 2, 3),
            common(Some(bob_secret), None, false, 3, 2),
            rng,
        )
    }

    fn converse(a: &mut Ratchet, b: &mut Ratchet, rng: &mut TestRng, rounds: usize) {
        for _ in 0..rounds {
            let wire = a.encrypt(b"from a", b"", rng).unwrap();
            assert_eq!(&b.decrypt(&wire, b"", 0).unwrap()[..], b"from a");
            let wire = b.encrypt(b"from b", b"", rng).unwrap();
            assert_eq!(&a.decrypt(&wire, b"", 0).unwrap()[..], b"from b");
        }
    }

    #[test]
    fn schedule_matches_the_design() {
        let carrying: Vec<u64> = (0..13).filter(|&g| carries_ct(g, 4)).collect();
        let publishing: Vec<u64> = (0..13).filter(|&g| publishes_ek(g, 4)).collect();
        assert_eq!(publishing, [3, 7, 11]);
        assert_eq!(carrying, [4, 8, 12]);
        assert!((0..8).all(|g| publishes_ek(g, 1)));
        assert_eq!((0..4).filter(|&g| carries_ct(g, 1)).count(), 3);
    }

    /// Обов'язкова вимога власника: будь-яка підміна не змінює серіалізований стан.
    #[test]
    fn forged_packet_does_not_change_serialized_state() {
        for k in [1, 2, 4] {
            let (mut a, mut b, mut rng) = pair(k, b"forged");
            converse(&mut a, &mut b, &mut rng, 3);
            let wire = a.encrypt(b"genuine", b"aad", &mut rng).unwrap();
            let before = b.to_bytes();

            // Заголовок: довжина, nonce, шифротекст; тіло; останній байт.
            let positions = [0, 1, 2, 25, 26, 60, wire.len() - 17, wire.len() - 1];
            for position in positions {
                let mut bad = wire.clone();
                bad[position] ^= 1;
                assert!(b.decrypt(&bad, b"aad", 0).is_err(), "позиція {position}");
                assert_eq!(&*b.to_bytes(), &*before, "позиція {position}, K = {k}");
            }
            assert!(b.decrypt(&wire, b"other aad", 0).is_err());
            assert_eq!(&*b.to_bytes(), &*before);
            assert!(b.decrypt(&wire[..wire.len() - 1], b"aad", 0).is_err());
            assert!(b.decrypt(&[], b"aad", 0).is_err());
            assert_eq!(&*b.to_bytes(), &*before);

            // Справжній пакет після всіх спроб розшифровується.
            assert_eq!(&b.decrypt(&wire, b"aad", 0).unwrap()[..], b"genuine");
        }
    }

    /// Підроблене тіло в НОВОМУ ланцюзі: найнебезпечніший випадок, бо заголовок дійсний,
    /// а крок ratchet уже обчислено.
    #[test]
    fn forged_body_on_a_new_chain_does_not_advance_the_ratchet() {
        let (mut a, mut b, mut rng) = pair(1, b"new chain");
        converse(&mut a, &mut b, &mut rng, 2);
        let wire = a.encrypt(b"new chain", b"", &mut rng).unwrap();
        let before = b.to_bytes();
        let mut bad = wire.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(b.decrypt(&bad, b"", 0).unwrap_err(), CryptoError::Aead);
        assert_eq!(&*b.to_bytes(), &*before);
        assert_eq!(&b.decrypt(&wire, b"", 0).unwrap()[..], b"new chain");
    }

    /// Збій кроку надсилання теж не змінює стану.
    #[test]
    fn failed_encrypt_does_not_change_the_state() {
        let (mut a, _, mut rng) = pair(4, b"failed encrypt");
        a.dh_remote = Some([0u8; 32]); // точка малого порядку
        let before = a.to_bytes();
        assert_eq!(
            a.encrypt(b"x", b"", &mut rng).unwrap_err(),
            CryptoError::KemFailure
        );
        assert_eq!(&*a.to_bytes(), &*before);
    }

    /// Збій посередині кроку: `peer_ek` уже вилучено зі стану, коли інкапсуляція завершується
    /// помилкою. Без копії стану ключ було б втрачено.
    #[test]
    fn failure_in_the_middle_of_a_send_step_does_not_change_the_state() {
        let (mut a, mut b, mut rng) = pair(1, b"mid step");
        let wire = a.encrypt(b"1", b"", &mut rng).unwrap();
        b.decrypt(&wire, b"", 0).unwrap();
        assert!(b.pending_send && b.peer_ek.is_some());

        b.peer_ek = Some(Box::new([0xffu8; ML_KEM_EK_LEN]));
        let before = b.to_bytes();
        assert_eq!(
            b.encrypt(b"2", b"", &mut rng).unwrap_err(),
            CryptoError::InvalidKey
        );
        assert_eq!(&*b.to_bytes(), &*before);
    }

    /// Навмисно зловмисний співрозмовник: новий ланцюг, поки ми ще не відповіли. Лічильник
    /// розкладу PQ-кроків не повинен розсинхронізуватися.
    #[test]
    fn new_chain_before_our_reply_is_rejected() {
        let (mut a, mut b, mut rng) = pair(4, b"no reply");
        let wire = a.encrypt(b"1", b"", &mut rng).unwrap();
        b.decrypt(&wire, b"", 0).unwrap();
        let wire = b.encrypt(b"2", b"", &mut rng).unwrap();
        a.decrypt(&wire, b"", 0).unwrap();
        assert!(a.pending_send, "A ще не відповів");

        let mut malicious = b.clone();
        malicious.pending_send = true;
        let forged = malicious.encrypt(b"3", b"", &mut rng).unwrap();
        let before = a.to_bytes();
        assert_eq!(
            a.decrypt(&forged, b"", 0).unwrap_err(),
            CryptoError::InvalidEncoding
        );
        assert_eq!(&*a.to_bytes(), &*before);
    }

    /// Недійсний ключ ML-KEM у заголовку виявляється одразу, а не на наступному кроці.
    #[test]
    fn invalid_peer_encapsulation_key_is_rejected() {
        let (mut a, mut b, mut rng) = pair(1, b"bad ek");
        let wire = a.encrypt(b"1", b"", &mut rng).unwrap();
        b.decrypt(&wire, b"", 0).unwrap();

        let mut malicious = b.clone();
        malicious.step_send(&mut rng).unwrap();
        malicious.send_ek = Some(Box::new([0xffu8; ML_KEM_EK_LEN]));
        let forged = malicious.encrypt(b"2", b"", &mut rng).unwrap();
        let before = a.to_bytes();
        assert_eq!(
            a.decrypt(&forged, b"", 0).unwrap_err(),
            CryptoError::InvalidKey
        );
        assert_eq!(&*a.to_bytes(), &*before);
    }

    /// `aad` тієї самої довжини: поле довжини саме по собі цього не виявило б.
    #[test]
    fn aad_of_the_same_length_is_bound() {
        let (mut a, mut b, mut rng) = pair(4, b"aad");
        let wire = a.encrypt(b"x", b"aaaa", &mut rng).unwrap();
        assert_eq!(b.decrypt(&wire, b"aaab", 0).unwrap_err(), CryptoError::Aead);
        assert_eq!(&b.decrypt(&wire, b"aaaa", 0).unwrap()[..], b"x");
    }

    /// Тіло прив'язане до шифротексту заголовка: перешифрований той самий заголовок не проходить.
    #[test]
    fn body_is_bound_to_the_sealed_header() {
        let (mut a, mut b, mut rng) = pair(4, b"header binding");
        let wire = a.encrypt(b"x", b"", &mut rng).unwrap();
        let header_key = a.send_header.clone().unwrap();

        let nonce: [u8; NONCE_LEN] = wire[2..2 + NONCE_LEN].try_into().unwrap();
        let length = u16::from_le_bytes([wire[0], wire[1]]) ^ length_mask(&header_key, &nonce);
        let header_len = usize::from(length);
        let sealed = &wire[2 + NONCE_LEN..2 + NONCE_LEN + header_len];
        let plain = aead::xopen(&header_key, &nonce, &a.ad, sealed).unwrap();

        let other_nonce = [7u8; NONCE_LEN];
        let resealed = aead::xseal(&header_key, &other_nonce, &a.ad, &plain).unwrap();
        let mut forged = (length ^ length_mask(&header_key, &other_nonce))
            .to_le_bytes()
            .to_vec();
        forged.extend_from_slice(&other_nonce);
        forged.extend_from_slice(&resealed);
        forged.extend_from_slice(&wire[2 + NONCE_LEN + header_len..]);

        let before = b.to_bytes();
        assert_eq!(b.decrypt(&forged, b"", 0).unwrap_err(), CryptoError::Aead);
        assert_eq!(&*b.to_bytes(), &*before);
        assert_eq!(&b.decrypt(&wire, b"", 0).unwrap()[..], b"x");
    }

    /// Обов'язкова вимога власника. Модель: зловмисник має копію кореня на момент компрометації
    /// і ЗЛАМАНИЙ X25519, тобто знає кожен результат обміну, але не секрети ML-KEM. Він
    /// простежує корінь, доки не настане PQ-крок, який він не може обчислити.
    #[test]
    fn root_recovers_from_state_copy_within_k_steps_against_broken_x25519() {
        for k in [1u32, 2, 4, 8] {
            for offset in 0..(2 * k as usize + 2) {
                let (mut a, mut b, mut rng) = pair(k, b"pcs");
                // Довільний момент компрометації між ланцюгами.
                for step in 0..offset {
                    let (sender, receiver) = if step % 2 == 0 {
                        (&mut a, &mut b)
                    } else {
                        (&mut b, &mut a)
                    };
                    let wire = sender.encrypt(b"x", b"", &mut rng).unwrap();
                    receiver.decrypt(&wire, b"", 0).unwrap();
                }
                let (mut sender, mut receiver) = if offset % 2 == 0 { (a, b) } else { (b, a) };
                // Копія включає сторону, що отримає наступний ciphertext, а отже її секрет ML-KEM.
                let mut attacker_root = sender.root.clone();
                let mut stolen_seed = receiver.my_decapsulation.clone();
                let mut stolen_seed_sender = sender.my_decapsulation.clone();
                assert_eq!(*attacker_root, *receiver.root);

                let mut recovered_after = None;
                for steps in 1..=(k as usize + 3) {
                    let chain = sender.chain;
                    let wire = sender.encrypt(b"x", b"", &mut rng).unwrap();
                    receiver.decrypt(&wire, b"", 0).unwrap();

                    let remote = sender.dh_remote.unwrap();
                    let secret = sender.dh_secret.as_ref().unwrap();
                    let dh = x25519_dh(secret, &remote).unwrap();
                    let input: Key = if carries_ct(chain, k) {
                        let ct = sender.send_ct.as_ref().unwrap();
                        let public = x25519_public(secret);
                        // Секрет ML-KEM відомий лише за викраденим зерном.
                        let seed = stolen_seed.take();
                        let (shared, ek) = match &seed {
                            Some(seed) => (ml_kem_decapsulate(seed, ct), ml_kem_ek_from_seed(seed)),
                            None => (Zeroizing::new([0u8; 32]), [0u8; ML_KEM_EK_LEN]),
                        };
                        let combined = combine(&shared, &dh, ct, &public, &ek, &remote);
                        Zeroizing::new(*combined.as_bytes())
                    } else {
                        dh
                    };
                    attacker_root = kdf_root(&attacker_root, &input).0;

                    if *attacker_root != *sender.root {
                        recovered_after = Some(steps);
                        assert!(carries_ct(chain, k), "розбіжність лише на PQ-кроці");
                        break;
                    }
                    core::mem::swap(&mut sender, &mut receiver);
                    core::mem::swap(&mut stolen_seed, &mut stolen_seed_sender);
                }
                let steps = recovered_after.expect("корінь має відновитися");
                assert!(
                    steps <= k as usize + 1,
                    "K = {k}, зсув {offset}: відновлення за {steps} кроків"
                );
            }
        }
    }

    /// Без PQ-кроку (K більше за кількість кроків) зловмисник зі зламаним X25519 не втрачає
    /// кореня. Перевірка, що попередній тест не проходить випадково.
    #[test]
    fn root_is_not_recovered_before_a_pq_step() {
        let (mut sender, mut receiver, mut rng) = pair(64, b"no pq");
        let mut attacker_root = sender.root.clone();
        for _ in 0..30 {
            let wire = sender.encrypt(b"x", b"", &mut rng).unwrap();
            receiver.decrypt(&wire, b"", 0).unwrap();
            let secret = sender.dh_secret.as_ref().unwrap();
            let dh = x25519_dh(secret, &sender.dh_remote.unwrap()).unwrap();
            attacker_root = kdf_root(&attacker_root, &dh).0;
            assert_eq!(*attacker_root, *sender.root);
            core::mem::swap(&mut sender, &mut receiver);
        }
    }

    /// Між кроком отримання і наступним надсиланням у стані немає приватного ключа X25519:
    /// ні використаного, ні ще не використаного (ADR-0008). Копія стану в цьому вікні не дозволяє
    /// ні перерахувати минулий обмін, ні обчислити наступний ланцюг надсилання.
    #[test]
    fn no_x25519_secret_is_kept_between_receive_and_send() {
        let (mut a, mut b, mut rng) = pair(4, b"erase dh");
        let prekey = ***b.dh_secret.as_ref().unwrap();
        let wire = a.encrypt(b"x", b"", &mut rng).unwrap();
        b.decrypt(&wire, b"", 0).unwrap();
        assert!(b.dh_secret.is_none());
        assert!(!contains(&b.to_bytes(), &prekey));

        for _ in 0..3 {
            let wire = b.encrypt(b"y", b"", &mut rng).unwrap();
            let used = ***b.dh_secret.as_ref().unwrap();
            a.decrypt(&wire, b"", 0).unwrap();
            assert!(a.dh_secret.is_none());
            let wire = a.encrypt(b"z", b"", &mut rng).unwrap();
            b.decrypt(&wire, b"", 0).unwrap();
            assert!(b.dh_secret.is_none());
            assert!(!contains(&b.to_bytes(), &used));

            // Порожній секрет переживає збереження стану, і крок надсилання його створює.
            let state = b.to_bytes();
            let mut restored = Ratchet::from_reader(&mut Reader::new(&state)).unwrap();
            assert!(restored.dh_secret.is_none());
            restored.encrypt(b"w", b"", &mut rng).unwrap();
            assert!(restored.dh_secret.is_some());
        }
    }

    /// Кур'єр не бачить довжини заголовка: поле псевдовипадкове і різне в кожному повідомленні.
    #[test]
    fn header_length_is_masked_for_every_message() {
        for (k, plain_len) in [
            (4u32, HEADER_BASE_LEN + aead::TAG_LEN),
            (1u32, HEADER_BASE_LEN + ML_KEM_EK_LEN + aead::TAG_LEN),
        ] {
            let (mut a, _, mut rng) = pair(k, b"masked length");
            let fields: Vec<[u8; 2]> = (0..32)
                .map(|_| {
                    let wire = a.encrypt(b"x", b"", &mut rng).unwrap();
                    [wire[0], wire[1]]
                })
                .collect();
            let plain = (plain_len as u16).to_le_bytes();
            assert!(fields.iter().all(|field| *field != plain), "K = {k}");
            let mut distinct = fields.clone();
            distinct.sort_unstable();
            distinct.dedup();
            assert!(distinct.len() > 24, "K = {k}: {}", distinct.len());
        }
    }

    /// Підміна маски не проходить: довжина стає іншою, а заголовок не відкривається.
    #[test]
    fn tampered_length_field_is_rejected_without_changes() {
        let (mut a, mut b, mut rng) = pair(4, b"tampered mask");
        converse(&mut a, &mut b, &mut rng, 1);
        let wire = a.encrypt(b"x", b"", &mut rng).unwrap();
        let state = b.to_bytes();
        for position in [0, 1] {
            for bit in 0..8 {
                let mut tampered = wire.clone();
                tampered[position] ^= 1 << bit;
                assert!(b.decrypt(&tampered, b"", 0).is_err());
                assert_eq!(&*b.to_bytes(), &*state);
            }
        }
        assert_eq!(&b.decrypt(&wire, b"", 0).unwrap()[..], b"x");
    }

    /// Межа `max_skip` включна: рівно стільки пропущених проходить, на одне більше ні.
    #[test]
    fn skip_limit_is_inclusive() {
        let (mut a, mut b, mut rng) = pair(4, b"skip boundary");
        converse(&mut a, &mut b, &mut rng, 1);
        let wires: Vec<Vec<u8>> = (0..=1001)
            .map(|_| a.encrypt(b"x", b"", &mut rng).unwrap())
            .collect();

        let mut exact = b.clone();
        assert_eq!(&exact.decrypt(&wires[1000], b"", 0).unwrap()[..], b"x");
        assert_eq!(exact.skipped_count(), 1000);
        assert_eq!(
            b.decrypt(&wires[1001], b"", 0).unwrap_err(),
            CryptoError::TooManySkipped
        );
    }

    /// Прострочений ключ не діє в самому `decrypt`, навіть якщо його ще не прибрано окремо.
    #[test]
    fn decrypt_does_not_use_an_expired_skipped_key() {
        let (mut a, mut b, mut rng) = pair(4, b"expired key");
        converse(&mut a, &mut b, &mut rng, 1);
        let lost = a.encrypt(b"lost", b"", &mut rng).unwrap();
        let read = a.encrypt(b"read", b"", &mut rng).unwrap();
        b.decrypt(&read, b"", 0).unwrap();
        assert_eq!(b.skipped_count(), 1);

        let mut in_time = b.clone();
        let last_moment = SKIPPED_KEY_TTL_SECONDS - 1;
        assert_eq!(
            &in_time.decrypt(&lost, b"", last_moment).unwrap()[..],
            b"lost"
        );

        let state = b.to_bytes();
        assert_eq!(
            b.decrypt(&lost, b"", SKIPPED_KEY_TTL_SECONDS).unwrap_err(),
            CryptoError::Replay
        );
        assert_eq!(&*b.to_bytes(), &*state, "помилка не змінює стану");
    }

    /// Кодування AAD тіла однозначне й містить кожну частину.
    #[test]
    fn body_aad_binds_every_part_unambiguously() {
        let ad = [1u8; AD_LEN];
        let base = body_aad(&ad, b"ab", b"c");
        assert_ne!(
            base,
            body_aad(&ad, b"a", b"bc"),
            "межа між aad і заголовком"
        );
        assert_ne!(base, body_aad(&[2u8; AD_LEN], b"ab", b"c"), "ad");
        assert_ne!(base, body_aad(&ad, b"ax", b"c"), "aad");
        assert_ne!(base, body_aad(&ad, b"ab", b"x"), "заголовок");
    }

    /// Секрет ML-KEM видаляється після використання.
    #[test]
    fn kem_seed_is_erased_after_the_ciphertext_arrives() {
        let (mut a, mut b, mut rng) = pair(1, b"erase");
        let wire = a.encrypt(b"x", b"", &mut rng).unwrap();
        assert!(a.my_decapsulation.is_some());
        b.decrypt(&wire, b"", 0).unwrap();
        let first_seed = a.my_decapsulation.clone().unwrap();
        let wire = b.encrypt(b"y", b"", &mut rng).unwrap();
        a.decrypt(&wire, b"", 0).unwrap();
        assert!(a.my_decapsulation.is_none());
        let state = a.to_bytes();
        assert!(!contains(&state, &first_seed[..]));
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    /// Forward secrecy: серіалізований стан не містить ключів уже прочитаних повідомлень
    /// і попередніх ланцюгів.
    #[test]
    fn state_does_not_contain_old_keys() {
        let (mut a, mut b, mut rng) = pair(4, b"forward secrecy");
        converse(&mut a, &mut b, &mut rng, 2);

        // Два повідомлення одного ланцюга: ключі другого можна обчислити наперед.
        let first = a.encrypt(b"first", b"", &mut rng).unwrap();
        let second = a.encrypt(b"second", b"", &mut rng).unwrap();
        b.decrypt(&first, b"", 0).unwrap();
        let chain_used = b.recv_chain.clone().unwrap();
        let root_before = b.root.clone();
        let (chain_next, message_key) = kdf_chain(&chain_used);

        b.decrypt(&second, b"", 0).unwrap();
        let state = b.to_bytes();
        assert!(
            contains(&state, &chain_next[..]),
            "поточний ланцюг є в стані"
        );
        assert!(!contains(&state, &chain_used[..]), "старий ланцюг видалено");
        assert!(
            !contains(&state, &message_key[..]),
            "ключ прочитаного видалено"
        );

        // Після наступних кроків зникають і поточний ланцюг, і старий корінь.
        assert!(contains(&state, &root_before[..]));
        converse(&mut b, &mut a, &mut rng, 2);
        let state = b.to_bytes();
        assert!(
            !contains(&state, &root_before[..]),
            "старий корінь видалено"
        );
        assert!(!contains(&state, &chain_next[..]), "старий ланцюг видалено");
    }

    /// Ключ пропущеного повідомлення видаляється після використання.
    #[test]
    fn skipped_key_is_erased_after_use() {
        let (mut a, mut b, mut rng) = pair(4, b"skipped");
        let first = a.encrypt(b"1", b"", &mut rng).unwrap();
        let second = a.encrypt(b"2", b"", &mut rng).unwrap();
        b.decrypt(&second, b"", 0).unwrap();
        assert_eq!(b.skipped_count(), 1);
        let message_key = b.skipped[0].message_key.clone();
        assert!(contains(&b.to_bytes(), &message_key[..]));
        b.decrypt(&first, b"", 0).unwrap();
        assert_eq!(b.skipped_count(), 0);
        assert!(!contains(&b.to_bytes(), &message_key[..]));
    }

    #[test]
    fn missing_scheduled_ciphertext_is_an_error_not_a_downgrade() {
        // Заголовок дійсний і автентифікований, але без обов'язкового ct на PQ-кроці.
        let (mut a, mut b, mut rng) = pair(1, b"downgrade");
        let wire = a.encrypt(b"x", b"", &mut rng).unwrap();
        b.decrypt(&wire, b"", 0).unwrap();

        let mut sender = b.clone();
        sender.step_send(&mut rng).unwrap();
        assert!(sender.send_ct.is_some());
        sender.send_ct = None;
        let forged = sender.encrypt(b"no pq", b"", &mut rng).unwrap();
        let before = a.to_bytes();
        assert_eq!(
            a.decrypt(&forged, b"", 0).unwrap_err(),
            CryptoError::InvalidEncoding
        );
        assert_eq!(&*a.to_bytes(), &*before);
    }

    #[test]
    fn state_round_trip_preserves_behaviour() {
        let (mut a, mut b, mut rng) = pair(2, b"state");
        converse(&mut a, &mut b, &mut rng, 3);
        let bytes = a.to_bytes();
        let mut reader = Reader::new(&bytes);
        let mut restored = Ratchet::from_reader(&mut reader).unwrap();
        reader.finish().unwrap();
        assert_eq!(&*restored.to_bytes(), &*bytes);
        converse(&mut restored, &mut b, &mut rng, 3);
    }

    #[test]
    fn truncated_or_invalid_state_is_rejected() {
        let (a, _, _) = pair(4, b"bad state");
        let bytes = a.to_bytes();
        for length in [0, 1, 10, bytes.len() / 2, bytes.len() - 1] {
            let mut reader = Reader::new(&bytes[..length]);
            assert!(
                Ratchet::from_reader(&mut reader).is_err(),
                "довжина {length}"
            );
        }
        let mut bad = bytes.to_vec();
        bad[1..5].copy_from_slice(&0u32.to_le_bytes());
        assert!(
            Ratchet::from_reader(&mut Reader::new(&bad)).is_err(),
            "K = 0"
        );
        bad[1..5].copy_from_slice(&(MAX_KEM_EVERY_K + 1).to_le_bytes());
        assert!(
            Ratchet::from_reader(&mut Reader::new(&bad)).is_err(),
            "K завеликий"
        );
    }

    #[test]
    fn debug_does_not_reveal_secrets() {
        let (a, _, _) = pair(4, b"debug");
        assert_eq!(format!("{a:?}"), "Ratchet([REDACTED])");
    }
}
