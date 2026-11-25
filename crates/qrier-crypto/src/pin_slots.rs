//! Файл PIN-слотів версії 3: два рівноправні профілі й запис стирання без видимої різниці між записами
//! (ADR-0098).
//!
//! Файл має сталий розмір незалежно від кількості PIN. Усі 8 записів мають однаковий формат, а
//! незайняті записи є випадковими байтами. Кожна спроба виконує рівно одне обчислення Argon2id і
//! рівно 8 спроб AEAD, а результат вибирається через `subtle` (ADR-0012):
//!
//! ```text
//! master := Argon2id(PIN, salt, secret = pepper, m, t, p)
//! key_i  := HKDF-SHA-256(0, master, "qrier 2026-11-25 pin-slot v1" ‖ i)
//! slot_i := nonce (24) ‖ XChaCha20-Poly1305(key_i, nonce, header ‖ i, record)
//! record(Profile) := 1 (1) ‖ peer_at (1) ‖ nuke_at (1) ‖ claim (16) ‖ нулі (13) ‖ profile_key (32)
//! record(Nuke)    := 2 (1) ‖ нулі (31) ‖ випадкові (32)
//! ```
//!
//! **Профілі рівноправні.** Обидва профільні записи мають вид [`SlotKind::Profile`] і ті самі поля:
//! - `peer_at` — позиція запису іншого профілю, `nuke_at` — позиція запису стирання. Три позиції
//!   обираються випадково під час [`SlotFile::create`], записуються в обидва профільні записи й більше
//!   не змінюються;
//! - `claim` — 16 байтів імені файлу профілю, який цей профіль має забрати, якщо файлу за його ключем
//!   ще немає: так перервану заміну доробляє перше відкриття (ADR-0096, Ф2). У профілю, створеного разом
//!   із файлом, — випадкові байти.
//!
//! [`SlotFile::replace_peer`] із будь-якого профілю пише новий запис на позицію іншого,
//! [`SlotFile::set_nuke`] — запис стирання. Решта файлу копіюється байт-у-байт.
//!
//! **Файл іншої версії** (зокрема версій 1 і 2, до заміни криптографії 2026-11-25) розбирається, і розблокування виконує ту саму роботу, але
//! завжди відповідає [`CryptoError::WrongPin`]: стара тека даних нічого не розповідає (рішення власника
//! 2026-11-19).
//!
//! **Крейт не виконує дій.** Він повертає [`SlotKind`], а стирання для `Nuke` виконує викликач.
//! Мінімальну довжину PIN перевіряє `qrier-core`. Обмеження схеми описано в
//! `docs/protocol/crypto.md`.
//!
//! # Приклад
//!
//! ```
//! use qrier_crypto::pin_slots::{MIN_MEM_KIB, SlotFile, SlotKind, SlotParams};
//! use rand_core::UnwrapErr;
//!
//! let mut rng = UnwrapErr(getrandom::SysRng);
//! let pepper = [7u8; 32]; // із keystore
//! // Найменші допустимі параметри, щоб приклад був швидким. Типові значення дає `default()`.
//! let params = SlotParams { mem_kib: MIN_MEM_KIB, iterations: 1, parallelism: 1 };
//!
//! let (mut file, first) = SlotFile::create(b"123456", &pepper, params, &mut rng)?;
//! let claim = [5u8; 16]; // ім'я файлу, який заміна забирає під другий профіль
//! let key = file.replace_peer(&first, b"654321", &pepper, &claim, &mut rng)?;
//!
//! let file = SlotFile::from_bytes(&file.to_bytes())?;
//! let second = file.unlock(b"654321", &pepper)?;
//! assert_eq!(second.kind(), SlotKind::Profile);
//! assert_eq!(second.profile_key().as_bytes(), key.as_bytes());
//! assert_eq!(second.claim(), &claim);
//! // Другий профіль так само може замінити перший.
//! # let mut file = file;
//! file.replace_peer(&second, b"111111", &pepper, &[6u8; 16], &mut rng)?;
//! assert!(file.unlock(b"123456", &pepper).is_err());
//! assert_eq!(file.unlock(b"111111", &pepper)?.kind(), SlotKind::Profile);
//! # Ok::<(), qrier_crypto::CryptoError>(())
//! ```
//!
//! Pepper обов'язковий, а передати його як `Option` неможливо:
//!
//! ```compile_fail
//! # use qrier_crypto::pin_slots::SlotFile;
//! # fn f(file: &SlotFile) {
//! let _ = file.unlock(b"123456", None);
//! # }
//! ```
//!
//! Ключ профілю і результат розблокування не можна скопіювати:
//!
//! ```compile_fail
//! # use qrier_crypto::pin_slots::ProfileKey;
//! # fn f(key: &ProfileKey) {
//! let _: ProfileKey = key.clone();
//! # }
//! ```
//!
//! ```compile_fail
//! # use qrier_crypto::pin_slots::Unlocked;
//! # fn f(session: &Unlocked) {
//! let _: Unlocked = session.clone();
//! # }
//! ```

use core::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::CryptoRng;
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::aead;
use crate::kdf::{CONTEXT_PIN_SLOT, hkdf};
use crate::ratchet::Reader;

const VERSION: u8 = 3;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const SALT_LEN: usize = 32;
const HEADER_LEN: usize = 1 + 4 + 4 + 1 + SALT_LEN;
const RECORD_LEN: usize = 64;
const SEALED_LEN: usize = RECORD_LEN + aead::TAG_LEN;
const KIND_OFFSET: usize = 0;
/// Запис `Profile`: індекс запису іншого профілю.
const PEER_AT_OFFSET: usize = 1;
/// Запис `Profile`: індекс запису стирання.
const NUKE_AT_OFFSET: usize = 2;
/// Запис `Profile`: ім'я файлу, який профіль має забрати.
const CLAIM_OFFSET: usize = 3;
const KEY_OFFSET: usize = RECORD_LEN - KEY_LEN;

/// Кількість записів у файлі.
pub const SLOT_COUNT: usize = 8;
/// Довжина `claim` у профільному записі: 16 байтів імені файлу профілю.
pub const CLAIM_LEN: usize = 16;
/// Довжина одного запису: `nonce ‖ ciphertext ‖ tag`.
pub const SLOT_LEN: usize = NONCE_LEN + SEALED_LEN;

/// Найменша пам'ять Argon2id у файлі, КіБ. У тестах і фаззингу межа нижча заради швидкості.
pub const MIN_MEM_KIB: u32 = if cfg!(any(test, fuzzing)) {
    8
} else {
    16 * 1024
};
/// Найбільша пам'ять Argon2id у файлі, КіБ: підроблений файл не може запросити більше. Під час
/// фаззингу межа нижча, щоб одна спроба не забирала весь час.
pub const MAX_MEM_KIB: u32 = if cfg!(fuzzing) { 64 } else { 256 * 1024 };
/// Найбільша кількість проходів Argon2id у файлі. Під час фаззингу межа нижча.
pub const MAX_ITERATIONS: u32 = if cfg!(fuzzing) { 2 } else { 8 };
/// Найбільша кількість ліній Argon2id у файлі.
pub const MAX_PARALLELISM: u8 = 4;

type Key = Zeroizing<[u8; KEY_LEN]>;
type Record = Zeroizing<[u8; RECORD_LEN]>;

#[cfg(test)]
thread_local! {
    static AEAD_ATTEMPTS: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
    static ARGON2_CALLS: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
}

/// Параметри Argon2id, що зберігаються у файлі.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotParams {
    /// Пам'ять у КіБ, від [`MIN_MEM_KIB`] до [`MAX_MEM_KIB`].
    pub mem_kib: u32,
    /// Кількість проходів, від 1 до [`MAX_ITERATIONS`].
    pub iterations: u32,
    /// Кількість ліній, від 1 до [`MAX_PARALLELISM`].
    pub parallelism: u8,
}

impl Default for SlotParams {
    /// `t = 3`, `m = 64 МіБ`, `p = 1` (ADR-0013). Час на телефоні ще має бути виміряний.
    fn default() -> Self {
        Self {
            mem_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
        }
    }
}

impl SlotParams {
    /// Перевіряє межі без жодного обчислення.
    fn validate(self) -> Result<Params, CryptoError> {
        if !(MIN_MEM_KIB..=MAX_MEM_KIB).contains(&self.mem_kib)
            || !(1..=MAX_ITERATIONS).contains(&self.iterations)
            || !(1..=MAX_PARALLELISM).contains(&self.parallelism)
        {
            return Err(CryptoError::InvalidEncoding);
        }
        Params::new(
            self.mem_kib,
            self.iterations,
            u32::from(self.parallelism),
            Some(KEY_LEN),
        )
        .map_err(|_| CryptoError::InvalidEncoding)
    }
}

/// Вид запису. Значення видно лише після успішного розшифрування.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    /// Профіль. Обидва профілі мають цей вид: котрий справжній, знає лише людина.
    Profile,
    /// Сигнал викликачу стерти дані.
    Nuke,
}

impl SlotKind {
    const fn as_byte(self) -> u8 {
        match self {
            Self::Profile => 1,
            Self::Nuke => 2,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Profile),
            2 => Some(Self::Nuke),
            _ => None,
        }
    }
}

/// Ключ бази профілю. Очищається при знищенні.
pub struct ProfileKey(Key);

impl ProfileKey {
    /// Довжина ключа.
    pub const LEN: usize = KEY_LEN;

    /// Байти ключа.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Debug for ProfileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProfileKey([REDACTED])")
    }
}

/// Результат розблокування. Містить секрети і очищається при знищенні.
pub struct Unlocked {
    kind: SlotKind,
    slot: u8,
    profile_key: ProfileKey,
    slot_key: Key,
    claim: [u8; CLAIM_LEN],
}

impl Unlocked {
    /// Вид відкритого запису. Дії, зокрема стирання для `Nuke`, виконує викликач.
    #[must_use]
    pub const fn kind(&self) -> SlotKind {
        self.kind
    }

    /// Індекс відкритого запису.
    #[must_use]
    pub const fn slot(&self) -> u8 {
        self.slot
    }

    /// Ключ бази відкритого профілю.
    #[must_use]
    pub const fn profile_key(&self) -> &ProfileKey {
        &self.profile_key
    }

    /// Ім'я файлу профілю, який цей профіль має забрати, якщо файлу за його ключем немає (ADR-0098). Для
    /// `Nuke` — нулі.
    #[must_use]
    pub const fn claim(&self) -> &[u8; CLAIM_LEN] {
        &self.claim
    }
}

impl fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unlocked").finish_non_exhaustive()
    }
}

/// `HKDF(0, master, «pin-slot» ‖ i)`.
fn slot_key(master: &[u8; KEY_LEN], index: u8) -> Key {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf(
        &[0u8; 32],
        &[master],
        &[CONTEXT_PIN_SLOT.as_bytes(), &[index]],
        &mut key[..],
    );
    key
}

/// Профільний запис.
fn profile_record(
    peer_at: u8,
    nuke_at: u8,
    claim: &[u8; CLAIM_LEN],
    profile_key: &[u8; KEY_LEN],
) -> Record {
    let mut record = Zeroizing::new([0u8; RECORD_LEN]);
    record[KIND_OFFSET] = SlotKind::Profile.as_byte();
    record[PEER_AT_OFFSET] = peer_at;
    record[NUKE_AT_OFFSET] = nuke_at;
    record[CLAIM_OFFSET..CLAIM_OFFSET + CLAIM_LEN].copy_from_slice(claim);
    record[KEY_OFFSET..].copy_from_slice(profile_key);
    record
}

/// Позиції профільного запису: інший профіль і стирання. Позиції поза файлом або збіг із власною
/// означають пошкоджений запис.
fn positions(record: &[u8; RECORD_LEN], own: u8) -> Result<(u8, u8), CryptoError> {
    let (peer_at, nuke_at) = (record[PEER_AT_OFFSET], record[NUKE_AT_OFFSET]);
    let valid = |index: u8| usize::from(index) < SLOT_COUNT && index != own;
    if valid(peer_at) && valid(nuke_at) && peer_at != nuke_at {
        Ok((peer_at, nuke_at))
    } else {
        Err(CryptoError::InvalidEncoding)
    }
}

/// Випадковий незайнятий індекс без зміщення: 3 біти з відхиленням зайнятих значень. Маска завжди має
/// вільний біт: викликач займає щонайбільше три позиції з восьми.
fn random_free_index<R: CryptoRng + ?Sized>(mask: u8, rng: &mut R) -> u8 {
    debug_assert!(mask.count_ones() < 3);
    loop {
        let mut byte = [0u8; 1];
        rng.fill_bytes(&mut byte);
        let index = byte[0] & 0b111;
        if mask & (1 << index) == 0 {
            return index;
        }
    }
}

/// Файл PIN-слотів. Не містить відкритих секретів.
pub struct SlotFile {
    version: u8,
    params: SlotParams,
    salt: [u8; SALT_LEN],
    slots: [[u8; SLOT_LEN]; SLOT_COUNT],
}

/// Результат перебору записів. Значення без успіху є нулями.
struct Attempt {
    found: Choice,
    index: u8,
    record: Record,
    key: Key,
}

impl SlotFile {
    /// Розмір файлу незалежно від кількості PIN.
    pub const LEN: usize = HEADER_LEN + SLOT_COUNT * SLOT_LEN;

    /// Створює файл із профільним записом на випадковій позиції. Позиції запису другого профілю й запису
    /// стирання обираються тут само, різні й випадкові, і записуються в профільний запис; самі записи
    /// там — випадкові байти, як і решта файлу.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за параметрів поза межами або нестачі пам'яті.
    pub fn create<R: CryptoRng + ?Sized>(
        pin: &[u8],
        pepper: &[u8; 32],
        params: SlotParams,
        rng: &mut R,
    ) -> Result<(Self, Unlocked), CryptoError> {
        params.validate()?;
        let mut salt = [0u8; SALT_LEN];
        rng.fill_bytes(&mut salt);
        let mut slots = [[0u8; SLOT_LEN]; SLOT_COUNT];
        for slot in &mut slots {
            rng.fill_bytes(slot);
        }
        let mut file = Self {
            version: VERSION,
            params,
            salt,
            slots,
        };

        let master = file.derive_master(pin, pepper)?;
        let index = random_free_index(0, rng);
        let peer_at = random_free_index(1 << index, rng);
        let nuke_at = random_free_index((1 << index) | (1 << peer_at), rng);
        let mut claim = [0u8; CLAIM_LEN];
        rng.fill_bytes(&mut claim);
        let mut profile_key = Zeroizing::new([0u8; KEY_LEN]);
        rng.fill_bytes(&mut profile_key[..]);
        let key = slot_key(&master, index);
        let record = profile_record(peer_at, nuke_at, &claim, &profile_key);
        file.slots[usize::from(index)] = file.seal_slot(&key, index, &record, rng)?;
        Ok((
            file,
            Unlocked {
                kind: SlotKind::Profile,
                slot: index,
                profile_key: ProfileKey(profile_key),
                slot_key: key,
                claim,
            },
        ))
    }

    /// Розбирає файл. Параметри Argon2id поза межами відхиляються тут, до будь-якого обчислення. Файл
    /// іншої версії розбирається, але жоден PIN його не відкриває (див. модуль).
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильної довжини або параметрів.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        let mut reader = Reader::new(bytes);
        let version = reader.u8()?;
        let params = SlotParams {
            mem_kib: reader.u32()?,
            iterations: reader.u32()?,
            parallelism: reader.u8()?,
        };
        params.validate()?;
        let salt = reader.array::<SALT_LEN>()?;
        let mut slots = [[0u8; SLOT_LEN]; SLOT_COUNT];
        for slot in &mut slots {
            *slot = reader.array::<SLOT_LEN>()?;
        }
        reader.finish()?;
        Ok(Self {
            version,
            params,
            salt,
            slots,
        })
    }

    /// Байти файлу.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..HEADER_LEN].copy_from_slice(&self.header());
        for (index, slot) in self.slots.iter().enumerate() {
            let start = HEADER_LEN + index * SLOT_LEN;
            out[start..start + SLOT_LEN].copy_from_slice(slot);
        }
        out
    }

    /// Параметри Argon2id цього файлу.
    #[must_use]
    pub const fn params(&self) -> SlotParams {
        self.params
    }

    /// Розблоковує файл: одне обчислення Argon2id і завжди 8 спроб AEAD, зокрема для файлу іншої
    /// версії.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::WrongPin`], якщо PIN або pepper не підходить жодному запису або файл іншої
    /// версії; [`CryptoError::InvalidEncoding`] за нестачі пам'яті або пошкодженого відкритого запису.
    pub fn unlock(&self, pin: &[u8], pepper: &[u8; 32]) -> Result<Unlocked, CryptoError> {
        let master = self.derive_master(pin, pepper)?;
        let attempt = self.try_all_slots(&master);
        // Файл іншої версії: та сама робота, і відмова. Контекст KDF і заголовок у AAD іншої версії не
        // дали б відкрити запис і так; перевірка робить це явним.
        if !bool::from(attempt.found) || self.version != VERSION {
            return Err(CryptoError::WrongPin);
        }
        let kind =
            SlotKind::from_byte(attempt.record[KIND_OFFSET]).ok_or(CryptoError::InvalidEncoding)?;
        let mut claim = [0u8; CLAIM_LEN];
        if kind == SlotKind::Profile {
            positions(&attempt.record, attempt.index)?;
            claim.copy_from_slice(&attempt.record[CLAIM_OFFSET..CLAIM_OFFSET + CLAIM_LEN]);
        }
        let mut profile_key = Zeroizing::new([0u8; KEY_LEN]);
        profile_key.copy_from_slice(&attempt.record[KEY_OFFSET..]);
        Ok(Unlocked {
            kind,
            slot: attempt.index,
            profile_key: ProfileKey(profile_key),
            slot_key: attempt.key,
            claim,
        })
    }

    /// Замінює інший профіль: новий профільний запис із новим ключем на позиції `peer_at` власного
    /// запису сесії. Однаково з будь-якого профілю; власний запис і решта файлу не змінюються. Старий PIN
    /// іншого профілю після цього нічого не відкриває. У разі помилки файл не змінюється.
    ///
    /// Новий запис знає позиції так само, як власний: `peer_at` у ньому — позиція сесії, `nuke_at` — та
    /// сама. `claim` — ім'я файлу, який новий профіль має забрати (файл іншого профілю).
    ///
    /// # Помилки
    ///
    /// [`CryptoError::SlotDenied`] для сесії не `Profile`, застарілої або з іншого файлу;
    /// [`CryptoError::PinInUse`], якщо новий PIN уже відкриває власний запис сесії або запис стирання.
    /// PIN, що відкриває саме запис, який замінюється, дозволено (рішення власника 2026-11-19).
    pub fn replace_peer<R: CryptoRng + ?Sized>(
        &mut self,
        session: &Unlocked,
        pin: &[u8],
        pepper: &[u8; 32],
        claim: &[u8; CLAIM_LEN],
        rng: &mut R,
    ) -> Result<ProfileKey, CryptoError> {
        let (peer_at, nuke_at) = self.own_positions(session)?;
        let master = self.free_master(pin, pepper, peer_at)?;
        let mut profile_key = Zeroizing::new([0u8; KEY_LEN]);
        rng.fill_bytes(&mut profile_key[..]);
        let record = profile_record(session.slot, nuke_at, claim, &profile_key);
        let sealed = self.seal_slot(&slot_key(&master, peer_at), peer_at, &record, rng)?;
        self.slots[usize::from(peer_at)] = sealed;
        Ok(ProfileKey(profile_key))
    }

    /// Записує PIN стирання на позицію `nuke_at` власного запису сесії. Однаково з будь-якого профілю;
    /// решта файлу не змінюється. Старий PIN стирання після цього нічого не відкриває. У разі помилки файл
    /// не змінюється.
    ///
    /// # Помилки
    ///
    /// Як [`Self::replace_peer`]: новий PIN не може відкривати жоден профільний запис.
    pub fn set_nuke<R: CryptoRng + ?Sized>(
        &mut self,
        session: &Unlocked,
        pin: &[u8],
        pepper: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), CryptoError> {
        let (_, nuke_at) = self.own_positions(session)?;
        let master = self.free_master(pin, pepper, nuke_at)?;
        let mut record = Zeroizing::new([0u8; RECORD_LEN]);
        record[KIND_OFFSET] = SlotKind::Nuke.as_byte();
        rng.fill_bytes(&mut record[KEY_OFFSET..]);
        let sealed = self.seal_slot(&slot_key(&master, nuke_at), nuke_at, &record, rng)?;
        self.slots[usize::from(nuke_at)] = sealed;
        Ok(())
    }

    /// Змінює PIN запису цієї сесії. Переписує лише власний запис, зберігаючи його вміст; решта
    /// файлу, зокрема сіль, лишається байт-у-байт незмінною. У разі помилки файл не змінюється.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::SlotDenied`] для застарілої сесії або сесії з іншого файлу;
    /// [`CryptoError::PinInUse`], якщо новий PIN уже відкриває запис, зокрема цей самий.
    pub fn change_pin<R: CryptoRng + ?Sized>(
        &mut self,
        session: &mut Unlocked,
        new_pin: &[u8],
        pepper: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), CryptoError> {
        let own = self.open_own(session)?;
        let master = self.derive_master(new_pin, pepper)?;
        if bool::from(self.try_all_slots(&master).found) {
            return Err(CryptoError::PinInUse);
        }
        let key = slot_key(&master, session.slot);
        self.slots[usize::from(session.slot)] = self.seal_slot(&key, session.slot, &own, rng)?;
        session.slot_key = key;
        Ok(())
    }

    /// Позиції з власного запису сесії `Profile`. Джерело істини — запис у файлі, а не копія в сесії. Вид
    /// запису сесія взяла з того самого запису, а змінити його не може жодна операція, тож вид у файлі не
    /// перевіряється вдруге. Перевірка версії дублює AAD (заголовок іншої версії не відкриє запис), але робить
    /// заборону змінювати файл іншої версії явною.
    fn own_positions(&self, session: &Unlocked) -> Result<(u8, u8), CryptoError> {
        if session.kind != SlotKind::Profile || self.version != VERSION {
            return Err(CryptoError::SlotDenied);
        }
        let own = self.open_own(session)?;
        positions(&own, session.slot).map_err(|_| CryptoError::SlotDenied)
    }

    /// Ключ Argon2id нового PIN, якщо той не відкриває жоден запис, крім `replaced`. Порівняння індексу
    /// нічого не розкриває: позиції сесії відомі.
    fn free_master(&self, pin: &[u8], pepper: &[u8; 32], replaced: u8) -> Result<Key, CryptoError> {
        let master = self.derive_master(pin, pepper)?;
        let taken = self.try_all_slots(&master);
        if bool::from(taken.found) && taken.index != replaced {
            return Err(CryptoError::PinInUse);
        }
        Ok(master)
    }

    fn header(&self) -> [u8; HEADER_LEN] {
        let mut header = [0u8; HEADER_LEN];
        header[0] = self.version;
        header[1..5].copy_from_slice(&self.params.mem_kib.to_le_bytes());
        header[5..9].copy_from_slice(&self.params.iterations.to_le_bytes());
        header[9] = self.params.parallelism;
        header[10..].copy_from_slice(&self.salt);
        header
    }

    /// Запис прив'язаний до заголовка й індексу: записи не можна переставити, а параметри непомітно
    /// занизити.
    fn slot_aad(&self, index: u8) -> [u8; HEADER_LEN + 1] {
        let mut aad = [0u8; HEADER_LEN + 1];
        aad[..HEADER_LEN].copy_from_slice(&self.header());
        aad[HEADER_LEN] = index;
        aad
    }

    fn derive_master(&self, pin: &[u8], pepper: &[u8; 32]) -> Result<Key, CryptoError> {
        #[cfg(test)]
        ARGON2_CALLS.with(|calls| calls.set(calls.get() + 1));
        let params = self.params.validate()?;
        let argon2 = Argon2::new_with_secret(pepper, Algorithm::Argon2id, Version::V0x13, params)
            .map_err(|_| CryptoError::InvalidEncoding)?;
        let mut master = Zeroizing::new([0u8; KEY_LEN]);
        argon2
            .hash_password_into(pin, &self.salt, &mut master[..])
            .map_err(|_| CryptoError::InvalidEncoding)?;
        Ok(master)
    }

    fn seal_slot<R: CryptoRng + ?Sized>(
        &self,
        key: &[u8; KEY_LEN],
        index: u8,
        record: &[u8; RECORD_LEN],
        rng: &mut R,
    ) -> Result<[u8; SLOT_LEN], CryptoError> {
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        let sealed = aead::xseal(key, &nonce, &self.slot_aad(index), record)?;
        let mut slot = [0u8; SLOT_LEN];
        slot[..NONCE_LEN].copy_from_slice(&nonce);
        slot[NONCE_LEN..].copy_from_slice(&sealed);
        Ok(slot)
    }

    fn open_slot(&self, key: &[u8; KEY_LEN], index: u8) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let slot = &self.slots[usize::from(index)];
        let (nonce, sealed) = slot.split_at(NONCE_LEN);
        let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| CryptoError::Aead)?;
        #[cfg(test)]
        AEAD_ATTEMPTS.with(|attempts| attempts.set(attempts.get() + 1));
        aead::xopen(key, nonce, &self.slot_aad(index), sealed)
    }

    /// Перебирає всі записи без дострокового виходу, щоб час не видавав індекс; результат
    /// вибирається через `subtle`.
    fn try_all_slots(&self, master: &[u8; KEY_LEN]) -> Attempt {
        let mut attempt = Attempt {
            found: Choice::from(0),
            index: 0,
            record: Zeroizing::new([0u8; RECORD_LEN]),
            key: Zeroizing::new([0u8; KEY_LEN]),
        };
        for index in 0..SLOT_COUNT as u8 {
            let key = slot_key(master, index);
            let mut candidate = Zeroizing::new([0u8; RECORD_LEN]);
            let opened = match self.open_slot(&key, index) {
                Ok(record) if record.len() == RECORD_LEN => {
                    candidate.copy_from_slice(&record);
                    Choice::from(1)
                }
                _ => Choice::from(0),
            };
            for (target, source) in attempt.record.iter_mut().zip(candidate.iter()) {
                target.conditional_assign(source, opened);
            }
            for (target, source) in attempt.key.iter_mut().zip(key.iter()) {
                target.conditional_assign(source, opened);
            }
            attempt.index.conditional_assign(&index, opened);
            attempt.found |= opened;
        }
        attempt
    }

    /// Власний запис сесії. Його вміст, а не копія в сесії, є джерелом істини.
    fn open_own(&self, session: &Unlocked) -> Result<Record, CryptoError> {
        let opened = self
            .open_slot(&session.slot_key, session.slot)
            .map_err(|_| CryptoError::SlotDenied)?;
        let mut record = Zeroizing::new([0u8; RECORD_LEN]);
        if opened.len() != RECORD_LEN {
            return Err(CryptoError::SlotDenied);
        }
        record.copy_from_slice(&opened);
        Ok(record)
    }
}

impl fmt::Debug for SlotFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotFile")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;

    const PEPPER: [u8; 32] = [0x5a; 32];
    const PIN: &[u8] = b"123456";
    const FAST: SlotParams = SlotParams {
        mem_kib: 8,
        iterations: 1,
        parallelism: 1,
    };
    const CLAIM: [u8; CLAIM_LEN] = [0x5a; CLAIM_LEN];

    fn create(label: &[u8]) -> (SlotFile, Unlocked, TestRng) {
        let mut rng = TestRng::new(label);
        let (file, session) = SlotFile::create(PIN, &PEPPER, FAST, &mut rng).unwrap();
        (file, session, rng)
    }

    /// Файл із двома профілями: X створено разом із файлом, Y — заміною з X.
    fn twins(label: &[u8]) -> (SlotFile, Unlocked, Unlocked, TestRng) {
        let (mut file, x, mut rng) = create(label);
        file.replace_peer(&x, b"second", &PEPPER, &CLAIM, &mut rng)
            .unwrap();
        let y = file.unlock(b"second", &PEPPER).unwrap();
        (file, x, y, rng)
    }

    fn counted<T>(action: impl FnOnce() -> T) -> (T, u32, u32) {
        AEAD_ATTEMPTS.with(|attempts| attempts.set(0));
        ARGON2_CALLS.with(|calls| calls.set(0));
        let result = action();
        (
            result,
            AEAD_ATTEMPTS.with(core::cell::Cell::get),
            ARGON2_CALLS.with(core::cell::Cell::get),
        )
    }

    fn record_of(file: &SlotFile, session: &Unlocked) -> Record {
        file.open_own(session).unwrap()
    }

    fn changed_records(before: &[u8; SlotFile::LEN], after: &[u8; SlotFile::LEN]) -> Vec<usize> {
        assert_eq!(
            before[..HEADER_LEN],
            after[..HEADER_LEN],
            "заголовок змінено"
        );
        (0..SLOT_COUNT)
            .filter(|index| {
                let start = HEADER_LEN + index * SLOT_LEN;
                before[start..start + SLOT_LEN] != after[start..start + SLOT_LEN]
            })
            .collect()
    }

    #[test]
    fn profile_pin_opens_the_profile() {
        let (file, session, _) = create(b"profile");
        assert_eq!(session.kind(), SlotKind::Profile);
        let file = SlotFile::from_bytes(&file.to_bytes()).unwrap();
        let opened = file.unlock(PIN, &PEPPER).unwrap();
        assert_eq!(opened.kind(), SlotKind::Profile);
        assert_eq!(opened.slot(), session.slot());
        assert_eq!(
            opened.profile_key().as_bytes(),
            session.profile_key().as_bytes()
        );
        assert_eq!(opened.claim(), session.claim());
        assert_eq!(file.params(), FAST);
    }

    #[test]
    fn wrong_pin_and_wrong_pepper_are_the_same_error() {
        let (file, _, _) = create(b"wrong");
        assert_eq!(
            file.unlock(b"000000", &PEPPER).unwrap_err(),
            CryptoError::WrongPin
        );
        let mut other = PEPPER;
        other[31] ^= 1;
        assert_eq!(file.unlock(PIN, &other).unwrap_err(), CryptoError::WrongPin);
    }

    /// Обов'язкова вимога: завжди 8 спроб AEAD і одне обчислення Argon2 за будь-якої позиції
    /// справжнього запису і за неправильного PIN.
    #[test]
    fn every_unlock_makes_eight_attempts_and_one_argon2_call() {
        let mut positions = [false; SLOT_COUNT];
        for seed in 0u32..200 {
            let (file, session, _) = create(&seed.to_le_bytes());
            positions[usize::from(session.slot())] = true;

            let (result, attempts, calls) = counted(|| file.unlock(PIN, &PEPPER));
            assert!(result.is_ok());
            assert_eq!((attempts, calls), (8, 1), "позиція {}", session.slot());

            if seed < 8 {
                let (result, attempts, calls) = counted(|| file.unlock(b"wrong", &PEPPER));
                assert_eq!(result.unwrap_err(), CryptoError::WrongPin);
                assert_eq!((attempts, calls), (8, 1));
            }
        }
        assert_eq!(positions, [true; SLOT_COUNT], "усі позиції перевірено");
    }

    /// Файл іншої версії (зокрема версії 1) розбирається, робить ту саму роботу й відповідає як на
    /// неправильний PIN навіть справжнім PIN; змінити його не можна (рішення власника 2026-11-19).
    #[test]
    fn a_file_of_another_version_does_the_same_work_and_opens_with_no_pin() {
        let (file, x, _) = create(b"other version");
        for version in [0u8, 1, 2, 4, u8::MAX] {
            let mut bytes = file.to_bytes();
            bytes[0] = version;
            let parsed = SlotFile::from_bytes(&bytes).unwrap();
            assert_eq!(parsed.to_bytes(), bytes, "версія {version}");
            for pin in [PIN, b"wrong pin".as_slice()] {
                let (result, attempts, calls) = counted(|| parsed.unlock(pin, &PEPPER));
                assert_eq!(
                    result.unwrap_err(),
                    CryptoError::WrongPin,
                    "версія {version}"
                );
                assert_eq!((attempts, calls), (8, 1), "версія {version}");
            }
            let mut parsed = parsed;
            let mut rng = TestRng::new(b"other version rng");
            assert_eq!(
                parsed
                    .replace_peer(&x, b"second", &PEPPER, &CLAIM, &mut rng)
                    .unwrap_err(),
                CryptoError::SlotDenied
            );
            assert_eq!(
                parsed.set_nuke(&x, b"nuke", &PEPPER, &mut rng).unwrap_err(),
                CryptoError::SlotDenied
            );
            assert_eq!(parsed.to_bytes(), bytes);
        }
    }

    /// Обов'язкова вимога: файл з одним і з трьома записами має той самий розмір, а незайняті записи є
    /// випадковими байтами, зовні не відмінними від справжніх.
    #[test]
    fn files_with_one_and_three_records_look_the_same() {
        let (one, _, _) = create(b"one record");
        let (mut three, x, _, mut rng) = twins(b"three records");
        three.set_nuke(&x, b"nuke", &PEPPER, &mut rng).unwrap();
        assert_eq!(SlotFile::LEN, 874);
        assert_eq!(one.to_bytes().len(), three.to_bytes().len());

        for file in [&one, &three] {
            let bytes = file.to_bytes();
            let body = &bytes[HEADER_LEN..];
            // Жоден байт не вирізняється частотою: для 832 рівномірних байтів середнє 3,25.
            let mut counts = [0u32; 256];
            for byte in body {
                counts[usize::from(*byte)] += 1;
            }
            assert!(counts.iter().all(|&count| count < 16), "{counts:?}");
            // Записи не мають нульових областей і спільних байтів на тих самих зміщеннях.
            for slot in &file.slots {
                assert!(slot.windows(8).all(|window| window != [0u8; 8]));
                let distinct = (0u8..=255).filter(|value| slot.contains(value)).count();
                assert!(distinct > 60, "{distinct}");
            }
            for offset in 0..SLOT_LEN {
                let first = file.slots[0][offset];
                assert!(file.slots.iter().any(|slot| slot[offset] != first));
            }
        }
    }

    /// Три позиції різні, випадкові (кожна буває всюди) і не змінюються жодною дією з жодного профілю.
    #[test]
    fn positions_are_three_distinct_random_and_fixed() {
        let mut seen = [[false; SLOT_COUNT]; 3];
        for seed in 0u32..200 {
            let (mut file, x, mut rng) = create(&seed.to_le_bytes());
            let (peer_at, nuke_at) = positions(&record_of(&file, &x), x.slot()).unwrap();
            for (which, index) in [x.slot(), peer_at, nuke_at].into_iter().enumerate() {
                seen[which][usize::from(index)] = true;
            }
            if seed >= 8 {
                continue;
            }
            file.replace_peer(&x, b"second", &PEPPER, &CLAIM, &mut rng)
                .unwrap();
            let y = file.unlock(b"second", &PEPPER).unwrap();
            assert_eq!(y.slot(), peer_at);
            assert_eq!(
                positions(&record_of(&file, &y), y.slot()).unwrap(),
                (x.slot(), nuke_at)
            );
            file.set_nuke(&y, b"nuke", &PEPPER, &mut rng).unwrap();
            assert_eq!(file.unlock(b"nuke", &PEPPER).unwrap().slot(), nuke_at);
            file.replace_peer(&y, b"third", &PEPPER, &CLAIM, &mut rng)
                .unwrap();
            let x2 = file.unlock(b"third", &PEPPER).unwrap();
            assert_eq!(x2.slot(), x.slot());
            assert_eq!(
                positions(&record_of(&file, &x2), x2.slot()).unwrap(),
                (peer_at, nuke_at)
            );
        }
        assert_eq!(seen, [[true; SLOT_COUNT]; 3], "кожна позиція буває всюди");
    }

    /// Позиції другого профілю й стирання не виводяться з позиції першого: за тієї самої власної позиції
    /// трапляються різні.
    #[test]
    fn other_positions_do_not_follow_the_own_one() {
        let mut by_own = [[false; SLOT_COUNT]; SLOT_COUNT];
        let mut nuke_by_own = [[false; SLOT_COUNT]; SLOT_COUNT];
        for seed in 0u32..200 {
            let (file, x, _) = create(&seed.to_le_bytes());
            let (peer_at, nuke_at) = positions(&record_of(&file, &x), x.slot()).unwrap();
            by_own[usize::from(x.slot())][usize::from(peer_at)] = true;
            nuke_by_own[usize::from(x.slot())][usize::from(nuke_at)] = true;
        }
        for own in 0..SLOT_COUNT {
            assert!(
                by_own[own].iter().filter(|seen| **seen).count() > 1,
                "{own}"
            );
            assert!(
                nuke_by_own[own].iter().filter(|seen| **seen).count() > 1,
                "{own}"
            );
        }
    }

    /// Профілі рівноправні: X і Y мають той самий вид і ті самі поля; кожен знає позицію іншого.
    #[test]
    fn both_profile_records_have_the_same_shape() {
        let (file, x, y, _) = twins(b"shape");
        let (rx, ry) = (record_of(&file, &x), record_of(&file, &y));
        assert_eq!(rx[KIND_OFFSET], ry[KIND_OFFSET]);
        assert_eq!(x.kind(), y.kind());
        assert_eq!(rx[PEER_AT_OFFSET], y.slot());
        assert_eq!(ry[PEER_AT_OFFSET], x.slot());
        assert_eq!(rx[NUKE_AT_OFFSET], ry[NUKE_AT_OFFSET]);
        // Резерв — нулі в обох; claim — 16 байтів в обох.
        assert_eq!(
            rx[CLAIM_OFFSET + CLAIM_LEN..KEY_OFFSET],
            ry[CLAIM_OFFSET + CLAIM_LEN..KEY_OFFSET]
        );
        assert!(
            rx[CLAIM_OFFSET + CLAIM_LEN..KEY_OFFSET]
                .iter()
                .all(|byte| *byte == 0)
        );
        assert_eq!(y.claim(), &CLAIM);
        assert_ne!(
            x.claim(),
            &[0u8; CLAIM_LEN],
            "claim створеного — випадковий"
        );
        let (_, other, _) = create(b"shape other");
        assert_ne!(x.claim(), other.claim());
    }

    /// Заміна з X і з Y: змінюється рівно запис іншого профілю; перше створення й повторна заміна
    /// змінюють той самий запис; робота однакова з обох боків.
    #[test]
    fn replacing_the_peer_touches_only_its_record_from_either_side() {
        let (mut file, x, mut rng) = create(b"replace");
        let (peer_at, _) = positions(&record_of(&file, &x), x.slot()).unwrap();

        let before = file.to_bytes();
        let (result, first_attempts, first_calls) =
            counted(|| file.replace_peer(&x, b"second", &PEPPER, &CLAIM, &mut rng));
        result.unwrap();
        assert_eq!(
            changed_records(&before, &file.to_bytes()),
            [peer_at as usize]
        );

        let before = file.to_bytes();
        let (result, again_attempts, again_calls) =
            counted(|| file.replace_peer(&x, b"second again", &PEPPER, &CLAIM, &mut rng));
        result.unwrap();
        assert_eq!(
            changed_records(&before, &file.to_bytes()),
            [peer_at as usize]
        );
        assert_eq!(
            file.unlock(b"second", &PEPPER).unwrap_err(),
            CryptoError::WrongPin
        );

        let y = file.unlock(b"second again", &PEPPER).unwrap();
        let before = file.to_bytes();
        let (result, y_attempts, y_calls) =
            counted(|| file.replace_peer(&y, b"first again", &PEPPER, &CLAIM, &mut rng));
        result.unwrap();
        assert_eq!(
            changed_records(&before, &file.to_bytes()),
            [x.slot() as usize]
        );
        assert_eq!(
            file.unlock(PIN, &PEPPER).unwrap_err(),
            CryptoError::WrongPin
        );

        // Робота: перевірка власного запису (1 AEAD), один Argon2id нового PIN і 8 спроб.
        assert_eq!((first_attempts, first_calls), (9, 1));
        assert_eq!((again_attempts, again_calls), (9, 1));
        assert_eq!((y_attempts, y_calls), (9, 1));
    }

    /// PIN стирання з X і з Y: змінюється рівно запис стирання; його PIN відкриває `Nuke`.
    #[test]
    fn the_nuke_pin_is_set_from_either_side() {
        let (mut file, x, y, mut rng) = twins(b"nuke");
        let (_, nuke_at) = positions(&record_of(&file, &x), x.slot()).unwrap();
        for (session, pin) in [(&x, b"nuke x".as_slice()), (&y, b"nuke y".as_slice())] {
            let before = file.to_bytes();
            let (result, attempts, calls) =
                counted(|| file.set_nuke(session, pin, &PEPPER, &mut rng));
            result.unwrap();
            assert_eq!((attempts, calls), (9, 1));
            assert_eq!(
                changed_records(&before, &file.to_bytes()),
                [nuke_at as usize]
            );
            let opened = file.unlock(pin, &PEPPER).unwrap();
            assert_eq!(opened.kind(), SlotKind::Nuke);
            assert_eq!(opened.slot(), nuke_at);
            assert_eq!(opened.claim(), &[0u8; CLAIM_LEN]);
        }
        assert_eq!(
            file.unlock(b"nuke x", &PEPPER).unwrap_err(),
            CryptoError::WrongPin
        );
        file.unlock(PIN, &PEPPER).unwrap();
        file.unlock(b"second", &PEPPER).unwrap();
    }

    /// Унікальність PIN, однаково з обох боків (рішення власника 2026-11-19, питання 3 і 4): новий PIN
    /// другого профілю може дорівнювати його чинному PIN, але не власному й не PIN стирання; новий PIN
    /// стирання — не PIN жодного профілю. Відмова не змінює файл і коштує стільки ж, скільки успіх.
    #[test]
    fn pin_uniqueness_is_the_same_from_either_side() {
        let (mut file, x, y, mut rng) = twins(b"unique");
        file.set_nuke(&x, b"nuke", &PEPPER, &mut rng).unwrap();
        let pins = [
            (&x, PIN, b"second".as_slice()),
            (&y, b"second".as_slice(), PIN),
        ];
        for (session, own, peer) in pins {
            for taken in [own, b"nuke".as_slice()] {
                let before = file.to_bytes();
                let (result, attempts, calls) =
                    counted(|| file.replace_peer(session, taken, &PEPPER, &CLAIM, &mut rng));
                assert_eq!(result.unwrap_err(), CryptoError::PinInUse);
                assert_eq!((attempts, calls), (9, 1));
                assert_eq!(file.to_bytes(), before);
            }
            for taken in [own, peer] {
                let before = file.to_bytes();
                let (result, attempts, calls) =
                    counted(|| file.set_nuke(session, taken, &PEPPER, &mut rng));
                assert_eq!(result.unwrap_err(), CryptoError::PinInUse);
                assert_eq!((attempts, calls), (9, 1));
                assert_eq!(file.to_bytes(), before);
            }
            // Той самий PIN стирання ще раз — дозволено: запис замінює сам себе.
            file.set_nuke(session, b"nuke", &PEPPER, &mut rng).unwrap();
        }
        // Чинний PIN другого профілю — дозволено: запис замінює сам себе, старий вміст недосяжний.
        let old_y_key = *y.profile_key().as_bytes();
        let key = file
            .replace_peer(&x, b"second", &PEPPER, &CLAIM, &mut rng)
            .unwrap();
        assert_ne!(key.as_bytes(), &old_y_key);
        let y2 = file.unlock(b"second", &PEPPER).unwrap();
        assert_eq!(y2.profile_key().as_bytes(), key.as_bytes());
        assert_eq!(y2.slot(), y.slot());
    }

    #[test]
    fn change_pin_rewrites_only_its_own_record() {
        let (mut file, mut x, y, mut rng) = twins(b"change");
        let before = file.to_bytes();
        file.change_pin(&mut x, b"new pin", &PEPPER, &mut rng)
            .unwrap();
        assert_eq!(
            changed_records(&before, &file.to_bytes()),
            [x.slot() as usize]
        );
        assert_eq!(
            file.unlock(PIN, &PEPPER).unwrap_err(),
            CryptoError::WrongPin
        );
        let opened = file.unlock(b"new pin", &PEPPER).unwrap();
        assert_eq!(opened.profile_key().as_bytes(), x.profile_key().as_bytes());
        assert_eq!(opened.claim(), x.claim());
        file.unlock(b"second", &PEPPER).unwrap();

        // Сесія лишається чинною після зміни, а новий PIN не може бути зайнятим.
        file.replace_peer(&x, b"third", &PEPPER, &CLAIM, &mut rng)
            .unwrap();
        assert_eq!(
            file.change_pin(&mut x, b"third", &PEPPER, &mut rng)
                .unwrap_err(),
            CryptoError::PinInUse
        );
        let mut y = y;
        assert_eq!(
            file.change_pin(&mut y, b"whatever", &PEPPER, &mut rng)
                .unwrap_err(),
            CryptoError::SlotDenied,
            "замінений профіль не має чинної сесії"
        );
    }

    /// Застаріла сесія (PIN змінено, профіль замінено), сесія з іншого файлу і сесія `Nuke` нічого не
    /// змінюють.
    #[test]
    fn stale_foreign_or_nuke_sessions_are_denied() {
        let (mut file, x, y, mut rng) = twins(b"stale");
        file.set_nuke(&x, b"nuke", &PEPPER, &mut rng).unwrap();
        let nuke = file.unlock(b"nuke", &PEPPER).unwrap();
        // Y замінює X: сесія X застаріла.
        file.replace_peer(&y, b"new x", &PEPPER, &CLAIM, &mut rng)
            .unwrap();
        let (_, foreign, _) = create(b"foreign file");
        let before = file.to_bytes();
        for session in [&x, &nuke, &foreign] {
            assert_eq!(
                file.replace_peer(session, b"zz", &PEPPER, &CLAIM, &mut rng)
                    .unwrap_err(),
                CryptoError::SlotDenied
            );
            assert_eq!(
                file.set_nuke(session, b"zz", &PEPPER, &mut rng)
                    .unwrap_err(),
                CryptoError::SlotDenied
            );
        }
        assert_eq!(file.to_bytes(), before);
    }

    /// Запис, що відкривається, але з позиціями поза файлом або зі збігом, — пошкоджений, а не профіль.
    #[test]
    fn a_profile_record_with_impossible_positions_does_not_open() {
        let (mut file, x, mut rng) = create(b"bad positions");
        let own = x.slot();
        let master = file.derive_master(PIN, &PEPPER).unwrap();
        let other = (own + 1) % SLOT_COUNT as u8;
        let bad = [
            (own, other),
            (other, own),
            (other, other),
            (8, other),
            (other, u8::MAX),
        ];
        for (peer_at, nuke_at) in bad {
            let record = profile_record(peer_at, nuke_at, &CLAIM, &[1u8; KEY_LEN]);
            file.slots[usize::from(own)] = file
                .seal_slot(&slot_key(&master, own), own, &record, &mut rng)
                .unwrap();
            assert_eq!(
                file.unlock(PIN, &PEPPER).unwrap_err(),
                CryptoError::InvalidEncoding,
                "{peer_at} {nuke_at}"
            );
        }
        let mut record = profile_record(other, (own + 2) % 8, &CLAIM, &[1u8; KEY_LEN]);
        record[KIND_OFFSET] = 3;
        file.slots[usize::from(own)] = file
            .seal_slot(&slot_key(&master, own), own, &record, &mut rng)
            .unwrap();
        assert_eq!(
            file.unlock(PIN, &PEPPER).unwrap_err(),
            CryptoError::InvalidEncoding
        );
    }

    /// Дві сесії того самого профілю бачать файл, а не свою копію: друга заміна займає те саме місце.
    #[test]
    fn a_second_session_of_the_same_profile_sees_the_first_ones_changes() {
        let (mut file, first, mut rng) = create(b"two sessions");
        let second = file.unlock(PIN, &PEPPER).unwrap();
        file.replace_peer(&first, b"by first", &PEPPER, &CLAIM, &mut rng)
            .unwrap();
        file.replace_peer(&second, b"by second", &PEPPER, &CLAIM, &mut rng)
            .unwrap();
        assert_eq!(
            file.unlock(b"by first", &PEPPER).unwrap_err(),
            CryptoError::WrongPin
        );
        file.unlock(b"by second", &PEPPER).unwrap();
    }

    /// Запис прив'язаний до заголовка та індексу.
    #[test]
    fn tampering_with_the_header_or_the_order_gives_wrong_pin() {
        let (file, session, _) = create(b"tamper");
        let bytes = file.to_bytes();

        // Сіль.
        let mut tampered = bytes;
        tampered[10] ^= 1;
        let parsed = SlotFile::from_bytes(&tampered).unwrap();
        assert_eq!(
            parsed.unlock(PIN, &PEPPER).unwrap_err(),
            CryptoError::WrongPin
        );

        // Перестановка справжнього запису на іншу позицію.
        let own = usize::from(session.slot());
        let other = (own + 1) % SLOT_COUNT;
        let mut swapped = SlotFile::from_bytes(&bytes).unwrap();
        swapped.slots.swap(own, other);
        assert_eq!(
            swapped.unlock(PIN, &PEPPER).unwrap_err(),
            CryptoError::WrongPin
        );

        // Будь-який байт запису.
        for offset in [0, NONCE_LEN, SLOT_LEN - 1] {
            let mut corrupted = SlotFile::from_bytes(&bytes).unwrap();
            corrupted.slots[own][offset] ^= 1;
            assert_eq!(
                corrupted.unlock(PIN, &PEPPER).unwrap_err(),
                CryptoError::WrongPin
            );
        }
    }

    /// Параметри в AAD: навіть за того самого виведеного ключа їх не можна змінити непомітно.
    #[test]
    fn slot_is_bound_to_the_argon2_parameters_in_the_header() {
        let (file, session, _) = create(b"params aad");
        let mut changed = SlotFile::from_bytes(&file.to_bytes()).unwrap();
        changed.params.iterations = 2;
        assert!(
            changed
                .open_slot(&session.slot_key, session.slot())
                .is_err()
        );
        let mut changed = SlotFile::from_bytes(&file.to_bytes()).unwrap();
        changed.params.mem_kib = 16;
        assert!(
            changed
                .open_slot(&session.slot_key, session.slot())
                .is_err()
        );
        let mut changed = SlotFile::from_bytes(&file.to_bytes()).unwrap();
        changed.params.parallelism = 2;
        changed.params.mem_kib = 16;
        assert!(
            changed
                .open_slot(&session.slot_key, session.slot())
                .is_err()
        );
        let mut changed = SlotFile::from_bytes(&file.to_bytes()).unwrap();
        changed.version = 1;
        assert!(
            changed
                .open_slot(&session.slot_key, session.slot())
                .is_err()
        );
        assert!(file.open_slot(&session.slot_key, session.slot()).is_ok());
    }

    #[test]
    fn every_argon2_parameter_changes_the_master_key() {
        let (file, _, _) = create(b"master");
        let master = |params: SlotParams, pin: &[u8], pepper: &[u8; 32]| {
            let other = SlotFile {
                version: VERSION,
                params,
                salt: file.salt,
                slots: file.slots,
            };
            *other.derive_master(pin, pepper).unwrap()
        };
        let base = master(FAST, PIN, &PEPPER);
        assert_ne!(base, master(FAST, b"other", &PEPPER));
        assert_ne!(base, master(FAST, PIN, &[0u8; 32]));
        let mut with = FAST;
        with.mem_kib = 16;
        assert_ne!(base, master(with, PIN, &PEPPER));
        let mut with = FAST;
        with.iterations = 2;
        assert_ne!(base, master(with, PIN, &PEPPER));
        let mut with = FAST;
        with.mem_kib = 16;
        with.parallelism = 2;
        assert_ne!(
            master(
                SlotParams {
                    mem_kib: 16,
                    ..FAST
                },
                PIN,
                &PEPPER
            ),
            master(with, PIN, &PEPPER)
        );
    }

    /// Конструкція саме така, як у специфікації: Argon2id, PIN є паролем, сіль і pepper файлу.
    #[test]
    fn master_key_is_plain_argon2id_of_pin_salt_and_pepper() {
        let (file, _, _) = create(b"plain argon2");
        let params = Params::new(FAST.mem_kib, FAST.iterations, 1, Some(32)).unwrap();
        let mut expected = [0u8; 32];
        Argon2::new_with_secret(&PEPPER, Algorithm::Argon2id, Version::V0x13, params)
            .unwrap()
            .hash_password_into(PIN, &file.salt, &mut expected)
            .unwrap();
        assert_eq!(*file.derive_master(PIN, &PEPPER).unwrap(), expected);

        // Той самий PIN в іншому файлі дає інший ключ: сіль справді використовується.
        let (other, _, _) = create(b"plain argon2 other");
        assert_ne!(file.salt, other.salt);
        assert_ne!(*other.derive_master(PIN, &PEPPER).unwrap(), expected);
    }

    #[test]
    fn different_slots_use_different_keys() {
        assert_ne!(*slot_key(&[1u8; 32], 0), *slot_key(&[1u8; 32], 1));
        assert_ne!(*slot_key(&[1u8; 32], 0), *slot_key(&[2u8; 32], 0));
    }

    /// Індекс у AAD прив'язує запис до позиції незалежно від ключа запису.
    #[test]
    fn slot_is_bound_to_its_index_even_under_the_same_key() {
        let (mut file, session, _) = create(b"index aad");
        let own = session.slot();
        let other = (own + 1) % SLOT_COUNT as u8;
        assert!(file.open_slot(&session.slot_key, own).is_ok());
        file.slots[usize::from(other)] = file.slots[usize::from(own)];
        assert_eq!(
            file.open_slot(&session.slot_key, other).unwrap_err(),
            CryptoError::Aead
        );
    }

    /// Обов'язкова вимога: параметри поза межами відхиляються до будь-якого обчислення.
    #[test]
    fn out_of_range_parameters_are_rejected_before_any_computation() {
        let (file, _, _) = create(b"bounds");
        let bytes = file.to_bytes();
        let patched = |mem: u32, iterations: u32, parallelism: u8| {
            let mut out = bytes;
            out[1..5].copy_from_slice(&mem.to_le_bytes());
            out[5..9].copy_from_slice(&iterations.to_le_bytes());
            out[9] = parallelism;
            out
        };
        let bad = [
            ("пам'ять мала", patched(MIN_MEM_KIB - 1, 1, 1)),
            ("пам'ять велика", patched(MAX_MEM_KIB + 1, 1, 1)),
            ("гігабайти", patched(u32::MAX, 1, 1)),
            ("без проходів", patched(8, 0, 1)),
            ("забагато проходів", patched(8, MAX_ITERATIONS + 1, 1)),
            ("без ліній", patched(8, 1, 0)),
            ("забагато ліній", patched(1024, 1, MAX_PARALLELISM + 1)),
            ("пам'яті менше за лінії", patched(8, 1, 2)),
        ];
        for (name, candidate) in bad {
            let (result, attempts, calls) = counted(|| SlotFile::from_bytes(&candidate));
            assert_eq!(result.unwrap_err(), CryptoError::InvalidEncoding, "{name}");
            assert_eq!((attempts, calls), (0, 0), "{name}");
        }
        // Межі включні.
        SlotFile::from_bytes(&patched(MIN_MEM_KIB, 1, 1)).unwrap();
        SlotFile::from_bytes(&patched(MAX_MEM_KIB, MAX_ITERATIONS, MAX_PARALLELISM)).unwrap();

        assert_eq!(
            SlotFile::from_bytes(&bytes[..bytes.len() - 1]).unwrap_err(),
            CryptoError::InvalidEncoding
        );
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert_eq!(
            SlotFile::from_bytes(&longer).unwrap_err(),
            CryptoError::InvalidEncoding
        );
    }

    #[test]
    fn create_rejects_out_of_range_parameters() {
        let mut rng = TestRng::new(b"create bounds");
        for params in [
            SlotParams {
                mem_kib: MAX_MEM_KIB + 1,
                ..FAST
            },
            SlotParams {
                iterations: 0,
                ..FAST
            },
            SlotParams {
                parallelism: 0,
                ..FAST
            },
        ] {
            let (result, _, calls) = counted(|| SlotFile::create(PIN, &PEPPER, params, &mut rng));
            assert_eq!(result.unwrap_err(), CryptoError::InvalidEncoding);
            assert_eq!(calls, 0);
        }
    }

    #[test]
    fn default_parameters_are_within_the_limits() {
        let params = SlotParams::default();
        assert_eq!(
            (params.mem_kib, params.iterations, params.parallelism),
            (65_536, 3, 1)
        );
        params.validate().unwrap();
    }

    #[test]
    fn debug_does_not_reveal_secrets() {
        let (file, session, _) = create(b"debug");
        let text = format!("{session:?} {:?} {file:?}", session.profile_key());
        let key = format!("{:?}", &session.profile_key().as_bytes()[..4]);
        assert!(!text.contains(&key[1..key.len() - 1]));
        assert!(text.contains("REDACTED"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..1000)) {
            let _ = SlotFile::from_bytes(&bytes);
        }

        /// Випадкові записи з чинним заголовком: жодної паніки, лише `WrongPin`.
        #[test]
        fn random_slots_give_wrong_pin(
            body in proptest::collection::vec(any::<u8>(), SLOT_COUNT * SLOT_LEN)
        ) {
            let (file, _, _) = create(b"random slots");
            let mut bytes = file.to_bytes();
            bytes[HEADER_LEN..].copy_from_slice(&body);
            let parsed = SlotFile::from_bytes(&bytes).unwrap();
            prop_assert_eq!(parsed.unlock(PIN, &PEPPER).unwrap_err(), CryptoError::WrongPin);
        }

        /// Позиція нового запису завжди вільна.
        #[test]
        fn random_index_is_always_free(first in 0u8..8, second in 0u8..8, seed in any::<u64>()) {
            let mut rng = TestRng::new(&seed.to_le_bytes());
            let mask = (1u8 << first) | (1u8 << second);
            let index = random_free_index(mask, &mut rng);
            prop_assert_eq!(mask & (1 << index), 0);
        }
    }
}
