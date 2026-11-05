//! Файл PIN-слотів: `Normal`, `Duress` і `Nuke` без видимої різниці між записами.
//!
//! Файл має сталий розмір незалежно від кількості PIN. Усі 8 записів мають однаковий формат, а
//! незайняті записи є випадковими байтами. Кожна спроба виконує рівно одне обчислення Argon2id і
//! рівно 8 спроб AEAD, а результат вибирається через `subtle` (ADR-0012):
//!
//! ```text
//! master := Argon2id(PIN, salt, secret = pepper, m, t, p)
//! key_i  := BLAKE3-derive_key("qrier 2026-11-04 pin-slot v1", master ‖ i)
//! slot_i := nonce (24) ‖ XChaCha20-Poly1305(key_i, nonce, header ‖ i, record)
//! record := kind (1) ‖ occupied_mask (1) ‖ резерв (30) ‖ profile_key (32)
//! ```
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
//! let (mut file, session) = SlotFile::create(b"123456", &pepper, params, &mut rng)?;
//! let duress_key = file.add_slot(&session, b"654321", &pepper, SlotKind::Duress, &mut rng)?;
//!
//! let file = SlotFile::from_bytes(&file.to_bytes())?;
//! let opened = file.unlock(b"654321", &pepper)?;
//! assert_eq!(opened.kind(), SlotKind::Duress);
//! assert_eq!(opened.profile_key().as_bytes(), duress_key.as_bytes());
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
use crate::kdf::{CONTEXT_PIN_SLOT, derive_key};
use crate::ratchet::Reader;

const VERSION: u8 = 1;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const SALT_LEN: usize = 32;
const HEADER_LEN: usize = 1 + 4 + 4 + 1 + SALT_LEN;
const RECORD_LEN: usize = 64;
const SEALED_LEN: usize = RECORD_LEN + aead::TAG_LEN;
const KIND_OFFSET: usize = 0;
const MASK_OFFSET: usize = 1;
const KEY_OFFSET: usize = RECORD_LEN - KEY_LEN;
const ALL_OCCUPIED: u8 = u8::MAX;

/// Кількість записів у файлі.
pub const SLOT_COUNT: usize = 8;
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
    /// Справжній профіль.
    Normal,
    /// Профіль для примусу: окрема база, справжня лишається зашифрованою.
    Duress,
    /// Сигнал викликачу стерти дані.
    Nuke,
}

impl SlotKind {
    const fn as_byte(self) -> u8 {
        match self {
            Self::Normal => 1,
            Self::Duress => 2,
            Self::Nuke => 3,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Normal),
            2 => Some(Self::Duress),
            3 => Some(Self::Nuke),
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
}

impl fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unlocked").finish_non_exhaustive()
    }
}

fn slot_key(master: &[u8; KEY_LEN], index: u8) -> Key {
    derive_key(CONTEXT_PIN_SLOT, &[master, &[index]])
}

fn build_record(kind: SlotKind, mask: u8, profile_key: &[u8; KEY_LEN]) -> Record {
    let mut record = Zeroizing::new([0u8; RECORD_LEN]);
    record[KIND_OFFSET] = kind.as_byte();
    record[MASK_OFFSET] = mask;
    record[KEY_OFFSET..].copy_from_slice(profile_key);
    record
}

/// Випадковий незайнятий індекс без зміщення: 3 біти з відхиленням зайнятих значень.
fn random_free_index<R: CryptoRng + ?Sized>(mask: u8, rng: &mut R) -> Result<u8, CryptoError> {
    if mask == ALL_OCCUPIED {
        return Err(CryptoError::SlotsFull);
    }
    loop {
        let mut byte = [0u8; 1];
        rng.fill_bytes(&mut byte);
        let index = byte[0] & 0b111;
        if mask & (1 << index) == 0 {
            return Ok(index);
        }
    }
}

/// Файл PIN-слотів. Не містить відкритих секретів.
pub struct SlotFile {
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

    /// Створює файл із записом `Normal` на випадковій позиції. Решта записів є випадковими байтами.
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
            params,
            salt,
            slots,
        };

        let master = file.derive_master(pin, pepper)?;
        let index = random_free_index(0, rng)?;
        let mut profile_key = Zeroizing::new([0u8; KEY_LEN]);
        rng.fill_bytes(&mut profile_key[..]);
        let key = slot_key(&master, index);
        let record = build_record(SlotKind::Normal, 1 << index, &profile_key);
        file.slots[usize::from(index)] = file.seal_slot(&key, index, &record, rng)?;
        Ok((
            file,
            Unlocked {
                kind: SlotKind::Normal,
                slot: index,
                profile_key: ProfileKey(profile_key),
                slot_key: key,
            },
        ))
    }

    /// Розбирає файл. Параметри Argon2id поза межами відхиляються тут, до будь-якого обчислення.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::InvalidEncoding`] за неправильної довжини, версії або параметрів.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        let mut reader = Reader::new(bytes);
        if reader.u8()? != VERSION {
            return Err(CryptoError::InvalidEncoding);
        }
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

    /// Розблоковує файл: одне обчислення Argon2id і завжди 8 спроб AEAD.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::WrongPin`], якщо PIN або pepper не підходить жодному запису;
    /// [`CryptoError::InvalidEncoding`] за нестачі пам'яті.
    pub fn unlock(&self, pin: &[u8], pepper: &[u8; 32]) -> Result<Unlocked, CryptoError> {
        let master = self.derive_master(pin, pepper)?;
        let attempt = self.try_all_slots(&master);
        if !bool::from(attempt.found) {
            return Err(CryptoError::WrongPin);
        }
        let kind =
            SlotKind::from_byte(attempt.record[KIND_OFFSET]).ok_or(CryptoError::InvalidEncoding)?;
        let mut profile_key = Zeroizing::new([0u8; KEY_LEN]);
        profile_key.copy_from_slice(&attempt.record[KEY_OFFSET..]);
        Ok(Unlocked {
            kind,
            slot: attempt.index,
            profile_key: ProfileKey(profile_key),
            slot_key: attempt.key,
        })
    }

    /// Додає запис на випадкову незайняту позицію. Лише для сесії `Normal`: сесія `Duress` не знає,
    /// які записи зайняті, і не повинна цього дізнатися. Другий запис `Normal` створити не можна.
    /// `pepper` має бути тим самим, що й під час створення файлу. У разі помилки файл не змінюється.
    ///
    /// # Помилки
    ///
    /// [`CryptoError::SlotDenied`] для сесії не `Normal`, застарілої або з іншого файлу та для
    /// `kind = Normal`; [`CryptoError::SlotsFull`], якщо вільних записів немає;
    /// [`CryptoError::PinInUse`], якщо цей PIN уже відкриває інший запис.
    pub fn add_slot<R: CryptoRng + ?Sized>(
        &mut self,
        session: &Unlocked,
        pin: &[u8],
        pepper: &[u8; 32],
        kind: SlotKind,
        rng: &mut R,
    ) -> Result<ProfileKey, CryptoError> {
        if session.kind != SlotKind::Normal || kind == SlotKind::Normal {
            return Err(CryptoError::SlotDenied);
        }
        let own = self.open_own(session)?;
        let mask = own[MASK_OFFSET];
        let index = random_free_index(mask, rng)?;

        let master = self.derive_master(pin, pepper)?;
        if bool::from(self.try_all_slots(&master).found) {
            return Err(CryptoError::PinInUse);
        }

        let mut profile_key = Zeroizing::new([0u8; KEY_LEN]);
        rng.fill_bytes(&mut profile_key[..]);
        let bit = 1u8 << index;
        // Новий запис знає лише про себе: сесія під примусом нічого не дізнається про інші.
        let record = build_record(kind, bit, &profile_key);
        let new_slot = self.seal_slot(&slot_key(&master, index), index, &record, rng)?;

        let mut updated = own;
        updated[MASK_OFFSET] = mask | bit;
        let own_slot = self.seal_slot(&session.slot_key, session.slot, &updated, rng)?;

        self.slots[usize::from(index)] = new_slot;
        self.slots[usize::from(session.slot)] = own_slot;
        Ok(ProfileKey(profile_key))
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

    fn header(&self) -> [u8; HEADER_LEN] {
        let mut header = [0u8; HEADER_LEN];
        header[0] = VERSION;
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

    /// Власний запис сесії. Його вміст, а не копія в сесії, є джерелом істини для маски, тому дві
    /// сесії одного PIN не затирають записи одна одної.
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

    fn create(label: &[u8]) -> (SlotFile, Unlocked, TestRng) {
        let mut rng = TestRng::new(label);
        let (file, session) = SlotFile::create(PIN, &PEPPER, FAST, &mut rng).unwrap();
        (file, session, rng)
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

    fn slot_bytes(file: &SlotFile, index: u8) -> [u8; SLOT_LEN] {
        file.slots[usize::from(index)]
    }

    #[test]
    fn normal_pin_opens_the_profile() {
        let (file, session, _) = create(b"normal");
        assert_eq!(session.kind(), SlotKind::Normal);
        let file = SlotFile::from_bytes(&file.to_bytes()).unwrap();
        let opened = file.unlock(PIN, &PEPPER).unwrap();
        assert_eq!(opened.kind(), SlotKind::Normal);
        assert_eq!(opened.slot(), session.slot());
        assert_eq!(
            opened.profile_key().as_bytes(),
            session.profile_key().as_bytes()
        );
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

    /// Обов'язкова вимога: файл з 1 і з 8 записами має той самий розмір, а незайняті записи є
    /// випадковими байтами, зовні не відмінними від справжніх.
    #[test]
    fn files_with_one_and_eight_records_look_the_same() {
        let (one, _, _) = create(b"one record");
        let (mut eight, session, mut rng) = create(b"eight records");
        for number in 0..7 {
            let pin = format!("pin {number}");
            let kind = if number == 0 {
                SlotKind::Nuke
            } else {
                SlotKind::Duress
            };
            eight
                .add_slot(&session, pin.as_bytes(), &PEPPER, kind, &mut rng)
                .unwrap();
        }
        assert_eq!(SlotFile::LEN, 874);
        assert_eq!(one.to_bytes().len(), eight.to_bytes().len());

        for file in [&one, &eight] {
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

    #[test]
    fn duress_and_nuke_pins_open_their_records() {
        let (mut file, session, mut rng) = create(b"kinds");
        let duress = file
            .add_slot(&session, b"duress", &PEPPER, SlotKind::Duress, &mut rng)
            .unwrap();
        let nuke = file
            .add_slot(&session, b"nuke", &PEPPER, SlotKind::Nuke, &mut rng)
            .unwrap();
        let file = SlotFile::from_bytes(&file.to_bytes()).unwrap();

        let opened = file.unlock(b"duress", &PEPPER).unwrap();
        assert_eq!(opened.kind(), SlotKind::Duress);
        assert_eq!(opened.profile_key().as_bytes(), duress.as_bytes());
        let opened = file.unlock(b"nuke", &PEPPER).unwrap();
        assert_eq!(opened.kind(), SlotKind::Nuke);
        assert_eq!(opened.profile_key().as_bytes(), nuke.as_bytes());
        let opened = file.unlock(PIN, &PEPPER).unwrap();
        assert_eq!(opened.kind(), SlotKind::Normal);
        assert_eq!(
            opened.profile_key().as_bytes(),
            session.profile_key().as_bytes()
        );
        assert_ne!(duress.as_bytes(), nuke.as_bytes());
        assert_ne!(duress.as_bytes(), session.profile_key().as_bytes());
    }

    /// Обов'язкова вимога: `Duress` не може додавати записи, файл не змінюється.
    #[test]
    fn only_a_normal_session_can_add_records() {
        let (mut file, session, mut rng) = create(b"denied");
        file.add_slot(&session, b"duress", &PEPPER, SlotKind::Duress, &mut rng)
            .unwrap();
        file.add_slot(&session, b"nuke", &PEPPER, SlotKind::Nuke, &mut rng)
            .unwrap();
        let before = file.to_bytes();

        for pin in [&b"duress"[..], &b"nuke"[..]] {
            let denied = file.unlock(pin, &PEPPER).unwrap();
            let (result, attempts, calls) =
                counted(|| file.add_slot(&denied, b"another", &PEPPER, SlotKind::Duress, &mut rng));
            assert_eq!(result.unwrap_err(), CryptoError::SlotDenied);
            assert_eq!(
                (attempts, calls),
                (0, 0),
                "відмова до будь-якого обчислення"
            );
            assert_eq!(file.to_bytes(), before);
        }

        // Другого запису `Normal` не буває навіть у сесії `Normal`.
        let result = file.add_slot(&session, b"another", &PEPPER, SlotKind::Normal, &mut rng);
        assert_eq!(result.unwrap_err(), CryptoError::SlotDenied);
        assert_eq!(file.to_bytes(), before);
    }

    /// Запис під примусом не знає про інші записи: маска містить лише його індекс.
    #[test]
    fn only_the_normal_record_knows_the_occupied_slots() {
        let (mut file, session, mut rng) = create(b"mask");
        file.add_slot(&session, b"duress", &PEPPER, SlotKind::Duress, &mut rng)
            .unwrap();
        file.add_slot(&session, b"nuke", &PEPPER, SlotKind::Nuke, &mut rng)
            .unwrap();
        let duress = file.unlock(b"duress", &PEPPER).unwrap();
        let nuke = file.unlock(b"nuke", &PEPPER).unwrap();

        let record = file.open_own(&duress).unwrap();
        assert_eq!(record[MASK_OFFSET], 1 << duress.slot());
        let record = file.open_own(&nuke).unwrap();
        assert_eq!(record[MASK_OFFSET], 1 << nuke.slot());
        let record = file.open_own(&session).unwrap();
        assert_eq!(
            record[MASK_OFFSET],
            (1 << session.slot()) | (1 << duress.slot()) | (1 << nuke.slot())
        );
        assert_eq!(record[2..KEY_OFFSET], [0u8; 30], "резерв нульовий");
    }

    #[test]
    fn add_slot_touches_only_the_new_and_the_normal_record() {
        let (mut file, session, mut rng) = create(b"touches");
        let before = file.slots;
        file.add_slot(&session, b"duress", &PEPPER, SlotKind::Duress, &mut rng)
            .unwrap();
        let duress = file.unlock(b"duress", &PEPPER).unwrap();
        for index in 0..SLOT_COUNT as u8 {
            let changed = before[usize::from(index)] != file.slots[usize::from(index)];
            assert_eq!(
                changed,
                index == session.slot() || index == duress.slot(),
                "запис {index}"
            );
        }
    }

    #[test]
    fn full_file_rejects_new_records() {
        let (mut file, session, mut rng) = create(b"full");
        for number in 0..7 {
            let pin = format!("pin {number}");
            file.add_slot(
                &session,
                pin.as_bytes(),
                &PEPPER,
                SlotKind::Duress,
                &mut rng,
            )
            .unwrap();
        }
        let before = file.to_bytes();
        let result = file.add_slot(&session, b"extra", &PEPPER, SlotKind::Duress, &mut rng);
        assert_eq!(result.unwrap_err(), CryptoError::SlotsFull);
        assert_eq!(file.to_bytes(), before);

        // Усі вісім PIN працюють: жоден запис не затер іншого.
        let mut seen = [false; SLOT_COUNT];
        seen[usize::from(file.unlock(PIN, &PEPPER).unwrap().slot())] = true;
        for number in 0..7 {
            let pin = format!("pin {number}");
            seen[usize::from(file.unlock(pin.as_bytes(), &PEPPER).unwrap().slot())] = true;
        }
        assert_eq!(seen, [true; SLOT_COUNT]);
    }

    #[test]
    fn existing_pin_cannot_be_reused() {
        let (mut file, mut session, mut rng) = create(b"reuse");
        file.add_slot(&session, b"duress", &PEPPER, SlotKind::Duress, &mut rng)
            .unwrap();
        let before = file.to_bytes();
        for pin in [PIN, &b"duress"[..]] {
            let result = file.add_slot(&session, pin, &PEPPER, SlotKind::Nuke, &mut rng);
            assert_eq!(result.unwrap_err(), CryptoError::PinInUse);
            let result = file.change_pin(&mut session, pin, &PEPPER, &mut rng);
            assert_eq!(result.unwrap_err(), CryptoError::PinInUse);
            assert_eq!(file.to_bytes(), before);
        }
    }

    /// Обов'язкова вимога: `change_pin` переписує лише власний запис.
    #[test]
    fn change_pin_rewrites_only_its_own_record() {
        for (own_pin, kind) in [(PIN, SlotKind::Normal), (&b"duress"[..], SlotKind::Duress)] {
            let (mut file, normal, mut rng) = create(b"change");
            file.add_slot(&normal, b"duress", &PEPPER, SlotKind::Duress, &mut rng)
                .unwrap();
            file.add_slot(&normal, b"nuke", &PEPPER, SlotKind::Nuke, &mut rng)
                .unwrap();
            let mut session = file.unlock(own_pin, &PEPPER).unwrap();
            let profile = *session.profile_key().as_bytes();
            let (salt, slots) = (file.salt, file.slots);

            file.change_pin(&mut session, b"changed", &PEPPER, &mut rng)
                .unwrap();

            assert_eq!(file.salt, salt, "сіль незмінна");
            for index in 0..SLOT_COUNT as u8 {
                let same = slot_bytes(&file, index) == slots[usize::from(index)];
                assert_eq!(same, index != session.slot(), "запис {index}");
            }
            assert_eq!(
                file.unlock(own_pin, &PEPPER).unwrap_err(),
                CryptoError::WrongPin,
                "старий PIN більше не діє"
            );
            let opened = file.unlock(b"changed", &PEPPER).unwrap();
            assert_eq!(opened.kind(), kind);
            assert_eq!(opened.slot(), session.slot());
            assert_eq!(opened.profile_key().as_bytes(), &profile);
            // Решта PIN і далі працюють.
            for other in [PIN, &b"duress"[..], &b"nuke"[..]] {
                if other != own_pin {
                    file.unlock(other, &PEPPER).unwrap();
                }
            }
        }
    }

    /// Після зміни PIN сесія лишається чинною, а маска не втрачається.
    #[test]
    fn session_stays_valid_after_changing_the_pin() {
        let (mut file, mut session, mut rng) = create(b"after change");
        file.add_slot(&session, b"first", &PEPPER, SlotKind::Duress, &mut rng)
            .unwrap();
        file.change_pin(&mut session, b"new pin", &PEPPER, &mut rng)
            .unwrap();
        file.add_slot(&session, b"second", &PEPPER, SlotKind::Duress, &mut rng)
            .unwrap();
        file.unlock(b"first", &PEPPER).unwrap();
        file.unlock(b"second", &PEPPER).unwrap();
        file.unlock(b"new pin", &PEPPER).unwrap();
    }

    #[test]
    fn stale_or_foreign_session_is_denied() {
        let (mut file, mut session, mut rng) = create(b"stale");
        let mut stale = file.unlock(PIN, &PEPPER).unwrap();
        file.change_pin(&mut session, b"new pin", &PEPPER, &mut rng)
            .unwrap();
        let before = file.to_bytes();
        let result = file.add_slot(&stale, b"x", &PEPPER, SlotKind::Duress, &mut rng);
        assert_eq!(result.unwrap_err(), CryptoError::SlotDenied);
        let result = file.change_pin(&mut stale, b"y", &PEPPER, &mut rng);
        assert_eq!(result.unwrap_err(), CryptoError::SlotDenied);

        let (_, mut foreign, _) = create(b"foreign file");
        let result = file.add_slot(&foreign, b"x", &PEPPER, SlotKind::Duress, &mut rng);
        assert_eq!(result.unwrap_err(), CryptoError::SlotDenied);
        let result = file.change_pin(&mut foreign, b"y", &PEPPER, &mut rng);
        assert_eq!(result.unwrap_err(), CryptoError::SlotDenied);
        assert_eq!(file.to_bytes(), before);
    }

    /// Дві сесії того самого PIN: друга бачить зайнятий запис із файлу, а не зі своєї копії.
    #[test]
    fn second_session_does_not_overwrite_new_records() {
        let (mut file, first, mut rng) = create(b"two sessions");
        let second = file.unlock(PIN, &PEPPER).unwrap();
        for number in 0..3 {
            let pin = format!("first {number}");
            file.add_slot(&first, pin.as_bytes(), &PEPPER, SlotKind::Duress, &mut rng)
                .unwrap();
            let pin = format!("second {number}");
            file.add_slot(&second, pin.as_bytes(), &PEPPER, SlotKind::Duress, &mut rng)
                .unwrap();
        }
        for number in 0..3 {
            file.unlock(format!("first {number}").as_bytes(), &PEPPER)
                .unwrap();
            file.unlock(format!("second {number}").as_bytes(), &PEPPER)
                .unwrap();
        }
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
        assert!(file.open_slot(&session.slot_key, session.slot()).is_ok());
    }

    #[test]
    fn every_argon2_parameter_changes_the_master_key() {
        let (file, _, _) = create(b"master");
        let master = |params: SlotParams, pin: &[u8], pepper: &[u8; 32]| {
            let other = SlotFile {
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

        let mut version = bytes;
        version[0] = 2;
        assert_eq!(
            SlotFile::from_bytes(&version).unwrap_err(),
            CryptoError::InvalidEncoding
        );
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
        fn random_index_is_always_free(mask in 0u8..u8::MAX, seed in any::<u64>()) {
            let mut rng = TestRng::new(&seed.to_le_bytes());
            let index = random_free_index(mask, &mut rng).unwrap();
            prop_assert_eq!(mask & (1 << index), 0);
        }
    }

    #[test]
    fn random_index_reports_a_full_mask() {
        let mut rng = TestRng::new(b"full mask");
        assert_eq!(
            random_free_index(ALL_OCCUPIED, &mut rng).unwrap_err(),
            CryptoError::SlotsFull
        );
    }
}
