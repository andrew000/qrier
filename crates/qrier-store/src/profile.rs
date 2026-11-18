//! Каталог профілів: два файли однакової сталої довжини.
//!
//! База займає початок файлу, а решта є випадковими байтами: SQLite не використовує байти за
//! кількістю сторінок із заголовка бази [Ref 47], а нові сторінки їх перезаписують. Файл другого
//! профілю існує завжди: до появи duress-PIN він складається лише з випадкових байтів.
//!
//! Ім'я файлу виводиться з ключа, тому інший файл ніколи не відкривається цим ключем. Спроба чужим
//! ключем на файлі після падіння змінила б його, бо SQLite відновлює базу до перевірки ключа
//! (ADR-0026, `research/store-spike/`).
//!
//! Обмеження описано в `docs/plan-store.md` §7.6: порівняння знімків у часі, `ctime`, журнал поруч
//! із файлом після падіння.

use std::fs::{self, File, FileTimes};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use qrier_crypto::kdf::derive_key;
use qrier_crypto::{ProfileKey, SPARE_LEN, SlotFile};
use rand_core::CryptoRng;

use crate::conn::{self, PAGE_LEN, push_hex};
use crate::schema::{MIGRATIONS, migrate};
use crate::store::Limits;
use crate::{Store, StoreError, failpoint};

const CONTEXT_FILE_NAME: &str = "qrier 2026-11-05 profile-file v1";
const EXTENSION: &str = "qdb";
pub(crate) const SLOTS_NAME: &str = "slots.bin";
const TEMP_EXTENSION: &str = "tmp";
const MIB: u64 = 1024 * 1024;
const WRITE_CHUNK: u64 = MIB;
/// Скільки початку файлу затирає [`ProfileDir::wipe`]: сіль і перші сторінки бази.
const WIPE_HEAD: u64 = MIB;

/// Допустимі значення сталої довжини файлу `S`. Значення обирається під час створення профілю, а
/// зміна означає перестворення обох файлів (`plan-store.md` §7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileSize {
    /// 256 МіБ.
    M256,
    /// 512 МіБ.
    M512,
    /// 1 ГіБ.
    G1,
    /// 2 ГіБ.
    G2,
    /// 4 ГіБ.
    G4,
}

impl ProfileSize {
    /// Типове значення на телефоні.
    pub const PHONE: Self = Self::M256;
    /// Типове значення на десктопі.
    pub const DESKTOP: Self = Self::G2;

    /// Довжина кожного з двох файлів у байтах.
    #[must_use]
    pub const fn file_len(self) -> u64 {
        match self {
            Self::M256 => 256 * MIB,
            Self::M512 => 512 * MIB,
            Self::G1 => 1024 * MIB,
            Self::G2 => 2048 * MIB,
            Self::G4 => 4096 * MIB,
        }
    }

    /// Значення за довжиною файлу.
    #[must_use]
    pub const fn from_file_len(len: u64) -> Option<Self> {
        match len / MIB {
            _ if !len.is_multiple_of(MIB) => None,
            256 => Some(Self::M256),
            512 => Some(Self::M512),
            1024 => Some(Self::G1),
            2048 => Some(Self::G2),
            4096 => Some(Self::G4),
            _ => None,
        }
    }
}

/// Ім'я файлу профілю: односторонньо виводиться з ключа й не розкриває його.
fn file_name(key: &[u8; 32]) -> String {
    let derived = derive_key(CONTEXT_FILE_NAME, &[key]);
    let mut name = String::with_capacity(32 + 1 + EXTENSION.len());
    push_hex(&mut name, &derived[..16]);
    name.push('.');
    name.push_str(EXTENSION);
    name
}

fn random_name<R: CryptoRng + ?Sized>(rng: &mut R, extension: &str) -> String {
    let mut bytes = [0u8; SPARE_LEN];
    rng.fill_bytes(&mut bytes);
    name_of(&bytes, extension)
}

/// Ім'я файлу з 16 байтів: 32 шістнадцяткові цифри й розширення.
fn name_of(bytes: &[u8; SPARE_LEN], extension: &str) -> String {
    let mut name = String::with_capacity(2 * SPARE_LEN + 1 + extension.len());
    push_hex(&mut name, bytes);
    name.push('.');
    name.push_str(extension);
    name
}

/// 16 байтів імені файлу профілю (обернене до [`name_of`]).
fn name_bytes(path: &Path) -> Result<[u8; SPARE_LEN], StoreError> {
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .ok_or(StoreError::BadDirectory)?;
    if stem.len() != 2 * SPARE_LEN {
        return Err(StoreError::BadDirectory);
    }
    let mut bytes = [0u8; SPARE_LEN];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(
            stem.get(2 * index..2 * index + 2)
                .ok_or(StoreError::BadDirectory)?,
            16,
        )
        .map_err(|_| StoreError::BadDirectory)?;
    }
    Ok(bytes)
}

/// Затирає початок файлу ([`WIPE_HEAD`]) випадковими байтами: зовні — так само, як решта файлу.
fn scrub_head<R: CryptoRng + ?Sized>(file: &mut File, rng: &mut R) -> Result<(), StoreError> {
    let len = file.metadata()?.len().min(WIPE_HEAD);
    file.seek(SeekFrom::Start(0))?;
    let half = len / 2;
    write_random(file, half, rng, &mut |_| {})?;
    failpoint::hit("takeover:mid_scrub");
    write_random(file, len - half, rng, &mut |_| {})?;
    file.sync_all()?;
    Ok(())
}

fn write_random<R: CryptoRng + ?Sized>(
    file: &mut File,
    mut remaining: u64,
    rng: &mut R,
    written: &mut dyn FnMut(u64),
) -> Result<(), StoreError> {
    let mut buffer = vec![0u8; usize::try_from(WRITE_CHUNK).map_err(|_| StoreError::Corrupt)?];
    while remaining > 0 {
        let count = remaining.min(WRITE_CHUNK);
        let slice = &mut buffer[..usize::try_from(count).map_err(|_| StoreError::Corrupt)?];
        rng.fill_bytes(slice);
        file.write_all(slice)?;
        remaining -= count;
        written(count);
    }
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)] // Windows не дає відкрити каталог для синхронізації.
const fn sync_dir(_dir: &Path) -> Result<(), StoreError> {
    Ok(())
}

fn remove_if_exists(path: &Path) -> Result<(), StoreError> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

fn side_files(path: &Path) -> [PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    })
}

/// Будує заголовок нової бази в тимчасовому файлі й повертає його байти. Довжина кратна сторінці.
fn build_head<R: CryptoRng + ?Sized>(
    dir: &Path,
    key: &[u8; 32],
    rng: &mut R,
) -> Result<Vec<u8>, StoreError> {
    let temp = dir.join(random_name(rng, TEMP_EXTENSION));
    let result: Result<Vec<u8>, StoreError> = (|| {
        let mut conn = conn::open_keyed(&temp, key, true)?;
        migrate(&mut conn, MIGRATIONS)?;
        conn.close().map_err(|(_, error)| StoreError::from(error))?;
        Ok(fs::read(&temp)?)
    })();
    remove_if_exists(&temp)?;
    for side in side_files(&temp) {
        remove_if_exists(&side)?;
    }
    let head = result?;
    if !(head.len() as u64).is_multiple_of(PAGE_LEN) {
        return Err(StoreError::Corrupt);
    }
    Ok(head)
}

/// Створює файл довжини `file_len`: заголовок бази і випадкові байти до кінця.
fn create_file<R: CryptoRng + ?Sized>(
    path: &Path,
    head: &[u8],
    file_len: u64,
    rng: &mut R,
    written: &mut dyn FnMut(u64),
) -> Result<(), StoreError> {
    let tail = file_len
        .checked_sub(head.len() as u64)
        .ok_or(StoreError::InvalidArgument("file_len"))?;
    let mut file = File::create_new(path)?;
    file.write_all(head)?;
    if !head.is_empty() {
        written(head.len() as u64);
    }
    write_random(&mut file, tail, rng, written)?;
    file.sync_all()?;
    Ok(())
}

/// Каталог профілів: рівно два файли `*.qdb` однакової довжини і файл слотів.
#[derive(Debug)]
pub struct ProfileDir {
    path: PathBuf,
    files: [PathBuf; 2],
}

impl ProfileDir {
    /// Чи є в каталозі завершений профіль: файл слотів пишеться останнім (див. [`Self::create`]), тож
    /// його наявність означає, що створення завершилося. Вмісту не читає.
    #[must_use]
    pub fn is_created(path: &Path) -> bool {
        path.join(SLOTS_NAME).is_file()
    }

    /// Створює каталог: файл профілю `Normal`, другий файл із випадкових байтів, файл слотів.
    /// Файл слотів пишеться останнім, тому незавершене створення видно за його відсутністю.
    ///
    /// # Помилки
    ///
    /// [`StoreError::BadDirectory`], якщо каталог уже містить профілі, [`StoreError::Io`],
    /// [`StoreError::Sql`].
    pub fn create<R: CryptoRng + ?Sized>(
        path: &Path,
        normal: &ProfileKey,
        size: ProfileSize,
        slots: &SlotFile,
        rng: &mut R,
    ) -> Result<Self, StoreError> {
        Self::create_with_progress(path, normal, size, slots, rng, &mut |_, _| {})
    }

    /// Те саме, що [`Self::create`], але після кожної записаної порції кличе `progress(записано, усього)`:
    /// обидва файли разом — 2·`S` байтів, тож на десктопі (`S` = 2 ГіБ) запис триває хвилини, і інтерфейс
    /// показує поступ (вимога Я2 `docs/plan-ui.md`).
    ///
    /// # Помилки
    ///
    /// Ті самі, що в [`Self::create`].
    pub fn create_with_progress<R: CryptoRng + ?Sized>(
        path: &Path,
        normal: &ProfileKey,
        size: ProfileSize,
        slots: &SlotFile,
        rng: &mut R,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<Self, StoreError> {
        Self::create_inner(
            path,
            normal.as_bytes(),
            size.file_len(),
            &slots.to_bytes(),
            rng,
            progress,
        )
    }

    fn create_inner<R: CryptoRng + ?Sized>(
        path: &Path,
        key: &[u8; 32],
        file_len: u64,
        slots: &[u8],
        rng: &mut R,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<Self, StoreError> {
        if !file_len.is_multiple_of(PAGE_LEN) {
            return Err(StoreError::InvalidArgument("file_len"));
        }
        fs::create_dir_all(path)?;
        if path.join(SLOTS_NAME).exists() {
            return Err(StoreError::BadDirectory);
        }
        // Без файлу слотів попереднє створення не завершилось: його файли нічого не містять.
        for entry in fs::read_dir(path)? {
            let entry = entry?.path();
            let extension = entry.extension().and_then(|value| value.to_str());
            if matches!(extension, Some(EXTENSION | TEMP_EXTENSION)) {
                fs::remove_file(entry)?;
            }
        }
        let first = path.join(file_name(key));
        let second = path.join(random_name(rng, EXTENSION));
        let head = build_head(path, key, rng)?;
        let total = file_len.saturating_mul(2);
        let mut done = 0u64;
        let mut written = |count: u64| {
            done = done.saturating_add(count);
            progress(done, total);
        };
        create_file(&first, &head, file_len, rng, &mut written)?;
        create_file(&second, &[], file_len, rng, &mut written)?;
        sync_dir(path)?;
        let dir = Self {
            path: path.to_path_buf(),
            files: [first, second],
        };
        dir.write_slots_bytes(slots, rng)?;
        Ok(dir)
    }

    /// Відкриває наявний каталог: перевіряє склад і добирає коротший файл випадковими байтами.
    /// Ключів не потребує і вмісту баз не читає.
    ///
    /// # Помилки
    ///
    /// [`StoreError::BadDirectory`] за іншого складу каталогу або недопустимої довжини,
    /// [`StoreError::Io`].
    pub fn open<R: CryptoRng + ?Sized>(path: &Path, rng: &mut R) -> Result<Self, StoreError> {
        if !path.join(SLOTS_NAME).is_file() {
            return Err(StoreError::BadDirectory);
        }
        let mut found = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?.path();
            match entry.extension().and_then(|value| value.to_str()) {
                Some(EXTENSION) => found.push(entry),
                Some(TEMP_EXTENSION) => fs::remove_file(entry)?,
                _ => {}
            }
        }
        let files: [PathBuf; 2] = found.try_into().map_err(|_| StoreError::BadDirectory)?;
        let lens = [
            fs::metadata(&files[0])?.len(),
            fs::metadata(&files[1])?.len(),
        ];
        let file_len = lens[0].max(lens[1]);
        if !file_len.is_multiple_of(PAGE_LEN) || !Self::length_allowed(file_len) {
            return Err(StoreError::BadDirectory);
        }
        for (file, len) in files.iter().zip(lens) {
            if len < file_len {
                let mut handle = File::options().append(true).open(file)?;
                write_random(&mut handle, file_len - len, rng, &mut |_| {})?;
                handle.sync_all()?;
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
            files,
        })
    }

    #[cfg(not(feature = "test-support"))]
    const fn length_allowed(file_len: u64) -> bool {
        ProfileSize::from_file_len(file_len).is_some()
    }

    #[cfg(feature = "test-support")]
    const fn length_allowed(file_len: u64) -> bool {
        file_len > 0
    }

    /// Довжина кожного з двох файлів.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Io`].
    pub fn file_len(&self) -> Result<u64, StoreError> {
        Ok(fs::metadata(&self.files[0])?.len())
    }

    /// Читає файл слотів.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Io`], [`StoreError::Crypto`].
    pub fn read_slots(&self) -> Result<SlotFile, StoreError> {
        Ok(SlotFile::from_bytes(&fs::read(
            self.path.join(SLOTS_NAME),
        )?)?)
    }

    /// Записує файл слотів атомарно: тимчасовий файл, fsync, перейменування, fsync каталогу.
    ///
    /// # Помилки
    ///
    /// [`StoreError::Io`].
    pub fn write_slots<R: CryptoRng + ?Sized>(
        &self,
        slots: &SlotFile,
        rng: &mut R,
    ) -> Result<(), StoreError> {
        self.write_slots_bytes(&slots.to_bytes(), rng)
    }

    fn write_slots_bytes<R: CryptoRng + ?Sized>(
        &self,
        slots: &[u8],
        rng: &mut R,
    ) -> Result<(), StoreError> {
        let temp = self.path.join(random_name(rng, TEMP_EXTENSION));
        let mut file = File::create_new(&temp)?;
        file.write_all(slots)?;
        file.sync_all()?;
        // Час файлу слотів — той самий, що в файлів профілю, а не момент додавання PIN (ADR-0077).
        file.set_times(times_of(&self.files[0])?)?;
        drop(file);
        failpoint::hit("slots:before_rename");
        fs::rename(&temp, self.path.join(SLOTS_NAME))?;
        sync_dir(&self.path)?;
        failpoint::hit("slots:after_rename");
        Ok(())
    }

    fn other_file(&self, active: &[u8; 32]) -> Result<&Path, StoreError> {
        let active = self.path.join(file_name(active));
        match &self.files {
            [first, second] if *first == active => Ok(second),
            [first, second] if *second == active => Ok(first),
            _ => Err(StoreError::NoProfile),
        }
    }

    /// Ім'я запасного файлу — того, що не відкривається ключем `active`: 16 байтів, які запис `Duress`
    /// зберігає як підказку (ADR-0096).
    ///
    /// # Помилки
    ///
    /// [`StoreError::NoProfile`], якщо `active` не відкриває жодного файлу каталогу;
    /// [`StoreError::BadDirectory`], якщо ім'я файлу не має очікуваного вигляду.
    pub fn spare_name(&self, active: &ProfileKey) -> Result<[u8; SPARE_LEN], StoreError> {
        name_bytes(self.other_file(active.as_bytes())?)
    }

    /// Забирає запасний файл під профіль `Duress` (ADR-0096). Викликається після того, як файл слотів
    /// із новим записом записано (точка фіксації), — сесією `Normal` одразу, або сесією `Duress` під
    /// час відкриття, якщо збій перервав заміну. Кроки:
    /// 1. початок файлу (1 МіБ) затирається випадковими байтами: старий decoy, якщо був,
    ///    знищено, а зовні файл виглядає як і раніше;
    /// 2. на початок пишеться порожня база під ключем `duress`;
    /// 3. файл перейменовується за ключем `duress`.
    ///
    /// Час файлу лишається тим самим (ADR-0077). Повторний виклик після збою на будь-якому кроці
    /// безпечний: поки ім'я не змінене, кроки 1–2 повторюються спочатку. Якщо файл із ключем `duress`
    /// уже є, нічого не робить.
    ///
    /// # Помилки
    ///
    /// [`StoreError::NoProfile`], якщо немає ні файлу ключа `duress`, ні файлу з іменем `spare`.
    pub fn take_spare<R: CryptoRng + ?Sized>(
        &mut self,
        spare: &[u8; SPARE_LEN],
        duress: &ProfileKey,
        rng: &mut R,
    ) -> Result<(), StoreError> {
        self.take_spare_inner(spare, duress.as_bytes(), rng)
    }

    fn take_spare_inner<R: CryptoRng + ?Sized>(
        &mut self,
        spare: &[u8; SPARE_LEN],
        duress: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), StoreError> {
        let target = self.path.join(file_name(duress));
        if self.files.contains(&target) {
            return Ok(());
        }
        let source = self.path.join(name_of(spare, EXTENSION));
        let position = self.files.iter().position(|file| *file == source);
        let position = position.ok_or(StoreError::NoProfile)?;

        let times = times_of(&source)?;
        let mut file = File::options().write(true).open(&source)?;
        scrub_head(&mut file, rng)?;
        failpoint::hit("takeover:after_scrub");
        let head = build_head(&self.path, duress, rng)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&head)?;
        file.sync_all()?;
        file.set_times(times)?;
        drop(file);
        failpoint::hit("takeover:after_head");

        fs::rename(&source, &target)?;
        sync_dir(&self.path)?;
        failpoint::hit("takeover:after_rename");
        self.files[position] = target;
        Ok(())
    }

    /// Затирає запасний файл, як у щойно створеному профілі: початок — випадковими байтами, ім'я —
    /// випадкове. Так звільняється decoy записів `Duress`, яких запис `Normal` не знав (файл слотів до
    /// ADR-0096), коли перший новий додатковий PIN — `Nuke`. Час файлу лишається тим самим.
    ///
    /// # Помилки
    ///
    /// [`StoreError::NoProfile`], якщо `active` не відкриває жодного файлу каталогу.
    pub fn scrub_spare<R: CryptoRng + ?Sized>(
        &mut self,
        active: &ProfileKey,
        rng: &mut R,
    ) -> Result<(), StoreError> {
        self.scrub_spare_inner(active.as_bytes(), rng)
    }

    fn scrub_spare_inner<R: CryptoRng + ?Sized>(
        &mut self,
        active: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), StoreError> {
        let source = self.other_file(active)?.to_path_buf();
        let times = times_of(&source)?;
        let mut file = File::options().write(true).open(&source)?;
        scrub_head(&mut file, rng)?;
        file.set_times(times)?;
        drop(file);
        let target = self.path.join(random_name(rng, EXTENSION));
        fs::rename(&source, &target)?;
        sync_dir(&self.path)?;
        let position = self.files.iter().position(|file| *file == source);
        self.files[position.ok_or(StoreError::BadDirectory)?] = target;
        Ok(())
    }

    /// Відкриває сховище профілю. Інший файл не відкривається й не читається.
    ///
    /// # Помилки
    ///
    /// [`StoreError::NoProfile`], якщо для цього ключа немає файлу: так буває, наприклад, для
    /// `Nuke`. [`StoreError::Corrupt`], [`StoreError::SchemaTooNew`], [`StoreError::Pragma`],
    /// [`StoreError::Sql`].
    pub fn open_store(
        &self,
        key: &ProfileKey,
        limits: Limits,
        now: u64,
    ) -> Result<Store, StoreError> {
        self.open_store_inner(key.as_bytes(), limits, now)
    }

    fn open_store_inner(
        &self,
        key: &[u8; 32],
        limits: Limits,
        now: u64,
    ) -> Result<Store, StoreError> {
        let other = self.other_file(key)?;
        let active = self.path.join(file_name(key));
        Store::open_at(&active, Some(other), key, limits, MIGRATIONS, now)
    }

    /// Знищує каталог: перезаписує файл слотів і початок кожного файлу нулями, потім видаляє все.
    /// Повний перезапис не виконується: на 4 ГіБ він не вклався б у вимогу «менше за секунду», а на
    /// флеш-пам'яті все одно не гарантує стирання. Покладатися слід на знищення pepper, порядок
    /// належить `qrier-core` (ADR-0013).
    ///
    /// # Помилки
    ///
    /// [`StoreError::Io`].
    pub fn wipe(self) -> Result<(), StoreError> {
        let slots = self.path.join(SLOTS_NAME);
        let len = fs::metadata(&slots).map_or(0, |metadata| metadata.len());
        let mut file = File::options().write(true).open(&slots)?;
        file.write_all(&vec![
            0u8;
            usize::try_from(len)
                .map_err(|_| StoreError::Corrupt)?
        ])?;
        file.sync_all()?;
        drop(file);
        fs::remove_file(&slots)?;

        for path in &self.files {
            let len = fs::metadata(path)?.len().min(WIPE_HEAD);
            let mut file = File::options().write(true).open(path)?;
            file.write_all(&vec![
                0u8;
                usize::try_from(len)
                    .map_err(|_| StoreError::Corrupt)?
            ])?;
            file.sync_all()?;
            drop(file);
            fs::remove_file(path)?;
            for side in side_files(path) {
                remove_if_exists(&side)?;
            }
        }
        sync_dir(&self.path)
    }
}

#[cfg(feature = "test-support")]
impl ProfileDir {
    /// Створює каталог із довільною довжиною файлу, сирим ключем і випадковим файлом слотів. Малі
    /// файли потрібні тестам і симулятору: 100 вузлів по 2·256 МіБ не вмістилися б на диск.
    ///
    /// # Помилки
    ///
    /// Як [`Self::create`].
    pub fn create_raw<R: CryptoRng + ?Sized>(
        path: &Path,
        key: &[u8; 32],
        file_len: u64,
        rng: &mut R,
    ) -> Result<Self, StoreError> {
        Self::create_raw_with_progress(path, key, file_len, rng, &mut |_, _| {})
    }

    /// Те саме, що [`Self::create_raw`], з поступом, як [`Self::create_with_progress`].
    ///
    /// # Помилки
    ///
    /// Як [`Self::create`].
    pub fn create_raw_with_progress<R: CryptoRng + ?Sized>(
        path: &Path,
        key: &[u8; 32],
        file_len: u64,
        rng: &mut R,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<Self, StoreError> {
        let mut slots = vec![0u8; SlotFile::LEN];
        rng.fill_bytes(&mut slots);
        Self::create_inner(path, key, file_len, &slots, rng, progress)
    }

    /// Те саме, що [`Self::open_store`], із сирим ключем.
    ///
    /// # Помилки
    ///
    /// Як [`Self::open_store`].
    pub fn open_store_raw(
        &self,
        key: &[u8; 32],
        limits: Limits,
        now: u64,
    ) -> Result<Store, StoreError> {
        self.open_store_inner(key, limits, now)
    }

    /// Те саме, що [`Self::take_spare`], із сирим ключем.
    ///
    /// # Помилки
    ///
    /// Як [`Self::take_spare`].
    pub fn take_spare_raw<R: CryptoRng + ?Sized>(
        &mut self,
        spare: &[u8; SPARE_LEN],
        duress: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), StoreError> {
        self.take_spare_inner(spare, duress, rng)
    }

    /// Те саме, що [`Self::scrub_spare`], із сирим ключем.
    ///
    /// # Помилки
    ///
    /// Як [`Self::scrub_spare`].
    pub fn scrub_spare_raw<R: CryptoRng + ?Sized>(
        &mut self,
        active: &[u8; 32],
        rng: &mut R,
    ) -> Result<(), StoreError> {
        self.scrub_spare_inner(active, rng)
    }

    /// Те саме, що [`Self::spare_name`], із сирим ключем.
    ///
    /// # Помилки
    ///
    /// Як [`Self::spare_name`].
    pub fn spare_name_raw(&self, active: &[u8; 32]) -> Result<[u8; SPARE_LEN], StoreError> {
        name_bytes(self.other_file(active)?)
    }

    /// Шляхи обох файлів.
    #[must_use]
    pub const fn files(&self) -> &[PathBuf; 2] {
        &self.files
    }

    /// Шлях файлу, який відкриває цей ключ.
    #[must_use]
    pub fn path_of(&self, key: &[u8; 32]) -> PathBuf {
        self.path.join(file_name(key))
    }
}

/// Час зміни й доступу файлу `path`, щоб поставити його іншому файлу профілю (ADR-0077).
fn times_of(path: &Path) -> Result<FileTimes, StoreError> {
    let metadata = fs::metadata(path)?;
    Ok(FileTimes::new()
        .set_modified(metadata.modified()?)
        .set_accessed(metadata.accessed()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_size_round_trips_through_its_length() {
        for size in [
            ProfileSize::M256,
            ProfileSize::M512,
            ProfileSize::G1,
            ProfileSize::G2,
            ProfileSize::G4,
        ] {
            assert_eq!(ProfileSize::from_file_len(size.file_len()), Some(size));
        }
        assert_eq!(ProfileSize::PHONE.file_len(), 256 * MIB);
        assert_eq!(ProfileSize::DESKTOP.file_len(), 2048 * MIB);
        assert_eq!(ProfileSize::from_file_len(0), None);
        assert_eq!(ProfileSize::from_file_len(300 * MIB), None);
        assert_eq!(ProfileSize::from_file_len(256 * MIB + 1), None);
    }

    #[test]
    fn file_name_depends_on_the_key_and_does_not_contain_it() {
        let first = file_name(&[1u8; 32]);
        assert_ne!(first, file_name(&[2u8; 32]));
        assert_eq!(first.len(), 32 + 4);
        assert!(first.ends_with(".qdb"));
        assert!(!first.contains("0101"));
    }
}
