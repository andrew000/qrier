//! Заморожені мітки часу файлів і каталогів профілю (ADR-0077, ревізія 2026-11-19, знахідка №16).
//!
//! Кожному файлу профілю, файлу слотів і самому каталогу профілю ставиться той самий момент — момент створення
//! профілю: час зміни, час доступу, а на Windows ще й час створення (його Провідник показує у властивостях
//! без особливих засобів). Так ні мітки, ні їхній порядок не видають, котрий із двох файлів `.qdb` створено
//! другим чи коли профілем користувалися.
//!
//! На Linux і Android час народження файла (`btime`, `statx`) змінити через API не можна; це записано в
//! моделі загроз (`ARCHITECTURE.md`).

use std::fs::{self, File, FileTimes};
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::StoreError;
use crate::profile::SLOTS_NAME;

/// Момент `seconds` секунд Unix як [`SystemTime`].
#[must_use]
pub fn moment(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

/// Ставить файлу чи каталогу `path` усі мітки часу, які дозволяє ОС, рівними `time`: зміна й доступ скрізь,
/// створення — на Windows.
///
/// # Помилки
///
/// [`StoreError::Io`], якщо файл не відкрився або ОС відмовила.
pub fn freeze(path: &Path, time: SystemTime) -> Result<(), StoreError> {
    let times = FileTimes::new().set_modified(time).set_accessed(time);
    #[cfg(windows)]
    let times = {
        use std::os::windows::fs::FileTimesExt;
        times.set_created(time)
    };
    open_for_times(path)?.set_times(times)?;
    Ok(())
}

/// Дескриптор, через який можна змінити мітки часу, не змінюючи вмісту.
fn open_for_times(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Лише право змінювати атрибути; каталог відкривається тільки з FILE_FLAG_BACKUP_SEMANTICS.
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        File::options()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        // `futimens` власнику файлу дозволено й на дескрипторі лише для читання — так відкриваються каталоги.
        if path.is_dir() {
            File::open(path)
        } else {
            File::options().write(true).open(path)
        }
    }
}

/// Заморожує файли профілю навколо `path`: сам `path`, `other`, їхні журнали SQLite (`-wal`, `-shm`,
/// `-journal`), файл слотів і каталог профілю, якщо поруч є файл слотів (тобто це каталог профілю, а не
/// довільний каталог із тестовою базою). Чого немає, те пропускається.
///
/// # Помилки
///
/// [`StoreError::Io`].
pub(crate) fn freeze_profile(
    path: &Path,
    other: Option<&Path>,
    time: SystemTime,
) -> Result<(), StoreError> {
    let mut paths = vec![path.to_path_buf()];
    // Доданий під час роботи другий профіль перейменовує другий файл (ADR-0096, ADR-0098), тож старого імені
    // вже може не бути: такий файл заморожено раніше.
    paths.extend(other.map(Path::to_path_buf));
    for base in paths.clone() {
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut name = base.as_os_str().to_owned();
            name.push(suffix);
            paths.push(name.into());
        }
    }
    let dir = path.parent();
    if let Some(dir) = dir {
        paths.push(dir.join(SLOTS_NAME));
    }
    for path in paths.iter().filter(|path| path.exists()) {
        freeze(path, time)?;
    }
    // Каталог — останнім: заморожування файлів його не змінює, а створення й перейменування вже позаду.
    if let Some(dir) = dir
        && dir.join(SLOTS_NAME).exists()
    {
        freeze(dir, time)?;
    }
    Ok(())
}

/// Заморожує все в каталозі профілю `dir` і сам каталог моментом файлу слотів (він уже заморожений). Для
/// операцій, що створюють і перейменовують файли посеред роботи: запис файлу слотів, заміна другого профілю.
///
/// # Помилки
///
/// [`StoreError::Io`].
pub fn refreeze_dir(dir: &Path) -> Result<(), StoreError> {
    let time = fs::metadata(dir.join(SLOTS_NAME))?.modified()?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            freeze(&entry.path(), time)?;
        }
    }
    freeze(dir, time)
}

/// Заморожений момент профілю в каталозі `dir` — час зміни файлу слотів (ADR-0077).
///
/// # Помилки
///
/// [`StoreError::Io`], якщо файлу слотів немає.
pub fn frozen_time(dir: &Path) -> Result<SystemTime, StoreError> {
    Ok(fs::metadata(dir.join(SLOTS_NAME))?.modified()?)
}
