//! Сховище секретів профілю Qrier: pepper PIN-слотів і власний ключ тегів першого контакту (ADR-0072).
//!
//! Pepper за архітектурою живе в keystore ОС (ADR-0013), а не поруч із профілем: хто скопіює і
//! профіль, і pepper, той перебирає PIN офлайн з обмеженням лише Argon2id. Механізми:
//! - **Windows** — DPAPI (`CryptProtectData`, область користувача): шифрований блоб у файлі поза
//!   каталогом профілю; розшифрувати його може лише той самий користувач Windows;
//! - **Linux** — служба Secret Service (gnome-keyring, KeePassXC, KWallet) через D-Bus сеансу,
//!   сеанс `plain`, власний клієнт поверх `zbus`; замкнену колекцію відмикає запит (`Prompt`). Без
//!   сеансу D-Bus чи служби [`system`] відмовляє;
//! - **запасний файл** 0600 — лише явно ([`insecure_file`]), з попередженням, як ADR-0061. Тихого
//!   переходу з keystore на файл немає.
//!
//! ```
//! use qrier_keystore::{Kind, SECRETS_LEN, Secrets, SecretStore, insecure_file};
//!
//! let dir = std::env::temp_dir().join(format!("qrier-keystore-doc-{}", std::process::id()));
//! let _ = std::fs::remove_file(&dir);
//! let store = insecure_file(&dir);
//! assert_eq!(store.kind(), Kind::InsecureFile);
//! store.save(&Secrets::from_bytes(&[7; SECRETS_LEN])).unwrap();
//! assert_eq!(store.load().unwrap().pepper(), &[7; 32]);
//! store.destroy().unwrap();
//! assert!(store.load().is_err());
//! ```

#![cfg_attr(not(windows), forbid(unsafe_code))]
#![deny(missing_docs)]

#[cfg(windows)]
mod dpapi;
#[cfg(all(target_os = "linux", feature = "secret-service"))]
mod secret_service;

use core::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

/// Довжина секретів профілю: pepper і ключ тегів першого контакту.
pub const SECRETS_LEN: usize = 64;

/// Секрети профілю.
pub struct Secrets {
    bytes: Zeroizing<[u8; SECRETS_LEN]>,
}

impl Secrets {
    /// Секрети з pepper і ключа тегів першого контакту.
    #[must_use]
    pub fn new(pepper: &[u8; 32], first_contact: &[u8; 32]) -> Self {
        let mut bytes = Zeroizing::new([0; SECRETS_LEN]);
        bytes[..32].copy_from_slice(pepper);
        bytes[32..].copy_from_slice(first_contact);
        Self { bytes }
    }

    /// Секрети з 64 байтів.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; SECRETS_LEN]) -> Self {
        Self {
            bytes: Zeroizing::new(*bytes),
        }
    }

    /// Pepper PIN-слотів.
    #[must_use]
    pub fn pepper(&self) -> &[u8; 32] {
        self.bytes[..32].try_into().unwrap_or(&[0; 32])
    }

    /// Власний ключ тегів першого контакту.
    #[must_use]
    pub fn first_contact(&self) -> &[u8; 32] {
        self.bytes[32..].try_into().unwrap_or(&[0; 32])
    }

    fn as_bytes(&self) -> &[u8; SECRETS_LEN] {
        &self.bytes
    }
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secrets(..)")
    }
}

/// Механізм сховища.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Windows DPAPI.
    Dpapi,
    /// Служба Secret Service через D-Bus сеансу (Linux).
    SecretService,
    /// Android Keystore: секрети загорнуті ключем Keystore, адаптер — у `qrier-ffi` (гілка `ffi`).
    AndroidKeystore,
    /// Запасний файл 0600: захищений лише правами файлової системи.
    InsecureFile,
}

impl Kind {
    /// Чи захищено секрети лише правами файлу. Інтерфейс і CLI мають тоді показати попередження.
    #[must_use]
    pub const fn is_insecure(self) -> bool {
        matches!(self, Self::InsecureFile)
    }
}

/// Помилка сховища секретів.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeystoreError {
    /// Введення або виведення.
    Io(io::Error),
    /// Keystore ОС на цій платформі недоступний; текст пояснює, що робити.
    Unavailable(&'static str),
    /// Записані секрети пошкоджені або мають іншу довжину.
    Corrupt,
    /// Секрети вже записано: перезапис не дозволено.
    Exists,
    /// Секретів немає.
    Missing,
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "введення або виведення: {error}"),
            Self::Unavailable(text) => f.write_str(text),
            Self::Corrupt => f.write_str("секрети профілю пошкоджені"),
            Self::Exists => f.write_str("секрети профілю вже записано"),
            Self::Missing => f.write_str("секретів профілю немає"),
        }
    }
}

impl std::error::Error for KeystoreError {}

impl From<io::Error> for KeystoreError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::AlreadyExists => Self::Exists,
            io::ErrorKind::NotFound => Self::Missing,
            _ => Self::Io(error),
        }
    }
}

/// Сховище секретів одного профілю.
pub trait SecretStore {
    /// Механізм.
    fn kind(&self) -> Kind;

    /// Читає секрети.
    ///
    /// # Помилки
    ///
    /// [`KeystoreError::Missing`], [`KeystoreError::Corrupt`], [`KeystoreError::Io`].
    fn load(&self) -> Result<Secrets, KeystoreError>;

    /// Записує секрети вперше; наявні не перезаписуються.
    ///
    /// # Помилки
    ///
    /// [`KeystoreError::Exists`], [`KeystoreError::Io`].
    fn save(&self, secrets: &Secrets) -> Result<(), KeystoreError>;

    /// Знищує секрети: першим кроком стирання профілю й `Nuke` (вимоги 4 і 11 `docs/plan-core.md`).
    ///
    /// # Помилки
    ///
    /// [`KeystoreError::Io`]. Відсутні секрети — не помилка.
    fn destroy(&self) -> Result<(), KeystoreError>;
}

/// Keystore ОС для секретів профілю. Під Windows `path` — файл DPAPI-блоба поза каталогом профілю; під
/// Linux — ключ елемента в Secret Service (абсолютний шлях як атрибут), файла немає.
///
/// # Помилки
///
/// [`KeystoreError::Unavailable`], якщо keystore ОС недоступний (немає сеансу D-Bus чи служби Secret
/// Service) або на цій платформі не підтримується: тоді лише явний [`insecure_file`].
pub fn system(path: &Path) -> Result<Box<dyn SecretStore>, KeystoreError> {
    #[cfg(windows)]
    {
        Ok(Box::new(dpapi::DpapiStore::new(path)))
    }
    #[cfg(all(target_os = "linux", feature = "secret-service"))]
    {
        Ok(Box::new(secret_service::connect(path)?))
    }
    #[cfg(not(any(windows, all(target_os = "linux", feature = "secret-service"))))]
    {
        let _ = path;
        Err(KeystoreError::Unavailable(
            "keystore ОС на цій платформі ще не підтримується; секрети можна зберегти лише у файлі \
             явним прапорцем --insecure-secrets-file, із попередженням",
        ))
    }
}

/// Запасний файл секретів: 64 байти, права 0600, без перезапису (ADR-0061, ADR-0072). Хто скопіює цей
/// файл разом із профілем, перебирає PIN офлайн.
#[must_use]
pub fn insecure_file(path: &Path) -> FileStore {
    FileStore {
        path: path.to_path_buf(),
    }
}

/// Запасний файл секретів.
#[derive(Clone, Debug)]
pub struct FileStore {
    path: PathBuf,
}

impl SecretStore for FileStore {
    fn kind(&self) -> Kind {
        Kind::InsecureFile
    }

    fn load(&self) -> Result<Secrets, KeystoreError> {
        let bytes = Zeroizing::new(fs::read(&self.path)?);
        let exact: &[u8; SECRETS_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| KeystoreError::Corrupt)?;
        Ok(Secrets::from_bytes(exact))
    }

    fn save(&self, secrets: &Secrets) -> Result<(), KeystoreError> {
        write_new(&self.path, secrets.as_bytes())
    }

    fn destroy(&self) -> Result<(), KeystoreError> {
        destroy_file(&self.path)
    }
}

/// Пише новий файл із правами 0600 на Unix; наявний не чіпається.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), KeystoreError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Перезаписує файл нулями й видаляє. Відсутній файл — не помилка.
fn destroy_file(path: &Path) -> Result<(), KeystoreError> {
    let len = match fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(KeystoreError::Io(error)),
    };
    {
        let mut file = fs::OpenOptions::new().write(true).open(path)?;
        file.write_all(&vec![0; usize::try_from(len).unwrap_or(SECRETS_LEN)])?;
        file.sync_all()?;
    }
    fs::remove_file(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("qrier-keystore-{name}-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        path
    }

    #[test]
    fn file_store_round_trips_and_refuses_to_overwrite() {
        let path = temp("round");
        let store = insecure_file(&path);
        assert!(matches!(store.load(), Err(KeystoreError::Missing)));
        let secrets = Secrets::new(&[1; 32], &[2; 32]);
        store.save(&secrets).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.pepper(), &[1; 32]);
        assert_eq!(loaded.first_contact(), &[2; 32]);
        assert!(matches!(
            store.save(&Secrets::new(&[3; 32], &[4; 32])),
            Err(KeystoreError::Exists)
        ));
        assert_eq!(store.load().unwrap().pepper(), &[1; 32], "не перезаписано");
        assert!(store.kind().is_insecure());
        store.destroy().unwrap();
    }

    #[test]
    fn destroy_removes_the_file_and_tolerates_absence() {
        let path = temp("destroy");
        let store = insecure_file(&path);
        store.save(&Secrets::new(&[5; 32], &[6; 32])).unwrap();
        store.destroy().unwrap();
        assert!(!path.exists());
        store.destroy().unwrap();
    }

    #[test]
    fn wrong_length_is_corrupt() {
        let path = temp("corrupt");
        fs::write(&path, [0; SECRETS_LEN - 1]).unwrap();
        assert!(matches!(
            insecure_file(&path).load(),
            Err(KeystoreError::Corrupt)
        ));
        fs::write(&path, [0; SECRETS_LEN + 1]).unwrap();
        assert!(matches!(
            insecure_file(&path).load(),
            Err(KeystoreError::Corrupt)
        ));
        fs::remove_file(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn file_is_readable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp("mode");
        insecure_file(&path)
            .save(&Secrets::new(&[0; 32], &[0; 32]))
            .unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_file(&path).unwrap();
    }

    #[cfg(not(windows))]
    #[test]
    fn system_keystore_is_refused_without_a_silent_fallback() {
        let error = system(Path::new("/nonexistent")).err().unwrap();
        assert!(error.to_string().contains("--insecure-secrets-file"));
    }

    #[test]
    fn secrets_debug_hides_bytes() {
        assert_eq!(
            format!("{:?}", Secrets::new(&[9; 32], &[9; 32])),
            "Secrets(..)"
        );
    }
}
