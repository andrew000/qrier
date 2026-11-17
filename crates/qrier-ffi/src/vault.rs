//! Сховище секретів профілю над Android Keystore (`docs/plan-ffi.md`, п. 3).
//!
//! Kotlin реалізує [`SecretVault`] (foreign trait UniFFI) ключем AES-256-GCM в `AndroidKeyStore`: StrongBox,
//! де він є, не прив'язаний до блокування екрана (відповідь власника 8). Rust-адаптер [`VaultStore`] реалізує
//! [`SecretStore`] ядра: загорнуті секрети лежать файлом у каталозі даних застосунку (`noBackupFilesDir`),
//! розгорнути їх можна лише ключем Keystore на цьому телефоні.
//!
//! Виклики [`SecretVault`] синхронні: ядро кличе сховище секретів із блокувального потоку tokio, а
//! Keystore на головному потоці Android викликати не можна.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use qrier_core::Zeroizing;
use qrier_keystore::{KeystoreError, Kind, SECRETS_LEN, SecretStore, Secrets};

use crate::error::VaultError;
use crate::types::VaultLevel;

/// Ключ Android Keystore, яким загортаються секрети профілю. Реалізація — на Kotlin; вона не тримає
/// посилання на `QrierNode` (інакше цикл посилань Rust ↔ Kotlin не звільниться).
#[uniffi::export(with_foreign)]
pub trait SecretVault: Send + Sync {
    /// Рівень ключа: StrongBox, TEE чи програмний (`KeyInfo.getSecurityLevel`); `Unavailable`, якщо
    /// Keystore недоступний зовсім.
    fn level(&self) -> VaultLevel;

    /// Створює ключ, якщо його ще немає.
    ///
    /// # Помилки
    ///
    /// [`VaultError`].
    fn create_key(&self) -> Result<(), VaultError>;

    /// Загортає байти ключем Keystore. Kotlin затирає свою копію `plain` одразу після шифрування.
    ///
    /// # Помилки
    ///
    /// [`VaultError`].
    fn wrap_secrets(&self, plain: Vec<u8>) -> Result<Vec<u8>, VaultError>;

    /// Розгортає. Kotlin затирає свій масив результату одразу після повернення в Rust.
    ///
    /// # Помилки
    ///
    /// [`VaultError`].
    fn unwrap_secrets(&self, wrapped: Vec<u8>) -> Result<Vec<u8>, VaultError>;

    /// Знищує ключ. Відсутній ключ — не помилка.
    ///
    /// # Помилки
    ///
    /// [`VaultError`].
    fn destroy_key(&self) -> Result<(), VaultError>;
}

/// Поступ створення профілю: скільки байтів файлу записано з усіх.
#[uniffi::export(with_foreign)]
pub trait CreateProgress: Send + Sync {
    /// Записано `done` байтів із `total`. Кличеться з блокувального потоку; реалізація не блокує.
    fn on_progress(&self, done: u64, total: u64);
}

/// Помилка Keystore для ядра. Текст іде лише в діагностику; на розблокуванні будь-яка помилка секретів —
/// `WrongPin` (ADR-0072).
fn keystore_error(error: VaultError) -> KeystoreError {
    KeystoreError::Io(io::Error::other(error.to_string()))
}

/// Секрети профілю, загорнуті ключем Android Keystore.
pub struct VaultStore {
    vault: Arc<dyn SecretVault>,
    path: PathBuf,
}

impl VaultStore {
    /// Сховище за шляхом файлу загорнутих секретів.
    ///
    /// # Помилки
    ///
    /// [`KeystoreError::Unavailable`], якщо Keystore недоступний.
    pub fn open(
        vault: Arc<dyn SecretVault>,
        path: &Path,
    ) -> Result<Box<dyn SecretStore>, KeystoreError> {
        if vault.level() == VaultLevel::Unavailable {
            return Err(KeystoreError::Unavailable("Android Keystore недоступний"));
        }
        Ok(Box::new(Self {
            vault,
            path: path.to_path_buf(),
        }))
    }
}

impl SecretStore for VaultStore {
    fn kind(&self) -> Kind {
        Kind::AndroidKeystore
    }

    fn load(&self) -> Result<Secrets, KeystoreError> {
        let wrapped = fs::read(&self.path)?;
        let plain = Zeroizing::new(self.vault.unwrap_secrets(wrapped).map_err(keystore_error)?);
        let exact: &[u8; SECRETS_LEN] = plain
            .as_slice()
            .try_into()
            .map_err(|_| KeystoreError::Corrupt)?;
        Ok(Secrets::from_bytes(exact))
    }

    fn save(&self, secrets: &Secrets) -> Result<(), KeystoreError> {
        if self.path.exists() {
            return Err(KeystoreError::Exists);
        }
        self.vault.create_key().map_err(keystore_error)?;
        // Байти для Kotlin: після виклику UniFFI звільняє вектор, і аллокатор містка його затирає.
        let mut plain = Zeroizing::new(Vec::with_capacity(SECRETS_LEN));
        plain.extend_from_slice(secrets.pepper());
        plain.extend_from_slice(secrets.first_contact());
        let wrapped = self
            .vault
            .wrap_secrets(core::mem::take(&mut *plain))
            .map_err(keystore_error)?;
        write_new(&self.path, &wrapped)
    }

    fn destroy(&self) -> Result<(), KeystoreError> {
        match fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(KeystoreError::Io(error)),
        }
        // Без ключа загорнутого не розгорнути, навіть якщо флеш-пам'ять зберегла старі блоки файлу.
        self.vault.destroy_key().map_err(keystore_error)
    }
}

/// Пише новий файл із правами 0600; наявний не чіпається.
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
