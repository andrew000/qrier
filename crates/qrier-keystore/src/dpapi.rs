//! Windows DPAPI: секрети шифрує `CryptProtectData` в області поточного користувача, блоб лежить у
//! файлі поза каталогом профілю. Розшифрувати його може лише той самий користувач Windows на тій самій
//! машині (або з тим самим перенесеним профілем Windows).
//!
//! Модуль збирається лише під Windows. `just windows` перевіряє його `cargo check` і `clippy` без
//! лінкування; під час виконання його перевірено вручну release-бінарником на Windows-хості
//! (`docs/pr-core.md`).

use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{KeystoreError, Kind, SECRETS_LEN, SecretStore, Secrets, destroy_file, write_new};

/// Додаткова ентропія DPAPI: відрізняє наші блоби від чужих того самого користувача.
const ENTROPY: &[u8] = b"qrier keystore v1";

/// DPAPI-сховище одного профілю.
pub(crate) struct DpapiStore {
    path: PathBuf,
}

impl DpapiStore {
    pub(crate) fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
        }
    }
}

fn blob(bytes: &[u8]) -> Result<CRYPT_INTEGER_BLOB, KeystoreError> {
    Ok(CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(bytes.len()).map_err(|_| KeystoreError::Corrupt)?,
        pbData: bytes.as_ptr().cast_mut(),
    })
}

/// Копіює вихід DPAPI, занулює буфер Windows і лише тоді звільняє його. Після `CryptUnprotectData`
/// там лежать відкриті секрети, а `LocalFree` пам'ять не очищає (рішення власника 2026-11-10).
///
/// # Safety
///
/// `out` має бути щойно заповнений успішним викликом DPAPI: `pbData` вказує на `cbData` байтів,
/// виділених `LocalAlloc`.
unsafe fn take(out: &CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
    let len = usize::try_from(out.cbData).unwrap_or(0);
    // SAFETY: за умовою функції `pbData` вказує на `len` ініціалізованих байтів, якими володіємо ми.
    let buffer = unsafe { core::slice::from_raw_parts_mut(out.pbData, len) };
    let bytes = Zeroizing::new(buffer.to_vec());
    // Volatile-записи `zeroize`: компілятор не викине занулення перед звільненням.
    buffer.zeroize();
    // SAFETY: пам'ять виділила DPAPI через `LocalAlloc`; звільняється рівно один раз, після чого
    // `buffer` більше не використовується.
    unsafe { LocalFree(out.pbData.cast()) };
    bytes
}

impl SecretStore for DpapiStore {
    fn kind(&self) -> Kind {
        Kind::Dpapi
    }

    fn load(&self) -> Result<Secrets, KeystoreError> {
        let sealed = std::fs::read(&self.path)?;
        let input = blob(&sealed)?;
        let entropy = blob(ENTROPY)?;
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: усі вказівники або нульові, або вказують на живі блоби на час виклику; вихід
        // звільняє `take`.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                core::ptr::null_mut(),
                &entropy,
                core::ptr::null(),
                core::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(KeystoreError::Corrupt);
        }
        // SAFETY: виклик успішний, `out` заповнено DPAPI.
        let plain = unsafe { take(&out) };
        let exact: &[u8; SECRETS_LEN] = plain
            .as_slice()
            .try_into()
            .map_err(|_| KeystoreError::Corrupt)?;
        Ok(Secrets::from_bytes(exact))
    }

    fn save(&self, secrets: &Secrets) -> Result<(), KeystoreError> {
        let input = blob(secrets.as_bytes())?;
        let entropy = blob(ENTROPY)?;
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: як у `load`.
        let ok = unsafe {
            CryptProtectData(
                &input,
                core::ptr::null(),
                &entropy,
                core::ptr::null(),
                core::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(KeystoreError::Unavailable(
                "DPAPI відмовив зашифрувати секрети",
            ));
        }
        // SAFETY: виклик успішний, `out` заповнено DPAPI.
        let sealed = unsafe { take(&out) };
        write_new(&self.path, &sealed)
    }

    fn destroy(&self) -> Result<(), KeystoreError> {
        destroy_file(&self.path)
    }
}
