//! Linux: служба Secret Service (`org.freedesktop.secrets`, gnome-keyring, KeePassXC, KWallet) через
//! власний клієнт поверх `zbus` (рішення власника 2026-11-10, ADR-0072).
//!
//! Сеанс відкривається з алгоритмом `plain`: D-Bus сеансу — локальний сокет того самого користувача, і
//! шифрування сеансу нічого не додає проти того, хто й так може спитати keyring. Тому криптокрейтів
//! тут немає. Секрети лежать одним елементом із атрибутами `application = qrier` і
//! `qrier-secrets = <абсолютний шлях>`.
//!
//! - Замкнений елемент або колекція відмикаються через `Unlock`; якщо служба повертає запит
//!   (`Prompt`), викликається `Prompt` і чекається сигнал `Completed` не довше [`PROMPT_TIMEOUT`].
//!   Відхилений запит — відмова, не тихий перехід на файл.
//! - Немає сеансу D-Bus або служби — [`KeystoreError::Unavailable`] з порадою про
//!   `--insecure-secrets-file`.
//!
//! `zbus` 6 лише асинхронний, а [`SecretStore`] синхронний. Тому кожен виклик іде в окремому потоці з
//! власним рантаймом `tokio`: так його можна кликати й зсередини чужого рантайму (рантайм інтерфейсу).
//!
//! Обмеження: байти секрету проходять через буфери повідомлень `zbus`, які ми не занулюємо.

use core::future::Future;
use core::pin::Pin;
use core::time::Duration;
use std::collections::HashMap;
use std::io;
use std::path::Path;

use futures_core::Stream;
use zbus::Connection;
use zbus::proxy;
use zbus::{ObjectPath, OwnedObjectPath, OwnedVariant, Variant};
use zeroize::{Zeroize, Zeroizing};

use crate::{KeystoreError, Kind, SECRETS_LEN, SecretStore, Secrets};

/// Скільки чекати, доки користувач відповість на запит розблокування.
pub(crate) const PROMPT_TIMEOUT: Duration = Duration::from_secs(120);

/// Скільки чекати відповіді на один виклик методу.
pub(crate) const METHOD_TIMEOUT: Duration = Duration::from_secs(25);

/// Шлях «немає об'єкта» у Secret Service.
const NONE: &str = "/";

/// Атрибут, за яким шукається елемент профілю.
const ATTRIBUTE: &str = "qrier-secrets";

const NO_SERVICE: &str = "keystore ОС недоступний: немає сеансу D-Bus або служби Secret Service \
     (gnome-keyring, KeePassXC, KWallet); секрети можна зберегти лише у файлі явним прапорцем \
     --insecure-secrets-file, із попередженням";
const NO_COLLECTION: &str = "у Secret Service немає типової колекції (default)";
const DISMISSED: &str = "розблокування keystore відхилено";
const STILL_LOCKED: &str = "keystore лишився замкненим";
const PROMPT_EXPIRED: &str = "запит розблокування keystore не завершився вчасно";

/// Секрет у форматі Secret Service: сеанс, параметри, значення, тип вмісту (`(oayays)`).
type Secret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

#[proxy(
    interface = "org.freedesktop.Secret.Service",
    default_service = "org.freedesktop.secrets",
    default_path = "/org/freedesktop/secrets"
)]
trait Service {
    fn open_session(
        &self,
        algorithm: &str,
        input: &Variant<'_>,
    ) -> zbus::Result<(OwnedVariant, OwnedObjectPath)>;

    fn search_items(
        &self,
        attributes: HashMap<&str, &str>,
    ) -> zbus::Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>)>;

    fn unlock(
        &self,
        objects: &[ObjectPath<'_>],
    ) -> zbus::Result<(Vec<OwnedObjectPath>, OwnedObjectPath)>;

    fn read_alias(&self, name: &str) -> zbus::Result<OwnedObjectPath>;
}

#[proxy(
    interface = "org.freedesktop.Secret.Collection",
    default_service = "org.freedesktop.secrets"
)]
trait Collection {
    fn create_item(
        &self,
        properties: HashMap<&str, &Variant<'_>>,
        secret: &Secret,
        replace: bool,
    ) -> zbus::Result<(OwnedObjectPath, OwnedObjectPath)>;

    #[zbus(property)]
    fn locked(&self) -> zbus::Result<bool>;
}

#[proxy(
    interface = "org.freedesktop.Secret.Item",
    default_service = "org.freedesktop.secrets"
)]
trait Item {
    fn get_secret(&self, session: &ObjectPath<'_>) -> zbus::Result<Secret>;

    fn delete(&self) -> zbus::Result<OwnedObjectPath>;
}

#[proxy(
    interface = "org.freedesktop.Secret.Prompt",
    default_service = "org.freedesktop.secrets"
)]
trait Prompt {
    fn prompt(&self, window_id: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    fn completed(&self, dismissed: bool, result: Variant<'_>) -> zbus::Result<()>;
}

/// Сховище секретів одного профілю в Secret Service.
pub(crate) struct SecretServiceStore {
    id: String,
}

/// Keystore Secret Service для профілю із секретами за `path`. Перевіряє, що служба є, і відкриває
/// сеанс; інакше [`KeystoreError::Unavailable`].
pub(crate) fn connect(path: &Path) -> Result<SecretServiceStore, KeystoreError> {
    let id = std::path::absolute(path)?.to_string_lossy().into_owned();
    blocking(async {
        let connection = session().await?;
        open(&connection).await.map(|_| ())
    })?;
    Ok(SecretServiceStore { id })
}

impl SecretStore for SecretServiceStore {
    fn kind(&self) -> Kind {
        Kind::SecretService
    }

    fn load(&self) -> Result<Secrets, KeystoreError> {
        blocking(async {
            let connection = session().await?;
            load_in(&connection, &self.id).await
        })
    }

    fn save(&self, secrets: &Secrets) -> Result<(), KeystoreError> {
        blocking(async {
            let connection = session().await?;
            save_in(&connection, &self.id, secrets).await
        })
    }

    fn destroy(&self) -> Result<(), KeystoreError> {
        blocking(async {
            let connection = session().await?;
            destroy_in(&connection, &self.id).await
        })
    }
}

/// Виконує `future` в окремому потоці з власним однопотоковим рантаймом `tokio`.
fn blocking<T, F>(future: F) -> Result<T, KeystoreError>
where
    T: Send,
    F: Future<Output = Result<T, KeystoreError>> + Send,
{
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(future)
            })
            .join()
            .map_err(|_| KeystoreError::Io(io::Error::other("потік keystore впав")))?
    })
}

/// З'єднання з D-Bus сеансу. Кожен виклик методу обмежено [`METHOD_TIMEOUT`]: служба, що не
/// відповідає, не повинна вішати відкриття профілю. Відповідь людини на запит розблокування чекається
/// окремо, сигналом, і цією межею не обмежена.
async fn session() -> Result<Connection, KeystoreError> {
    zbus::connection::Builder::session()
        .method_timeout(METHOD_TIMEOUT)
        .build()
        .await
        .map_err(|_| KeystoreError::Unavailable(NO_SERVICE))
}

/// Помилка D-Bus після того, як службу вже знайдено.
fn bus(error: zbus::Error) -> KeystoreError {
    KeystoreError::Io(io::Error::other(error.to_string()))
}

fn attributes(id: &str) -> HashMap<&str, &str> {
    HashMap::from([("application", "qrier"), (ATTRIBUTE, id)])
}

/// Сервіс і сеанс `plain`. Будь-яка відмова тут означає, що служби немає.
async fn open(
    connection: &Connection,
) -> Result<(ServiceProxy<'_>, OwnedObjectPath), KeystoreError> {
    let service = ServiceProxy::new(connection)
        .await
        .map_err(|_| KeystoreError::Unavailable(NO_SERVICE))?;
    let (_, session) = service
        .open_session("plain", &Variant::from(""))
        .await
        .map_err(|_| KeystoreError::Unavailable(NO_SERVICE))?;
    Ok((service, session))
}

/// Наступний сигнал потоку.
async fn next<S: Stream + Unpin>(stream: &mut S) -> Option<S::Item> {
    core::future::poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx)).await
}

/// Доводить запит `prompt` до кінця: `Prompt` і сигнал `Completed`. Повертає результат запиту;
/// `None`, якщо запиту немає (`/`).
async fn complete(
    connection: &Connection,
    prompt: &OwnedObjectPath,
) -> Result<Option<OwnedVariant>, KeystoreError> {
    if prompt.as_str() == NONE {
        return Ok(None);
    }
    let proxy = PromptProxy::builder(connection)
        .path(prompt.clone())
        .build()
        .await
        .map_err(bus)?;
    // Підписка раніше за виклик: інакше швидкий сигнал можна пропустити.
    let mut signals = proxy.receive_completed().await.map_err(bus)?;
    proxy.prompt("").await.map_err(bus)?;
    let signal = tokio::time::timeout(PROMPT_TIMEOUT, next(&mut signals))
        .await
        .map_err(|_| KeystoreError::Unavailable(PROMPT_EXPIRED))?
        .ok_or(KeystoreError::Unavailable(PROMPT_EXPIRED))?;
    let args = signal.args().map_err(bus)?;
    if *args.dismissed() {
        return Err(KeystoreError::Unavailable(DISMISSED));
    }
    Ok(Some(args.result().try_into().map_err(bus)?))
}

/// Відмикає `objects`; повертає відімкнені. Порожній результат — відмова.
async fn unlock(
    connection: &Connection,
    service: &ServiceProxy<'_>,
    objects: &[OwnedObjectPath],
) -> Result<Vec<OwnedObjectPath>, KeystoreError> {
    let paths: Vec<ObjectPath<'_>> = objects.iter().map(|path| path.as_ref()).collect();
    let (mut unlocked, prompt) = service.unlock(&paths).await.map_err(bus)?;
    if let Some(result) = complete(connection, &prompt).await? {
        let more: Vec<OwnedObjectPath> = result.try_into().map_err(bus)?;
        unlocked.extend(more);
    }
    if unlocked.is_empty() {
        return Err(KeystoreError::Unavailable(STILL_LOCKED));
    }
    Ok(unlocked)
}

/// Елементи профілю, відімкнені; порожньо — секретів немає.
async fn items(
    connection: &Connection,
    service: &ServiceProxy<'_>,
    id: &str,
) -> Result<Vec<OwnedObjectPath>, KeystoreError> {
    let (mut unlocked, locked) = service.search_items(attributes(id)).await.map_err(bus)?;
    if !locked.is_empty() {
        unlocked.extend(unlock(connection, service, &locked).await?);
    }
    Ok(unlocked)
}

async fn item<'c>(
    connection: &'c Connection,
    path: &OwnedObjectPath,
) -> Result<ItemProxy<'c>, KeystoreError> {
    ItemProxy::builder(connection)
        .path(path.clone())
        .build()
        .await
        .map_err(bus)
}

pub(crate) async fn load_in(connection: &Connection, id: &str) -> Result<Secrets, KeystoreError> {
    let (service, session) = open(connection).await?;
    let found = items(connection, &service, id).await?;
    let first = found.first().ok_or(KeystoreError::Missing)?;
    let (_, _, value, _) = item(connection, first)
        .await?
        .get_secret(&session.as_ref())
        .await
        .map_err(bus)?;
    let value = Zeroizing::new(value);
    let exact: &[u8; SECRETS_LEN] = value
        .as_slice()
        .try_into()
        .map_err(|_| KeystoreError::Corrupt)?;
    Ok(Secrets::from_bytes(exact))
}

pub(crate) async fn save_in(
    connection: &Connection,
    id: &str,
    secrets: &Secrets,
) -> Result<(), KeystoreError> {
    let (service, session) = open(connection).await?;
    if !items(connection, &service, id).await?.is_empty() {
        return Err(KeystoreError::Exists);
    }
    let path = service.read_alias("default").await.map_err(bus)?;
    if path.as_str() == NONE {
        return Err(KeystoreError::Unavailable(NO_COLLECTION));
    }
    let collection = CollectionProxy::builder(connection)
        .path(path.clone())
        .build()
        .await
        .map_err(bus)?;
    if collection.locked().await.map_err(bus)? {
        unlock(connection, &service, core::slice::from_ref(&path)).await?;
    }
    let label = Variant::from("Qrier");
    let attributes = Variant::from(attributes(id));
    let properties = HashMap::from([
        ("org.freedesktop.Secret.Item.Label", &label),
        ("org.freedesktop.Secret.Item.Attributes", &attributes),
    ]);
    let mut secret: Secret = (
        session,
        Vec::new(),
        secrets.as_bytes().to_vec(),
        "application/octet-stream".into(),
    );
    let created = collection.create_item(properties, &secret, false).await;
    secret.2.zeroize();
    let (created, prompt) = created.map_err(bus)?;
    if created.as_str() == NONE && complete(connection, &prompt).await?.is_none() {
        return Err(KeystoreError::Unavailable(STILL_LOCKED));
    }
    Ok(())
}

pub(crate) async fn destroy_in(connection: &Connection, id: &str) -> Result<(), KeystoreError> {
    let (service, _) = open(connection).await?;
    for path in items(connection, &service, id).await? {
        let prompt = item(connection, &path).await?.delete().await.map_err(bus)?;
        complete(connection, &prompt).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
