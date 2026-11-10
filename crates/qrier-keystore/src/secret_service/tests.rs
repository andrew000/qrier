//! Клієнт Secret Service проти підставної служби в тому самому процесі: з'єднання `zbus` точка-точка
//! через пару сокетів, без демона D-Bus і без пакетів ОС. Підставна служба реалізує лише ту частину
//! специфікації Secret Service, якою користується клієнт, зокрема запит розблокування (`Prompt`) і
//! сигнал `Completed`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use zbus::connection::Builder;
use zbus::object_server::{ObjectServer, SignalEmitter};
use zbus::{Connection, fdo, interface};
use zbus::{OwnedObjectPath, OwnedVariant, Variant};

use super::{DISMISSED, NO_COLLECTION, NO_SERVICE, destroy_in, load_in, save_in};
use crate::{KeystoreError, SECRETS_LEN, Secrets};

const SERVICE: &str = "/org/freedesktop/secrets";
const COLLECTION: &str = "/org/freedesktop/secrets/collection/login";

/// Що робить користувач із запитом розблокування.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// Служба відмикає без запиту.
    NoPrompt,
    /// Запит, користувач погоджується.
    Approve,
    /// Запит, користувач відхиляє.
    Dismiss,
}

struct Stored {
    attributes: HashMap<String, String>,
    value: Vec<u8>,
    locked: bool,
}

struct State {
    items: BTreeMap<String, Stored>,
    next: u32,
    collection_locked: bool,
    has_default: bool,
    answer: Answer,
    prompts: u32,
}

impl State {
    fn new(answer: Answer) -> Self {
        Self {
            items: BTreeMap::new(),
            next: 0,
            collection_locked: false,
            has_default: true,
            answer,
            prompts: 0,
        }
    }
}

type Shared = Arc<Mutex<State>>;

fn path(text: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(text.to_owned()).unwrap()
}

fn owned(value: Variant<'_>) -> OwnedVariant {
    value.try_into().unwrap()
}

struct FakeService(Shared);

#[interface(name = "org.freedesktop.Secret.Service")]
impl FakeService {
    fn open_session(
        &self,
        algorithm: &str,
        _input: Variant<'_>,
    ) -> fdo::Result<(OwnedVariant, OwnedObjectPath)> {
        if algorithm != "plain" {
            return Err(fdo::Error::NotSupported(algorithm.into()));
        }
        Ok((
            owned(Variant::from("")),
            path("/org/freedesktop/secrets/session/1"),
        ))
    }

    fn search_items(
        &self,
        attributes: HashMap<String, String>,
    ) -> (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) {
        let state = self.0.lock().unwrap();
        let (mut unlocked, mut locked) = (Vec::new(), Vec::new());
        for (key, item) in &state.items {
            if attributes
                .iter()
                .all(|(k, v)| item.attributes.get(k) == Some(v))
            {
                if item.locked {
                    locked.push(path(key));
                } else {
                    unlocked.push(path(key));
                }
            }
        }
        (unlocked, locked)
    }

    async fn unlock(
        &self,
        objects: Vec<OwnedObjectPath>,
        #[zbus(object_server)] server: &ObjectServer,
    ) -> fdo::Result<(Vec<OwnedObjectPath>, OwnedObjectPath)> {
        let (answer, number) = {
            let mut state = self.0.lock().unwrap();
            state.next += 1;
            (state.answer, state.next)
        };
        if answer == Answer::NoPrompt {
            unlock_all(&self.0, &objects);
            return Ok((objects, path("/")));
        }
        let prompt = format!("/org/freedesktop/secrets/prompt/p{number}");
        server
            .at(
                prompt.as_str(),
                FakePrompt {
                    objects,
                    state: Arc::clone(&self.0),
                },
            )
            .await?;
        Ok((Vec::new(), path(&prompt)))
    }

    fn read_alias(&self, name: &str) -> OwnedObjectPath {
        if name == "default" && self.0.lock().unwrap().has_default {
            path(COLLECTION)
        } else {
            path("/")
        }
    }
}

fn unlock_all(state: &Shared, objects: &[OwnedObjectPath]) {
    let mut state = state.lock().unwrap();
    for object in objects {
        if object.as_str() == COLLECTION {
            state.collection_locked = false;
        }
        if let Some(item) = state.items.get_mut(object.as_str()) {
            item.locked = false;
        }
    }
}

struct FakeCollection(Shared);

#[interface(name = "org.freedesktop.Secret.Collection")]
impl FakeCollection {
    async fn create_item(
        &self,
        properties: HashMap<String, OwnedVariant>,
        secret: (OwnedObjectPath, Vec<u8>, Vec<u8>, String),
        _replace: bool,
        #[zbus(object_server)] server: &ObjectServer,
    ) -> fdo::Result<(OwnedObjectPath, OwnedObjectPath)> {
        let attributes: HashMap<String, String> = properties
            .get("org.freedesktop.Secret.Item.Attributes")
            .ok_or_else(|| fdo::Error::InvalidArgs("attributes".into()))?
            .try_clone()
            .map_err(|_| fdo::Error::InvalidArgs("attributes".into()))?
            .try_into()
            .map_err(|_| fdo::Error::InvalidArgs("attributes".into()))?;
        let key = {
            let mut state = self.0.lock().unwrap();
            if state.collection_locked {
                return Err(fdo::Error::AccessDenied("locked".into()));
            }
            state.next += 1;
            let key = format!("{COLLECTION}/i{}", state.next);
            state.items.insert(
                key.clone(),
                Stored {
                    attributes,
                    value: secret.2,
                    locked: false,
                },
            );
            key
        };
        server
            .at(
                key.as_str(),
                FakeItem {
                    key: key.clone(),
                    state: Arc::clone(&self.0),
                },
            )
            .await?;
        Ok((path(&key), path("/")))
    }

    #[zbus(property)]
    fn locked(&self) -> bool {
        self.0.lock().unwrap().collection_locked
    }
}

struct FakeItem {
    key: String,
    state: Shared,
}

#[interface(name = "org.freedesktop.Secret.Item")]
impl FakeItem {
    fn get_secret(
        &self,
        session: OwnedObjectPath,
    ) -> fdo::Result<(OwnedObjectPath, Vec<u8>, Vec<u8>, String)> {
        let state = self.state.lock().unwrap();
        let item = state
            .items
            .get(&self.key)
            .ok_or_else(|| fdo::Error::UnknownObject(self.key.clone()))?;
        if item.locked {
            return Err(fdo::Error::AccessDenied("locked".into()));
        }
        Ok((session, Vec::new(), item.value.clone(), "text/plain".into()))
    }

    fn delete(&self) -> OwnedObjectPath {
        self.state.lock().unwrap().items.remove(&self.key);
        path("/")
    }
}

struct FakePrompt {
    objects: Vec<OwnedObjectPath>,
    state: Shared,
}

#[interface(name = "org.freedesktop.Secret.Prompt")]
impl FakePrompt {
    async fn prompt(
        &self,
        _window_id: &str,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        let answer = {
            let mut state = self.state.lock().unwrap();
            state.prompts += 1;
            state.answer
        };
        if answer == Answer::Dismiss {
            let none: Vec<OwnedObjectPath> = Vec::new();
            Self::completed(&emitter, true, Variant::from(none)).await?;
        } else {
            unlock_all(&self.state, &self.objects);
            Self::completed(&emitter, false, Variant::from(self.objects.clone())).await?;
        }
        Ok(())
    }

    #[zbus(signal)]
    async fn completed(
        emitter: &SignalEmitter<'_>,
        dismissed: bool,
        result: Variant<'_>,
    ) -> zbus::Result<()>;
}

/// Яка служба на іншому кінці.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Peer {
    /// Підставна Secret Service.
    Service,
    /// Об'єктів немає: на кожен виклик — помилка `UnknownObject`, як від шини без служби.
    Empty,
    /// Ніхто не відповідає: виклики чекають до межі часу.
    Silent,
}

/// Межа часу виклику в тестах: так тест не зависне, якщо клієнт чекатиме відповіді.
const TEST_METHOD_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(1);

/// Серверне й клієнтське з'єднання точка-точка.
async fn connect(state: &Shared, peer: Peer) -> (Connection, Connection) {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut server = Builder::unix_stream(a).server(zbus::Guid::generate()).p2p();
    if peer == Peer::Service {
        server = server
            .serve_at(SERVICE, FakeService(Arc::clone(state)))
            .serve_at(COLLECTION, FakeCollection(Arc::clone(state)));
    }
    let client = Builder::unix_stream(b)
        .p2p()
        .method_timeout(TEST_METHOD_TIMEOUT);
    let (server, client) = tokio::join!(server.build(), client.build());
    let server = server.unwrap();
    if peer == Peer::Empty {
        // Сервер об'єктів запускається з першим зверненням і далі відповідає на всі виклики.
        let _ = server.object_server();
    }
    (server, client.unwrap())
}

/// Додає елемент у службу напряму, як ніби його записав інший клієнт.
async fn plant(server: &Connection, state: &Shared, id: &str, value: &[u8], locked: bool) {
    let key = {
        let mut guard = state.lock().unwrap();
        guard.next += 1;
        let key = format!("{COLLECTION}/i{}", guard.next);
        guard.items.insert(
            key.clone(),
            Stored {
                attributes: HashMap::from([
                    ("application".to_owned(), "qrier".to_owned()),
                    ("qrier-secrets".to_owned(), id.to_owned()),
                ]),
                value: value.to_vec(),
                locked,
            },
        );
        key
    };
    server
        .object_server()
        .at(
            key.as_str(),
            FakeItem {
                key: key.clone(),
                state: Arc::clone(state),
            },
        )
        .await
        .unwrap();
}

fn run<F: core::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn secrets(byte: u8) -> Secrets {
    Secrets::from_bytes(&[byte; SECRETS_LEN])
}

fn unavailable(error: KeystoreError) -> &'static str {
    match error {
        KeystoreError::Unavailable(text) => text,
        other => panic!("очікувалось Unavailable, а не {other:?}"),
    }
}

#[test]
fn round_trip_without_overwrite_and_destroy() {
    run(async {
        let state = Arc::new(Mutex::new(State::new(Answer::NoPrompt)));
        let (_server, client) = connect(&state, Peer::Service).await;
        assert!(matches!(
            load_in(&client, "/p/a").await,
            Err(KeystoreError::Missing)
        ));
        save_in(&client, "/p/a", &secrets(7)).await.unwrap();
        assert_eq!(load_in(&client, "/p/a").await.unwrap().pepper(), &[7; 32]);
        assert!(matches!(
            save_in(&client, "/p/a", &secrets(8)).await,
            Err(KeystoreError::Exists)
        ));
        assert_eq!(state.lock().unwrap().items.len(), 1, "без перезапису");
        // Інший профіль не бачить чужих секретів.
        assert!(matches!(
            load_in(&client, "/p/b").await,
            Err(KeystoreError::Missing)
        ));
        destroy_in(&client, "/p/a").await.unwrap();
        assert!(state.lock().unwrap().items.is_empty());
        assert!(matches!(
            load_in(&client, "/p/a").await,
            Err(KeystoreError::Missing)
        ));
        destroy_in(&client, "/p/a").await.unwrap();
    });
}

#[test]
fn locked_item_is_unlocked_through_the_prompt() {
    run(async {
        let state = Arc::new(Mutex::new(State::new(Answer::Approve)));
        let (server, client) = connect(&state, Peer::Service).await;
        plant(&server, &state, "/p/a", &[5; SECRETS_LEN], true).await;
        assert_eq!(load_in(&client, "/p/a").await.unwrap().pepper(), &[5; 32]);
        assert_eq!(state.lock().unwrap().prompts, 1, "запит показано");
    });
}

#[test]
fn dismissed_prompt_is_a_refusal_not_a_fallback() {
    run(async {
        let state = Arc::new(Mutex::new(State::new(Answer::Dismiss)));
        let (server, client) = connect(&state, Peer::Service).await;
        plant(&server, &state, "/p/a", &[5; SECRETS_LEN], true).await;
        let error = load_in(&client, "/p/a").await.unwrap_err();
        assert_eq!(unavailable(error), DISMISSED);
        assert_eq!(state.lock().unwrap().prompts, 1);
    });
}

#[test]
fn locked_collection_is_unlocked_before_the_item_is_created() {
    for (answer, stored) in [(Answer::Approve, true), (Answer::Dismiss, false)] {
        run(async {
            let state = Arc::new(Mutex::new(State::new(answer)));
            state.lock().unwrap().collection_locked = true;
            let (_server, client) = connect(&state, Peer::Service).await;
            let result = save_in(&client, "/p/a", &secrets(3)).await;
            assert_eq!(result.is_ok(), stored);
            assert_eq!(state.lock().unwrap().items.len(), usize::from(stored));
            assert_eq!(state.lock().unwrap().prompts, 1);
        });
    }
}

#[test]
fn missing_service_or_collection_is_unavailable() {
    run(async {
        let state = Arc::new(Mutex::new(State::new(Answer::NoPrompt)));
        let (_server, client) = connect(&state, Peer::Empty).await;
        let error = load_in(&client, "/p/a").await.unwrap_err();
        assert_eq!(unavailable(error), NO_SERVICE);
        assert!(NO_SERVICE.contains("--insecure-secrets-file"));

        // Служба, що не відповідає, не вішає клієнта: межа часу виклику.
        let started = std::time::Instant::now();
        let (_server, client) = connect(&state, Peer::Silent).await;
        let error = load_in(&client, "/p/a").await.unwrap_err();
        assert_eq!(unavailable(error), NO_SERVICE);
        assert!(started.elapsed() < TEST_METHOD_TIMEOUT * 5);

        let state = Arc::new(Mutex::new(State::new(Answer::NoPrompt)));
        state.lock().unwrap().has_default = false;
        let (_server, client) = connect(&state, Peer::Service).await;
        let error = save_in(&client, "/p/a", &secrets(1)).await.unwrap_err();
        assert_eq!(unavailable(error), NO_COLLECTION);
    });
}

#[test]
fn stored_value_of_another_length_is_corrupt() {
    run(async {
        let state = Arc::new(Mutex::new(State::new(Answer::NoPrompt)));
        let (server, client) = connect(&state, Peer::Service).await;
        plant(&server, &state, "/p/a", &[1; SECRETS_LEN - 1], false).await;
        assert!(matches!(
            load_in(&client, "/p/a").await,
            Err(KeystoreError::Corrupt)
        ));
    });
}
