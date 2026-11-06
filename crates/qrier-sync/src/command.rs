//! Команди до сховища й відповіді на них. Сесія не тримає `Store`: вона видає команду, а виконавець
//! повертає відповідь через [`crate::Input::Reply`] (ADR-0036). [`execute`] виконує команду на
//! сховищі, тому симулятор і `qrier-cli` не пишуть цього самостійно.

use core::ops::ControlFlow;
use std::collections::{BTreeSet, VecDeque};

use qrier_bundle::AckProof;
use qrier_crypto::{NodeId, TagKey};
use qrier_store::{AckResult, PROPHET_GAMMA_PER_HOUR, PeerLabel, Store, StoreError};

use crate::filter::Filter;

/// Зведення сховища для `Hello`. Сесія заокруглює його перед надсиланням (ADR-0043).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    /// Кількість bundle.
    pub count: u64,
    /// Найстаріший `created_at`.
    pub oldest_created_at: Option<u64>,
    /// Найновіший `created_at`.
    pub newest_created_at: Option<u64>,
}

/// Ключі тегів однієї сесії.
#[derive(Debug)]
pub struct SessionKeys {
    /// Співрозмовник.
    pub peer: NodeId,
    /// Ключ тегів напрямку до співрозмовника.
    pub send_tag_key: TagKey,
    /// Ключ тегів напрямку до цього вузла.
    pub recv_tag_key: TagKey,
}

/// Локальні дані зустрічі.
#[derive(Debug)]
pub struct Local {
    /// Усі сесії, від останнього руху до найдавнішого.
    pub sessions: Vec<SessionKeys>,
    /// Контакти для обміну оцінками: спершу співрозмовники сесій від останнього руху.
    pub contacts: Vec<NodeId>,
    /// Зведення сховища.
    pub summary: Summary,
    /// Поточний час, секунди Unix.
    pub now: u64,
}

/// Команда до сховища.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Прочитати локальні дані зустрічі, щонайбільше `limit` сесій.
    LoadLocal {
        /// Найбільша кількість сесій.
        limit: u32,
    },
    /// Записати зустріч із цим peer.
    TouchPeer {
        /// Мітка.
        peer: PeerLabel,
    },
    /// Прочитати докази доставки, найновіші першими.
    AckedProofs {
        /// Найбільша кількість.
        limit: u32,
    },
    /// Застосувати докази однією транзакцією.
    ApplyAcks {
        /// Докази.
        proofs: Vec<AckProof>,
    },
    /// Прочитати `bundle_id` із `seen`, найновіші першими.
    SeenIds {
        /// Найбільша кількість.
        limit: u32,
    },
    /// Вибрати bundle для ретрансляції, яких немає у фільтрі співрозмовника.
    ScanRelay {
        /// Фільтр співрозмовника.
        filter: Filter,
        /// Найбільша кількість, найновіші лишаються.
        limit: u32,
    },
    /// Прочитати оцінки лише для цих спільних контактів.
    ProphetShared {
        /// Спільні контакти.
        common: Vec<NodeId>,
    },
}

/// Відповідь на команду.
#[derive(Debug)]
pub enum Reply {
    /// Відповідь на [`Command::LoadLocal`].
    Local(Local),
    /// Відповідь на [`Command::TouchPeer`].
    Touched,
    /// Відповідь на [`Command::AckedProofs`].
    Proofs(Vec<AckProof>),
    /// Відповідь на [`Command::ApplyAcks`]: скільки доказів застосовано і що вийшло.
    AcksApplied {
        /// Скільки доказів застосовано.
        applied: usize,
        /// Результат.
        result: AckResult,
    },
    /// Відповідь на [`Command::SeenIds`].
    SeenIds(Vec<[u8; 32]>),
    /// Відповідь на [`Command::ScanRelay`]: найновіші першими.
    RelayOffer(Vec<[u8; 32]>),
    /// Відповідь на [`Command::ProphetShared`].
    Prophet(Vec<(NodeId, f64)>),
    /// Сховище не виконало команду: сесія закривається зі збоєм.
    Failed,
}

/// Виконує команду на сховищі. Помилку викликач перетворює на [`Reply::Failed`].
///
/// # Помилки
///
/// Будь-яка [`StoreError`] відповідної операції сховища.
pub fn execute(store: &mut Store, command: Command, now: u64) -> Result<Reply, StoreError> {
    Ok(match command {
        Command::LoadLocal { limit } => Reply::Local(load_local(store, limit, now)?),
        Command::TouchPeer { peer } => {
            store.touch_peer(&peer, now)?;
            Reply::Touched
        }
        Command::AckedProofs { limit } => Reply::Proofs(store.acked_proofs(limit)?),
        Command::ApplyAcks { proofs } => Reply::AcksApplied {
            applied: proofs.len(),
            result: store.apply_acks(&proofs, now)?,
        },
        Command::SeenIds { limit } => {
            let mut ids = Vec::new();
            let limit = limit as usize;
            store.for_each_seen_newest(|id| {
                if ids.len() == limit {
                    return ControlFlow::Break(());
                }
                ids.push(id);
                ControlFlow::Continue(())
            })?;
            Reply::SeenIds(ids)
        }
        Command::ScanRelay { filter, limit } => {
            let mut offer = VecDeque::new();
            let limit = limit as usize;
            store.for_each_relay(|entry| {
                if !filter.contains(&entry.id) {
                    if offer.len() == limit {
                        offer.pop_front();
                    }
                    offer.push_back(entry.id);
                }
                ControlFlow::Continue(())
            })?;
            Reply::RelayOffer(offer.into_iter().rev().collect())
        }
        Command::ProphetShared { common } => {
            Reply::Prophet(store.prophet_shared(&common, PROPHET_GAMMA_PER_HOUR, now)?)
        }
    })
}

fn load_local(store: &Store, limit: u32, now: u64) -> Result<Local, StoreError> {
    let tags = store.recv_tag_keys(limit)?;
    let mut known = BTreeSet::new();
    let mut contacts = Vec::new();
    let mut sessions = Vec::with_capacity(tags.len());
    for session in tags {
        if known.insert(*session.peer.as_bytes()) {
            contacts.push(session.peer);
        }
        sessions.push(SessionKeys {
            peer: session.peer,
            send_tag_key: session.send_tag_key,
            recv_tag_key: session.recv_tag_key,
        });
    }
    for card in store.contacts()? {
        let node = card.node_id();
        if known.insert(*node.as_bytes()) {
            contacts.push(node);
        }
    }
    let summary = store.summary()?;
    Ok(Local {
        sessions,
        contacts,
        summary: Summary {
            count: summary.count,
            oldest_created_at: summary.oldest_created_at,
            newest_created_at: summary.newest_created_at,
        },
        now,
    })
}
