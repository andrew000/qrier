//! Команди до сховища й відповіді на них. Сесія не тримає `Store`: вона видає команду, а виконавець
//! повертає відповідь через [`crate::Input::Reply`] (ADR-0036). [`execute`] виконує команду на
//! сховищі, тому симулятор і `qrier-cli` не пишуть цього самостійно.

use core::ops::ControlFlow;
use std::collections::{BTreeSet, VecDeque};

use qrier_bundle::{AckProof, Bundle};
use qrier_crypto::{NodeId, TagKey};
use qrier_store::{
    Accepted, AckResult, Incoming, PROPHET_GAMMA_PER_HOUR, PeerLabel, Store, StoreError,
};

use crate::filter::Filter;
use crate::policy::{Policy, RelayCandidate, RelayClass};
use crate::schedule::{LARGE_BUNDLE, Offer, OfferClass};
use crate::session::LinkClass;
use crate::wire::DeclineReason;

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
    /// Сесії контактів (з карткою або прийнятих запитів) від останнього руху до найдавнішого (ADR-0085).
    pub sessions: Vec<SessionKeys>,
    /// Контакти для обміну оцінками: спершу співрозмовники сесій від останнього руху.
    pub contacts: Vec<NodeId>,
    /// Зведення сховища.
    pub summary: Summary,
    /// Поточний час, секунди Unix.
    pub now: u64,
}

/// Завершений чужий bundle для запису.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingBundle {
    /// Сам bundle.
    pub bundle: Bundle,
    /// Передана кількість копій.
    pub copies: u8,
    /// Чи співрозмовник є контактом: впливає на локальний пріоритет.
    pub from_contact: bool,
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
        /// Чи співрозмовник є контактом.
        peer_is_contact: bool,
        /// Клас лінка: політика бачить бюджет контакту.
        link: LinkClass,
    },
    /// Вибрати bundle, чиї теги проходять фільтр адресата, за локальним пріоритетом.
    ScanTags {
        /// Фільтр співрозмовника.
        filter: Filter,
        /// Обхід зупиняється, коли вибрані bundle досягли цього обсягу.
        byte_budget: u64,
        /// Найбільша кількість.
        limit: u32,
    },
    /// Прочитати тіло bundle.
    ReadBundle {
        /// Внутрішній номер.
        rid: i64,
    },
    /// Перевірити за першою частиною, чи варто приймати bundle далі.
    Admit {
        /// Номер передачі.
        transfer_id: u16,
        /// `bundle_id`.
        id: [u8; 32],
        /// Скільки байтів додасть bundle разом із ще не записаними від цього peer.
        size: u32,
        /// Мітка peer.
        peer: PeerLabel,
    },
    /// Перевірити доказ роботи: окрема команда, щоб Argon2 не блокував стан-машину.
    VerifyPow {
        /// Номер передачі.
        transfer_id: u16,
        /// Bundle.
        bundle: Box<Bundle>,
    },
    /// Записати завершені чужі bundle однією транзакцією.
    AcceptBatch {
        /// Bundle.
        items: Vec<IncomingBundle>,
        /// Мітка peer.
        source: PeerLabel,
    },
    /// Записати кількість копій однією транзакцією.
    SetCopiesBatch {
        /// `bundle_id` і нове значення.
        items: Vec<([u8; 32], u8)>,
        /// Взаємно розкритий контакт, що прийняв ці bundle: для ACK-статистики (ADR-0058).
        to: Option<NodeId>,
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
    RelayOffer(Vec<Offer>),
    /// Відповідь на [`Command::ScanTags`]: за локальним пріоритетом.
    Tags(Vec<Offer>),
    /// Відповідь на [`Command::ReadBundle`]; `None`, якщо bundle уже витіснено.
    Bundle(Option<Box<Bundle>>),
    /// Відповідь на [`Command::Admit`].
    Admit {
        /// Номер передачі.
        transfer_id: u16,
        /// Причина відмови; `None` означає приймати далі.
        refusal: Option<DeclineReason>,
    },
    /// Відповідь на [`Command::VerifyPow`].
    Pow {
        /// Номер передачі.
        transfer_id: u16,
        /// Чи доказ правильний.
        valid: bool,
    },
    /// Відповідь на [`Command::AcceptBatch`]: по одному результату на bundle.
    Accepted(Vec<Accepted>),
    /// Відповідь на [`Command::SetCopiesBatch`].
    CopiesSet,
    /// Викликач записав bundle із [`crate::Event::Mine`] у своїй транзакції.
    Delivered {
        /// Номер передачі.
        transfer_id: u16,
    },
    /// Bundle із [`crate::Event::Mine`] не вдалося розшифрувати жодною сесією. Він не зберігається
    /// взагалі, навіть у `seen`; співрозмовник отримує квитанцію (ADR-0063). Відкинуте перше повідомлення з
    /// власним тегом першого контакту викликач може сам записати в `seen` (ADR-0085).
    NotMine {
        /// Номер передачі.
        transfer_id: u16,
    },
    /// Відповідь на [`Command::ProphetShared`].
    Prophet(Vec<(NodeId, f64)>),
    /// Сховище не виконало команду: сесія закривається зі збоєм.
    Failed,
}

/// Виконує команду на сховищі. Помилку викликач перетворює на [`Reply::Failed`]. `policy` вирішує,
/// що віддавати і який пріоритет давати отриманому: сесія цих рішень не приймає.
///
/// # Помилки
///
/// Будь-яка [`StoreError`] відповідної операції сховища.
pub fn execute(
    store: &mut Store,
    command: Command,
    policy: &dyn Policy,
    now: u64,
) -> Result<Reply, StoreError> {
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
        Command::ScanRelay {
            filter,
            limit,
            peer_is_contact,
            link,
        } => {
            let meeting = Meeting {
                peer_is_contact,
                link,
            };
            Reply::RelayOffer(scan_relay(store, &filter, limit, meeting, policy)?)
        }
        Command::ScanTags {
            filter,
            byte_budget,
            limit,
        } => Reply::Tags(scan_tags(store, &filter, byte_budget, limit)?),
        Command::ReadBundle { rid } => Reply::Bundle(store.bundle_by_rid(rid)?.map(Box::new)),
        Command::Admit {
            transfer_id,
            id,
            size,
            peer,
        } => {
            let refusal = if store.has_seen(&id)? {
                Some(DeclineReason::Known)
            } else if store.peer_has_room(&peer, size)? {
                None
            } else {
                Some(DeclineReason::PeerQuota)
            };
            Reply::Admit {
                transfer_id,
                refusal,
            }
        }
        Command::VerifyPow {
            transfer_id,
            bundle,
        } => Reply::Pow {
            transfer_id,
            valid: bundle.verify_pow(policy.pow_params()).is_ok(),
        },
        Command::AcceptBatch { items, source } => {
            let incoming: Vec<Incoming<'_>> = items
                .iter()
                .map(|item| Incoming {
                    bundle: &item.bundle,
                    priority: policy.priority_of(&item.bundle, item.from_contact),
                    copies: item.copies,
                    source,
                })
                .collect();
            Reply::Accepted(store.accept_batch(&incoming, now)?)
        }
        Command::SetCopiesBatch { items, to } => {
            match to {
                Some(contact) => store.hand_over_batch(&items, &contact, now)?,
                None => store.set_copies_batch(&items)?,
            }
            Reply::CopiesSet
        }
        Command::ProphetShared { common } => {
            Reply::Prophet(store.prophet_shared(&common, PROPHET_GAMMA_PER_HOUR, now)?)
        }
    })
}

fn scan_tags(
    store: &Store,
    filter: &Filter,
    byte_budget: u64,
    limit: u32,
) -> Result<Vec<Offer>, StoreError> {
    let mut offers = Vec::new();
    let mut bytes = 0u64;
    store.for_each_tag(|entry| {
        if filter.contains(entry.dest_tag.as_bytes()) {
            if offers.len() == limit as usize || bytes >= byte_budget {
                return ControlFlow::Break(());
            }
            // Бюджет не лічить класу 64 KiB: такий bundle може не початися взагалі й не має ховати
            // менших нижчого пріоритету, що йдуть за ним у порядку обходу.
            if entry.size < LARGE_BUNDLE {
                bytes += u64::from(entry.size);
            }
            // Збіг може бути хибним, тому він не витрачає копій і передається з `copies = 0`: це не
            // копія, а bundle для адресата. Отримувач, чий тег не збігся, його не зберігає (ADR-0063).
            offers.push(Offer {
                rid: entry.rid,
                class: OfferClass::Match,
                priority: entry.priority,
                size: entry.size,
                give: 0,
                keep: None,
                order: 0,
            });
        }
        ControlFlow::Continue(())
    })?;
    Ok(offers)
}

/// Що про зустріч знає політика, окрім самого кандидата.
#[derive(Clone, Copy)]
struct Meeting {
    peer_is_contact: bool,
    link: LinkClass,
}

fn scan_relay(
    store: &Store,
    filter: &Filter,
    limit: u32,
    meeting: Meeting,
    policy: &dyn Policy,
) -> Result<Vec<Offer>, StoreError> {
    let mut newest = VecDeque::new();
    let limit = limit as usize;
    store.for_each_relay(|entry| {
        if !filter.contains(&entry.id) {
            if newest.len() == limit {
                newest.pop_front();
            }
            newest.push_back(entry);
        }
        ControlFlow::Continue(())
    })?;
    let mut offers = Vec::with_capacity(newest.len());
    for entry in newest.into_iter().rev() {
        let Some(meta) = store.relay_meta(&entry.id)? else {
            continue;
        };
        let Some(decision) = policy.decide(&RelayCandidate {
            id: entry.id,
            created_at: entry.created_at,
            priority: meta.priority,
            size: meta.size,
            copies_left: meta.copies_left,
            peer_is_contact: meeting.peer_is_contact,
            route_hint: meta.route_hint,
            own: meta.own,
            link: meeting.link,
        }) else {
            continue;
        };
        // Власний bundle лишається до ACK, тому останню його копію не віддати (ADR-0049).
        if decision.give == 0 || (meta.own && decision.keep == 0) {
            continue;
        }
        let class = match decision.class {
            RelayClass::Contact => OfferClass::Contact,
            RelayClass::Rest => OfferClass::Rest,
        };
        // Ні віддати, ні лишити більше, ніж є, не можна. За суму відповідає політика: спрей її зберігає,
        // а епідемічна база для порівняння лишає все й віддає копію (`docs/plan-router-sim.md` §7.5).
        offers.push(Offer {
            rid: meta.rid,
            class,
            priority: meta.priority,
            size: meta.size,
            give: decision.give.min(meta.copies_left),
            keep: Some(decision.keep.min(meta.copies_left)),
            order: decision.order,
        });
    }
    Ok(offers)
}

fn load_local(store: &Store, limit: u32, now: u64) -> Result<Local, StoreError> {
    // Лише сесії контактів дають теги фільтру й розкриттю (рішення власника 2026-11-13, ADR-0085):
    // незнайомий, чий запит ще не прийнято, у зустрічі не контакт.
    let tags = store.sync_tag_keys(limit)?;
    let mut known = BTreeSet::new();
    let mut contacts = Vec::new();
    let mut sessions = Vec::with_capacity(tags.len());
    // Ключі тегів копіюються в нові `TagKey`, а не виймаються з `tags` за значенням: виймання лишило б
    // їхні байти в буфері вектора, який звільняється незатертим. Так `tags` затирає свої на місці.
    for session in &tags {
        if known.insert(*session.peer.as_bytes()) {
            contacts.push(session.peer);
        }
        sessions.push(SessionKeys {
            peer: session.peer,
            send_tag_key: TagKey::from_bytes(session.send_tag_key.as_bytes()),
            recv_tag_key: TagKey::from_bytes(session.recv_tag_key.as_bytes()),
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
