//! Події вузла для Kotlin. Жодна не містить ні тексту повідомлення, ні `node_id`, ні адреси (вказівка
//! власника до гілки `ffi`): Kotlin кладе події в потоки, і там вони не мають розкривати ні змісту, ні
//! співрозмовників. Що змінилося, Kotlin перечитує командами (`conversation`, `contacts`, `requests`).

use qrier_core::run::CoreEvent;

use crate::convert::hex;
use crate::types::SentStatus;

/// Подія вузла.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum NodeEvent {
    /// Прийшло повідомлення від контакта: перечитати відкриту розмову й перелік контактів.
    MessageReceived,
    /// Змінився статус власних повідомлень.
    StatusChanged {
        /// `bundle_id`, hex.
        bundle_ids: Vec<String>,
        /// Новий статус.
        status: SentStatus,
    },
    /// Файл бази заповнено майже повністю.
    StorageWarning {
        /// Заповнення, відсотки.
        percent: u8,
    },
    /// Змінилися «вузли поруч»: перечитати `nearby`.
    NearbyChanged,
    /// Хтось написав за вже використаною карткою (ADR-0102, ревізія 2): показати один раз. Хто — невідомо.
    SpentCardTried,
    /// Цикл вузла закінчився сам, без блокування.
    Stopped,
}

/// Куди йдуть події. Реалізація — на Kotlin: кладе подію в `MutableSharedFlow` (`tryEmit`) і не блокує. Rust
/// кличе її з робочого потоку tokio. Реалізація не тримає посилання на `QrierNode`.
#[uniffi::export(with_foreign)]
pub trait EventSink: Send + Sync {
    /// Подія.
    fn on_event(&self, event: NodeEvent);
}

/// Подія ядра → подія для Kotlin, якщо вона є.
pub(crate) fn event_of(event: &CoreEvent) -> Option<NodeEvent> {
    let ids = |ids: &[[u8; 32]]| ids.iter().map(|id| hex(id)).collect::<Vec<_>>();
    match event {
        CoreEvent::MessageReceived { .. } => Some(NodeEvent::MessageReceived),
        CoreEvent::Delivered { bundle_id } => Some(NodeEvent::StatusChanged {
            bundle_ids: vec![hex(bundle_id)],
            status: SentStatus::Delivered,
        }),
        CoreEvent::HandedOver { bundle_ids } => Some(NodeEvent::StatusChanged {
            bundle_ids: ids(bundle_ids),
            status: SentStatus::WithCouriers,
        }),
        CoreEvent::Expired { bundle_ids } => Some(NodeEvent::StatusChanged {
            bundle_ids: ids(bundle_ids),
            status: SentStatus::Expired,
        }),
        CoreEvent::StorageWarning { percent } => {
            Some(NodeEvent::StorageWarning { percent: *percent })
        }
        CoreEvent::SpentCardTried { .. } => Some(NodeEvent::SpentCardTried),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use qrier_core::NodeId;

    use super::*;

    /// Знахідка №25: спроба за погашеною карткою доходить до Kotlin без числа й без відправника.
    #[test]
    fn a_spent_card_try_becomes_its_own_event() {
        assert_eq!(
            event_of(&CoreEvent::SpentCardTried { cards: 2 }),
            Some(NodeEvent::SpentCardTried)
        );
    }

    #[test]
    fn core_events_become_node_events_without_the_sender() {
        let from = NodeId::from_bytes([0xab; 32]);
        assert_eq!(
            event_of(&CoreEvent::MessageReceived {
                from,
                lamport: 4,
                sent_at: 9,
            }),
            Some(NodeEvent::MessageReceived)
        );
        assert_eq!(
            event_of(&CoreEvent::HandedOver {
                bundle_ids: vec![[1; 32], [2; 32]],
            }),
            Some(NodeEvent::StatusChanged {
                bundle_ids: vec![hex(&[1; 32]), hex(&[2; 32])],
                status: SentStatus::WithCouriers,
            })
        );
        assert_eq!(
            event_of(&CoreEvent::Delivered { bundle_id: [1; 32] }),
            Some(NodeEvent::StatusChanged {
                bundle_ids: vec![hex(&[1; 32])],
                status: SentStatus::Delivered,
            })
        );
        assert_eq!(
            event_of(&CoreEvent::Expired {
                bundle_ids: vec![[3; 32]],
            }),
            Some(NodeEvent::StatusChanged {
                bundle_ids: vec![hex(&[3; 32])],
                status: SentStatus::Expired,
            })
        );
        assert_eq!(
            event_of(&CoreEvent::StorageWarning { percent: 93 }),
            Some(NodeEvent::StorageWarning { percent: 93 })
        );
        assert_eq!(
            event_of(&CoreEvent::PeerSeen {
                transport_id: 1,
                ephemeral: [1; 16],
            }),
            None,
            "«вузли поруч» — окремою подією NearbyChanged"
        );
    }
}
