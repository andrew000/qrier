//! Перетворення типів ядра в записи містка: ті самі, що в десктопа (`qrier-desktop/src/app.rs`).

use qrier_core::fingerprint::Fingerprint;
use qrier_core::run::{HistoryItem, SentState};
use qrier_core::{NodeId, Zeroizing};
use zeroize::Zeroize;

use crate::error::QrierError;
use crate::types::{HistoryEntry, SentStatus};

/// Байти як hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// `node_id` із hex.
pub(crate) fn node_of(text: &str) -> Result<NodeId, QrierError> {
    let bad = || QrierError::Other {
        detail: "node_id має бути 64 шістнадцятковими цифрами".to_owned(),
    };
    if text.len() != 64 || !text.is_ascii() {
        return Err(bad());
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| bad())?;
    }
    Ok(NodeId::from_bytes(bytes))
}

/// Відбиток словами.
pub(crate) fn words(fingerprint: &Fingerprint) -> Vec<String> {
    fingerprint
        .words()
        .iter()
        .map(|w| (*w).to_owned())
        .collect()
}

/// Збережений відбиток словами; порожній список — ще не порахований (ADR-0075).
pub(crate) fn words_of(fingerprint: Option<Fingerprint>) -> Vec<String> {
    fingerprint.as_ref().map(words).unwrap_or_default()
}

/// PIN із байтів Kotlin: буфер переходить у [`Zeroizing`] без копії. Недопустимий UTF-8 — той самий
/// `WrongPin`, буфер затирається.
pub(crate) fn pin(bytes: Vec<u8>) -> Result<Zeroizing<String>, QrierError> {
    match String::from_utf8(bytes) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(error) => {
            error.into_bytes().zeroize();
            Err(QrierError::WrongPin)
        }
    }
}

/// Записи розмови; недопустимі послідовності UTF-8 замінюються.
pub(crate) fn history_of(items: Vec<HistoryItem>) -> Vec<HistoryEntry> {
    items
        .into_iter()
        .map(|item| match item {
            HistoryItem::Received {
                lamport,
                sent_at,
                text,
            } => HistoryEntry::Received {
                lamport,
                sent_at,
                text: String::from_utf8_lossy(&text).into_owned(),
            },
            HistoryItem::Sent {
                lamport,
                sent_at,
                text,
                bundle_id,
                delivered_at,
                state,
            } => HistoryEntry::Sent {
                lamport,
                sent_at,
                text: String::from_utf8_lossy(&text).into_owned(),
                bundle_id: hex(&bundle_id),
                status: status_of(state),
                delivered_at,
            },
            HistoryItem::Waiting { first, last } => HistoryEntry::Waiting { first, last },
            HistoryItem::NoReply { since } => HistoryEntry::NoReply { since },
        })
        .collect()
}

/// Статус власного повідомлення.
pub(crate) const fn status_of(state: SentState) -> SentStatus {
    match state {
        SentState::Queued => SentStatus::Queued,
        SentState::WithCouriers => SentStatus::WithCouriers,
        SentState::Delivered => SentStatus::Delivered,
        SentState::Expired => SentStatus::Expired,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_ids_round_trip_through_hex() {
        let node = NodeId::from_bytes([0x5a; 32]);
        assert_eq!(node_of(&hex(node.as_bytes())), Ok(node));
        assert!(node_of(&"g".repeat(64)).is_err());
        assert!(node_of(&"0".repeat(63)).is_err());
        assert!(node_of(&"ї".repeat(32)).is_err());
    }

    #[test]
    fn sent_states_map_one_to_one() {
        assert_eq!(status_of(SentState::Queued), SentStatus::Queued);
        assert_eq!(status_of(SentState::WithCouriers), SentStatus::WithCouriers);
        assert_eq!(status_of(SentState::Delivered), SentStatus::Delivered);
        assert_eq!(status_of(SentState::Expired), SentStatus::Expired);
    }

    #[test]
    fn a_pin_that_is_not_utf8_is_a_wrong_pin() {
        assert_eq!(pin(b"123456".to_vec()).unwrap().as_str(), "123456");
        assert_eq!(pin(vec![0xff; 6]).err(), Some(QrierError::WrongPin));
    }
}
