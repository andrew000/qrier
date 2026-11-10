//! Анонс mDNS: тип служби, ім'я екземпляра й хоста з `ephemeral_id`, TXT `v=1` (ADR-0069).
//!
//! Нічого, що ідентифікує вузол, окрім `ephemeral_id`: ні `node_id`, ні ключів, ні імені комп'ютера.
//! Вхід із мережі розбирається суворо: чуже ім'я, інша версія чи зайві знаки — не наш вузол.

use qrier_transport::{EPHEMERAL_LEN, Ephemeral};

/// Тип служби: `_tcp`, бо служба працює поверх TCP (RFC 6763 §7).
pub const SERVICE_TYPE: &str = "_qrier._tcp.local.";
/// Ключ TXT із версією LAN-транспорту.
pub const VERSION_KEY: &str = "v";
/// Версія LAN-транспорту.
pub const VERSION: &str = "1";

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Ім'я екземпляра: `ephemeral_id` малими шістнадцятковими цифрами, 32 знаки.
#[must_use]
pub fn instance_name(ephemeral: &Ephemeral) -> String {
    let mut name = String::with_capacity(2 * EPHEMERAL_LEN);
    for byte in ephemeral {
        name.push(char::from(HEX[usize::from(byte >> 4)]));
        name.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    name
}

/// Ім'я хоста в SRV: те саме значення, а не ім'я комп'ютера, яке часто містить ім'я людини.
#[must_use]
pub fn host_name(ephemeral: &Ephemeral) -> String {
    format!("{}.local.", instance_name(ephemeral))
}

/// Повне ім'я екземпляра в mDNS.
#[must_use]
pub fn full_name(ephemeral: &Ephemeral) -> String {
    format!("{}.{SERVICE_TYPE}", instance_name(ephemeral))
}

/// `ephemeral_id` із повного імені `<32 hex>._qrier._tcp.local.`. Великі літери, інша довжина, інший
/// тип служби — `None`.
#[must_use]
pub fn parse_full_name(full: &str) -> Option<Ephemeral> {
    let instance = full.strip_suffix(SERVICE_TYPE)?.strip_suffix('.')?;
    parse_instance(instance)
}

fn parse_instance(instance: &str) -> Option<Ephemeral> {
    let bytes = instance.as_bytes();
    if bytes.len() != 2 * EPHEMERAL_LEN {
        return None;
    }
    let mut out = [0; EPHEMERAL_LEN];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (slot, pair) in out.iter_mut().zip(pairs) {
        *slot = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(out)
}

fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Чи версія з TXT наша.
#[must_use]
pub fn version_matches(value: Option<&str>) -> bool {
    value == Some(VERSION)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_round_trips() {
        let ephemeral = [
            0x00, 0x01, 0x7f, 0x80, 0xab, 0xcd, 0xef, 0xff, 1, 2, 3, 4, 5, 6, 7, 8,
        ];
        let full = full_name(&ephemeral);
        assert_eq!(full, "00017f80abcdefff0102030405060708._qrier._tcp.local.");
        assert_eq!(parse_full_name(&full), Some(ephemeral));
        assert_eq!(
            host_name(&ephemeral),
            "00017f80abcdefff0102030405060708.local."
        );
    }

    #[test]
    fn foreign_names_are_refused() {
        let ok = "00017f80abcdefff0102030405060708";
        for bad in [
            format!("{}._qrier._tcp.local.", &ok[..30]),
            format!("{ok}0._qrier._tcp.local."),
            format!("{}._qrier._tcp.local.", ok.to_uppercase()),
            format!("{}g._qrier._tcp.local.", &ok[..31]),
            format!("{ok}._qrier._udp.local."),
            format!("{ok}._other._tcp.local."),
            format!("{ok}_qrier._tcp.local."),
            format!("x.{ok}._qrier._tcp.local."),
            String::new(),
        ] {
            assert_eq!(parse_full_name(&bad), None, "{bad}");
        }
    }

    #[test]
    fn only_version_one_matches() {
        assert!(version_matches(Some("1")));
        for other in [None, Some(""), Some("2"), Some("1 "), Some("01")] {
            assert!(!version_matches(other), "{other:?}");
        }
    }
}
