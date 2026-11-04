//! Заголовок bundle: 106 байтів фіксованої довжини.
//!
//! Усі поля мають тип `u8` або `[u8; N]`, тому `postcard` кодує їх без довжин і без varint:
//! неканонічних кодувань не існує, а поля мають сталі зміщення (ADR-0017).

use serde::{Deserialize, Serialize};

use crate::BundleError;
use crate::class::SizeClass;

/// Довжина заголовка.
pub const HEADER_LEN: usize = 106;
/// Довжина незмінних полів без `pow`: вони є AAD шифрування.
pub const AAD_LEN: usize = 49;
/// Поточна версія формату.
pub const VERSION: u8 = 1;
/// Найбільший `ttl`: 30 діб.
pub const MAX_TTL_SECONDS: u32 = 30 * 24 * 60 * 60;
/// Точність `created_at`: одна година.
pub const CREATED_AT_PRECISION: u64 = 60 * 60;
/// Найбільший `priority`. Менше значення означає вищий пріоритет.
pub const MAX_PRIORITY: u8 = 3;

const FLAG_NO_RELAY: u8 = 0b0000_0001;

/// Вид bundle. Кур'єр бачить це значення.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Повідомлення 1:1.
    Direct,
    /// Повідомлення групи.
    Group,
    /// Пост каналу.
    Channel,
    /// Підтвердження доставки.
    Ack,
    /// Контактна картка.
    PreKeyBundle,
    /// Службовий пакет.
    Control,
}

impl Kind {
    const fn as_byte(self) -> u8 {
        match self {
            Self::Direct => 0,
            Self::Group => 1,
            Self::Channel => 2,
            Self::Ack => 3,
            Self::PreKeyBundle => 4,
            Self::Control => 5,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Direct),
            1 => Some(Self::Group),
            2 => Some(Self::Channel),
            3 => Some(Self::Ack),
            4 => Some(Self::PreKeyBundle),
            5 => Some(Self::Control),
            _ => None,
        }
    }
}

/// Прапорці bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flags(u8);

impl Flags {
    /// Без прапорців.
    pub const NONE: Self = Self(0);
    /// Файл лише по прямому лінку: кур'єр не повинен брати цей bundle.
    pub const NO_RELAY: Self = Self(FLAG_NO_RELAY);

    /// Чи заборонено ретрансляцію.
    #[must_use]
    pub const fn no_relay(self) -> bool {
        self.0 & FLAG_NO_RELAY != 0
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        if byte & !FLAG_NO_RELAY == 0 {
            Some(Self(byte))
        } else {
            None
        }
    }
}

/// Заголовок у вигляді полів кодування. Перевірка значень виконується окремо.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Header {
    pub(crate) version: u8,
    pub(crate) bundle_id: [u8; 32],
    pub(crate) kind: u8,
    pub(crate) flags: u8,
    pub(crate) dest_tag: [u8; 16],
    pub(crate) route_hint: [u8; 16],
    pub(crate) ack_commit: [u8; 16],
    pub(crate) created_at: [u8; 8],
    pub(crate) ttl: [u8; 4],
    pub(crate) hops: u8,
    pub(crate) priority: u8,
    pub(crate) pow: [u8; 8],
    pub(crate) size_class: u8,
}

impl Header {
    /// Кодує заголовок у `out`. Довжина кодування стала, тому помилка неможлива.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        let mut bytes = [0u8; HEADER_LEN];
        let written = postcard::to_slice(self, &mut bytes).map_or(0, |slice| slice.len());
        debug_assert_eq!(written, HEADER_LEN);
        out.extend_from_slice(&bytes);
    }

    /// Читає заголовок із початку `bytes`.
    pub(crate) fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), BundleError> {
        postcard::take_from_bytes(bytes).map_err(|_| BundleError::InvalidLength)
    }

    /// Незмінні поля без `pow`, `bundle_id`, `route_hint` і `hops`: це AAD шифрування.
    pub(crate) fn aad(&self) -> [u8; AAD_LEN] {
        let mut out = [0u8; AAD_LEN];
        let mut position = 0;
        for part in [
            &[self.version][..],
            &[self.kind],
            &[self.flags],
            &self.dest_tag,
            &self.ack_commit,
            &self.created_at,
            &self.ttl,
            &[self.priority],
            &[self.size_class],
        ] {
            out[position..position + part.len()].copy_from_slice(part);
            position += part.len();
        }
        out
    }

    /// Перевіряє значення полів. Довжину і `bundle_id` перевіряє `Bundle::from_bytes`.
    pub(crate) fn validate(&self) -> Result<(), BundleError> {
        if self.version != VERSION {
            return Err(BundleError::UnsupportedVersion);
        }
        self.kind()?;
        Flags::from_byte(self.flags).ok_or(BundleError::UnknownFlags)?;
        validate_priority(self.priority)?;
        validate_ttl(self.ttl())?;
        if !self.created_at().is_multiple_of(CREATED_AT_PRECISION) {
            return Err(BundleError::InvalidCreatedAt);
        }
        Ok(())
    }

    pub(crate) fn kind(&self) -> Result<Kind, BundleError> {
        Kind::from_byte(self.kind).ok_or(BundleError::UnknownKind)
    }

    pub(crate) fn flags(&self) -> Flags {
        // Значення перевірено в `validate`; невідомі біти не мають значення для геттера.
        Flags(self.flags)
    }

    pub(crate) fn created_at(&self) -> u64 {
        u64::from_le_bytes(self.created_at)
    }

    pub(crate) fn ttl(&self) -> u32 {
        u32::from_le_bytes(self.ttl)
    }

    pub(crate) fn size_class(&self) -> Option<SizeClass> {
        SizeClass::from_byte(self.size_class)
    }
}

pub(crate) const fn kind_byte(kind: Kind) -> u8 {
    kind.as_byte()
}

pub(crate) const fn flags_byte(flags: Flags) -> u8 {
    flags.0
}

pub(crate) const fn validate_priority(priority: u8) -> Result<(), BundleError> {
    if priority > MAX_PRIORITY {
        Err(BundleError::InvalidPriority)
    } else {
        Ok(())
    }
}

pub(crate) const fn validate_ttl(ttl: u32) -> Result<(), BundleError> {
    if ttl == 0 || ttl > MAX_TTL_SECONDS {
        Err(BundleError::InvalidTtl)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Header {
        Header {
            version: 0x01,
            bundle_id: [0x11; 32],
            kind: 0x02,
            flags: 0x03,
            dest_tag: [0x22; 16],
            route_hint: [0x33; 16],
            ack_commit: [0x44; 16],
            created_at: [0x55; 8],
            ttl: [0x66; 4],
            hops: 0x07,
            priority: 0x08,
            pow: [0x77; 8],
            size_class: 0x09,
        }
    }

    /// Формат байт-у-байт: зміщення кожного поля фіксовані.
    #[test]
    fn encoding_has_exact_field_offsets() {
        let mut bytes = Vec::new();
        sample().encode(&mut bytes);
        assert_eq!(bytes.len(), HEADER_LEN);
        assert_eq!(bytes[0], 0x01);
        assert_eq!(&bytes[1..33], &[0x11; 32]);
        assert_eq!(bytes[33], 0x02);
        assert_eq!(bytes[34], 0x03);
        assert_eq!(&bytes[35..51], &[0x22; 16]);
        assert_eq!(&bytes[51..67], &[0x33; 16]);
        assert_eq!(&bytes[67..83], &[0x44; 16]);
        assert_eq!(&bytes[83..91], &[0x55; 8]);
        assert_eq!(&bytes[91..95], &[0x66; 4]);
        assert_eq!(bytes[95], 0x07);
        assert_eq!(bytes[96], 0x08);
        assert_eq!(&bytes[97..105], &[0x77; 8]);
        assert_eq!(bytes[105], 0x09);
    }

    #[test]
    fn decode_returns_the_rest_and_rejects_short_input() {
        let mut bytes = Vec::new();
        sample().encode(&mut bytes);
        bytes.extend_from_slice(b"payload");
        let (header, rest) = Header::decode(&bytes).unwrap();
        assert_eq!(header, sample());
        assert_eq!(rest, b"payload");
        assert_eq!(
            Header::decode(&bytes[..HEADER_LEN - 1]).unwrap_err(),
            BundleError::InvalidLength
        );
    }

    /// Великі значення не змінюють довжини: у форматі немає varint.
    #[test]
    fn extreme_values_keep_the_length() {
        let mut header = sample();
        header.created_at = u64::MAX.to_le_bytes();
        header.ttl = u32::MAX.to_le_bytes();
        header.hops = u8::MAX;
        let mut bytes = Vec::new();
        header.encode(&mut bytes);
        assert_eq!(bytes.len(), HEADER_LEN);
    }

    #[test]
    fn aad_has_the_documented_layout_and_excludes_mutable_fields() {
        let header = sample();
        let aad = header.aad();
        assert_eq!(aad[0], 0x01);
        assert_eq!(aad[1], 0x02);
        assert_eq!(aad[2], 0x03);
        assert_eq!(&aad[3..19], &[0x22; 16]);
        assert_eq!(&aad[19..35], &[0x44; 16]);
        assert_eq!(&aad[35..43], &[0x55; 8]);
        assert_eq!(&aad[43..47], &[0x66; 4]);
        assert_eq!(aad[47], 0x08);
        assert_eq!(aad[48], 0x09);

        let mut other = header;
        other.bundle_id = [0; 32];
        other.route_hint = [0; 16];
        other.hops = 0;
        other.pow = [0; 8];
        assert_eq!(other.aad(), aad);
    }

    #[test]
    fn every_kind_round_trips_and_unknown_is_rejected() {
        for kind in [
            Kind::Direct,
            Kind::Group,
            Kind::Channel,
            Kind::Ack,
            Kind::PreKeyBundle,
            Kind::Control,
        ] {
            assert_eq!(Kind::from_byte(kind.as_byte()), Some(kind));
        }
        assert_eq!(Kind::from_byte(6), None);
    }

    #[test]
    fn flags_accept_only_known_bits() {
        assert!(!Flags::NONE.no_relay());
        assert!(Flags::NO_RELAY.no_relay());
        assert_eq!(Flags::from_byte(0), Some(Flags::NONE));
        assert_eq!(Flags::from_byte(1), Some(Flags::NO_RELAY));
        assert_eq!(Flags::from_byte(2), None);
        assert_eq!(Flags::from_byte(0x81), None);
    }

    #[test]
    fn value_limits_are_inclusive() {
        assert!(validate_priority(MAX_PRIORITY).is_ok());
        assert_eq!(
            validate_priority(MAX_PRIORITY + 1).unwrap_err(),
            BundleError::InvalidPriority
        );
        assert!(validate_ttl(1).is_ok());
        assert!(validate_ttl(MAX_TTL_SECONDS).is_ok());
        assert_eq!(validate_ttl(0).unwrap_err(), BundleError::InvalidTtl);
        assert_eq!(
            validate_ttl(MAX_TTL_SECONDS + 1).unwrap_err(),
            BundleError::InvalidTtl
        );
    }
}
