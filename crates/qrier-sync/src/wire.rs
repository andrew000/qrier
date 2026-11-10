//! Кодування і розбір повідомлень протоколу зустрічі, без стану.
//!
//! Формат записано байт-у-байт у `docs/protocol/sync.md`. Цілі числа мають порядок LE, а кожне
//! значення рівно одне кодування: надлишкові байти, ненульові зарезервовані значення й порушення
//! довжини дають [`SyncError::Malformed`]. Тому розбір і кодування повертають той самий вхід.

use qrier_crypto::{HybridCiphertext, HybridKemPublicKey};

use crate::SyncError;
use crate::filter::{self, Filter, FilterClass};

/// Найбільший відкритий текст одного повідомлення: 65 535 байтів Noise без тега на 16 байтів.
pub const MAX_PLAINTEXT: usize = 65_519;

/// Довжина заголовка [`Message::Chunk`].
pub const CHUNK_HEADER_LEN: usize = 8;
/// Довжина [`Message::Reveal`] без типу: 8 слотів по 16 байтів.
pub const REVEAL_SLOTS: usize = 8;
/// Довжина одного слота [`Message::Reveal`].
pub const REVEAL_SLOT_LEN: usize = 16;
/// Довжина префікса контакту.
pub const PREFIX_LEN: usize = 8;
/// Довжина запису [`Message::Prophet`]: префікс і `f32`.
pub const PROPHET_ENTRY_LEN: usize = PREFIX_LEN + 4;
/// Довжина `AckProof`.
pub const PROOF_LEN: usize = 32;
/// Найбільша кількість копій, яку може передати перша частина bundle.
pub const MAX_COPIES: u8 = 16;

const SALT_LEN: usize = 32;
const HELLO_FILTER_OFFSET: usize = 11 + SALT_LEN;

const TYPE_PQ_INIT: u8 = 0x01;
const TYPE_PQ_RESP: u8 = 0x02;
const TYPE_HELLO: u8 = 0x10;
const TYPE_REVEAL: u8 = 0x11;
const TYPE_CONTACTS: u8 = 0x12;
const TYPE_PROPHET: u8 = 0x13;
const TYPE_ACKS: u8 = 0x20;
const TYPE_RECONCILE: u8 = 0x30;
const TYPE_CHUNK: u8 = 0x40;
const TYPE_RECEIVED: u8 = 0x41;
const TYPE_DECLINE: u8 = 0x42;
const TYPE_DONE: u8 = 0x50;
const TYPE_ABORT: u8 = 0x51;

const CHUNK_FIRST: u8 = 0b01;
const CHUNK_LAST: u8 = 0b10;

/// Причина відмови від переданого bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DeclineReason {
    /// Bundle уже відомий.
    Known = 0,
    /// Вичерпано квоту цього peer.
    PeerQuota = 1,
    /// Немає місця.
    NoRoom = 2,
    /// Bundle неправильний.
    Invalid = 3,
    /// Перевищено ліміт частоти.
    RateLimit = 4,
    /// Перше повідомлення понад ліміт адресата на сесію (`INITIATIONS`): відмова після прийому, копії
    /// лишаються в кур'єра. Кур'єр більше не пропонує в цій сесії bundle з тим самим `dest_tag`
    /// (знахідка №9, ADR-0076).
    InitiationLimit = 5,
}

impl DeclineReason {
    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Known),
            1 => Some(Self::PeerQuota),
            2 => Some(Self::NoRoom),
            3 => Some(Self::Invalid),
            4 => Some(Self::RateLimit),
            5 => Some(Self::InitiationLimit),
            _ => None,
        }
    }
}

/// Причина аварійного завершення зустрічі.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AbortReason {
    /// Порушення формату або порядку повідомлень.
    Malformed = 0,
    /// Вичерпано допустимі порушення квот.
    Violations = 1,
    /// Внутрішня помилка цього вузла.
    Internal = 2,
}

impl AbortReason {
    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Malformed),
            1 => Some(Self::Violations),
            2 => Some(Self::Internal),
            _ => None,
        }
    }
}

/// Зміст `Hello`: грубе зведення сховища і фільтр адресата.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hello<'a> {
    /// `⌊log2(кількість + 1)⌋` bundle для ретрансляції, від 0 до 63. Нуль означає порожнє сховище.
    pub count_log2: u8,
    /// Найновіший `created_at / 3600`; 0 для порожнього сховища.
    pub newest_hour: u32,
    /// Найстаріший `created_at / 3600`, не більший за `newest_hour`; 0 для порожнього сховища.
    pub oldest_hour: u32,
    /// Сіль фільтра, нова на кожну зустріч.
    pub filter_salt: &'a [u8; SALT_LEN],
    /// Біти фільтра, рівно половина одиниць. Довжина визначає клас.
    pub filter: &'a [u8],
}

/// Частина bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk<'a> {
    /// Номер передачі: росте від 0 у межах напрямку.
    pub transfer_id: u16,
    /// Номер частини від 0.
    pub seq: u16,
    /// Чи це остання частина.
    pub last: bool,
    /// На першій частині кількість копій від 1 до [`MAX_COPIES`], на решті 0.
    pub copies: u8,
    /// Непорожні байти bundle.
    pub data: &'a [u8],
}

/// Одне повідомлення протоколу. Значення посилаються на вхідний буфер.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message<'a> {
    /// Ефемерний гібридний ключ, I → R.
    PqInit {
        /// `HybridKemPublicKey`.
        ek: &'a [u8],
    },
    /// Гібридний ciphertext, R → I.
    PqResp {
        /// `HybridCiphertext`.
        ct: &'a [u8],
    },
    /// Зведення і фільтр адресата.
    Hello(Hello<'a>),
    /// Сталі слоти розкриття контакту.
    Reveal {
        /// 8 слотів по 16 байтів разом.
        slots: &'a [u8],
    },
    /// Префікси контактів.
    Contacts {
        /// Кратно [`PREFIX_LEN`].
        prefixes: &'a [u8],
    },
    /// Оцінки PRoPHET для спільних контактів.
    Prophet {
        /// Кратно [`PROPHET_ENTRY_LEN`]; кожне `p` лежить у `[0, 1]`.
        entries: &'a [u8],
    },
    /// Докази доставки.
    Acks {
        /// Від 1 до 255 доказів по [`PROOF_LEN`] байтів.
        proofs: &'a [u8],
    },
    /// Фільтр звіряння сховищ.
    Reconcile {
        /// Сіль фільтра.
        salt: &'a [u8; SALT_LEN],
        /// Біти фільтра, рівно половина одиниць.
        filter: &'a [u8],
    },
    /// Частина bundle.
    Chunk(Chunk<'a>),
    /// Ці bundle зафіксовано у сховищі отримувача.
    Received {
        /// Від 1 до 255 номерів передач по 2 байти LE.
        transfers: &'a [u8],
    },
    /// Відмова від bundle.
    Decline {
        /// Номер передачі.
        transfer_id: u16,
        /// Причина.
        reason: DeclineReason,
    },
    /// Цей напрямок більше нічого не надсилатиме, окрім `Received` і `Decline`.
    Done,
    /// Аварійне завершення.
    Abort {
        /// Причина.
        reason: AbortReason,
    },
}

/// Читає поля зліва направо; будь-яка нестача дає помилку.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], SyncError> {
        if self.0.len() < len {
            return Err(SyncError::Malformed);
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], SyncError> {
        self.take(N)?.try_into().map_err(|_| SyncError::Malformed)
    }

    fn byte(&mut self) -> Result<u8, SyncError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, SyncError> {
        Ok(u16::from_le_bytes(*self.array()?))
    }

    fn u32(&mut self) -> Result<u32, SyncError> {
        Ok(u32::from_le_bytes(*self.array()?))
    }

    fn finish(self) -> Result<(), SyncError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(SyncError::Malformed)
        }
    }
}

/// Перевіряє запис `Prophet`: `p` у `[0, 1]`, без NaN і від'ємного нуля, інакше кодування не єдине.
fn valid_probability(bytes: [u8; 4]) -> bool {
    let value = f32::from_le_bytes(bytes);
    (0.0..=1.0).contains(&value) && value.is_sign_positive()
}

impl<'a> Message<'a> {
    /// Розбирає одне повідомлення цілком.
    ///
    /// # Помилки
    ///
    /// [`SyncError::Malformed`] за будь-якого порушення формату.
    ///
    /// # Приклад
    ///
    /// ```
    /// use qrier_sync::{DeclineReason, Message};
    ///
    /// let message = Message::decode(&[0x42, 0x2a, 0x00, 0x01])?;
    /// assert_eq!(
    ///     message,
    ///     Message::Decline { transfer_id: 42, reason: DeclineReason::PeerQuota },
    /// );
    /// assert!(Message::decode(&[0x42, 0x2a, 0x00, 0x09]).is_err());
    /// # Ok::<(), qrier_sync::SyncError>(())
    /// ```
    pub fn decode(bytes: &'a [u8]) -> Result<Self, SyncError> {
        if bytes.len() > MAX_PLAINTEXT {
            return Err(SyncError::Malformed);
        }
        let mut reader = Reader(bytes);
        let message = match reader.byte()? {
            TYPE_PQ_INIT => Self::PqInit {
                ek: reader.take(HybridKemPublicKey::LEN)?,
            },
            TYPE_PQ_RESP => Self::PqResp {
                ct: reader.take(HybridCiphertext::LEN)?,
            },
            TYPE_HELLO => Self::Hello(Hello::read(&mut reader)?),
            TYPE_REVEAL => Self::Reveal {
                slots: reader.take(REVEAL_SLOTS * REVEAL_SLOT_LEN)?,
            },
            TYPE_CONTACTS => {
                let count = usize::from(reader.u16()?);
                Self::Contacts {
                    prefixes: reader.take(count * PREFIX_LEN)?,
                }
            }
            TYPE_PROPHET => {
                let count = usize::from(reader.u16()?);
                let entries = reader.take(count * PROPHET_ENTRY_LEN)?;
                let (records, _) = entries.as_chunks::<PROPHET_ENTRY_LEN>();
                let valid = records
                    .iter()
                    .all(|entry| valid_probability([entry[8], entry[9], entry[10], entry[11]]));
                if !valid {
                    return Err(SyncError::Malformed);
                }
                Self::Prophet { entries }
            }
            TYPE_ACKS => {
                let count = usize::from(reader.byte()?);
                if count == 0 {
                    return Err(SyncError::Malformed);
                }
                Self::Acks {
                    proofs: reader.take(count * PROOF_LEN)?,
                }
            }
            TYPE_RECONCILE => {
                let salt = reader.array()?;
                let log2_bytes = reader.byte()?;
                if !(filter::MIN_RECONCILE_LOG2..=filter::MAX_RECONCILE_LOG2).contains(&log2_bytes)
                {
                    return Err(SyncError::Malformed);
                }
                let filter = reader.take(1 << log2_bytes)?;
                if !Filter::has_half_weight(filter) {
                    return Err(SyncError::Malformed);
                }
                Self::Reconcile { salt, filter }
            }
            TYPE_CHUNK => Self::Chunk(Chunk::read(&mut reader)?),
            TYPE_RECEIVED => {
                let count = usize::from(reader.byte()?);
                if count == 0 {
                    return Err(SyncError::Malformed);
                }
                Self::Received {
                    transfers: reader.take(count * 2)?,
                }
            }
            TYPE_DECLINE => Self::Decline {
                transfer_id: reader.u16()?,
                reason: DeclineReason::from_byte(reader.byte()?).ok_or(SyncError::Malformed)?,
            },
            TYPE_DONE => Self::Done,
            TYPE_ABORT => Self::Abort {
                reason: AbortReason::from_byte(reader.byte()?).ok_or(SyncError::Malformed)?,
            },
            _ => return Err(SyncError::Malformed),
        };
        reader.finish()?;
        Ok(message)
    }

    /// Кодує повідомлення.
    ///
    /// # Помилки
    ///
    /// [`SyncError::Malformed`], якщо значення не має кодування: розбір його не прийняв би.
    pub fn encode(&self) -> Result<Vec<u8>, SyncError> {
        let mut out = Vec::with_capacity(self.encoded_len());
        match self {
            Self::PqInit { ek } => {
                out.push(TYPE_PQ_INIT);
                out.extend_from_slice(ek);
            }
            Self::PqResp { ct } => {
                out.push(TYPE_PQ_RESP);
                out.extend_from_slice(ct);
            }
            Self::Hello(hello) => hello.write(&mut out)?,
            Self::Reveal { slots } => {
                out.push(TYPE_REVEAL);
                out.extend_from_slice(slots);
            }
            Self::Contacts { prefixes } => {
                out.push(TYPE_CONTACTS);
                write_count(&mut out, prefixes.len() / PREFIX_LEN)?;
                out.extend_from_slice(prefixes);
            }
            Self::Prophet { entries } => {
                out.push(TYPE_PROPHET);
                write_count(&mut out, entries.len() / PROPHET_ENTRY_LEN)?;
                out.extend_from_slice(entries);
            }
            Self::Acks { proofs } => {
                out.push(TYPE_ACKS);
                out.push(short_count(proofs.len() / PROOF_LEN)?);
                out.extend_from_slice(proofs);
            }
            Self::Reconcile { salt, filter } => {
                out.push(TYPE_RECONCILE);
                out.extend_from_slice(&salt[..]);
                let log2_bytes = u8::try_from(filter.len().trailing_zeros())
                    .map_err(|_| SyncError::Malformed)?;
                out.push(log2_bytes);
                out.extend_from_slice(filter);
            }
            Self::Chunk(chunk) => chunk.write(&mut out),
            Self::Received { transfers } => {
                out.push(TYPE_RECEIVED);
                out.push(short_count(transfers.len() / 2)?);
                out.extend_from_slice(transfers);
            }
            Self::Decline {
                transfer_id,
                reason,
            } => {
                out.push(TYPE_DECLINE);
                out.extend_from_slice(&transfer_id.to_le_bytes());
                out.push(*reason as u8);
            }
            Self::Done => out.push(TYPE_DONE),
            Self::Abort { reason } => {
                out.push(TYPE_ABORT);
                out.push(*reason as u8);
            }
        }
        // Спільна перевірка: те, що не розбирається, не повинно вийти на лінк.
        Message::decode(&out)?;
        Ok(out)
    }

    fn encoded_len(&self) -> usize {
        match self {
            Self::PqInit { ek } => 1 + ek.len(),
            Self::PqResp { ct } => 1 + ct.len(),
            Self::Hello(hello) => HELLO_FILTER_OFFSET + hello.filter.len(),
            Self::Reveal { slots } => 1 + slots.len(),
            Self::Contacts { prefixes } => 3 + prefixes.len(),
            Self::Prophet { entries } => 3 + entries.len(),
            Self::Acks { proofs } => 2 + proofs.len(),
            Self::Reconcile { filter, .. } => 2 + SALT_LEN + filter.len(),
            Self::Chunk(chunk) => CHUNK_HEADER_LEN + chunk.data.len(),
            Self::Received { transfers } => 2 + transfers.len(),
            Self::Decline { .. } => 4,
            Self::Done => 1,
            Self::Abort { .. } => 2,
        }
    }
}

fn write_count(out: &mut Vec<u8>, count: usize) -> Result<(), SyncError> {
    let count = u16::try_from(count).map_err(|_| SyncError::Malformed)?;
    out.extend_from_slice(&count.to_le_bytes());
    Ok(())
}

fn short_count(count: usize) -> Result<u8, SyncError> {
    u8::try_from(count).map_err(|_| SyncError::Malformed)
}

impl<'a> Hello<'a> {
    fn read(reader: &mut Reader<'a>) -> Result<Self, SyncError> {
        let class = FilterClass::from_id(reader.byte()?).ok_or(SyncError::Malformed)?;
        let count_log2 = reader.byte()?;
        let newest_hour = reader.u32()?;
        let oldest_hour = reader.u32()?;
        let filter_salt = reader.array()?;
        let filter = reader.take(class.bytes())?;
        let empty_is_exact = count_log2 != 0 || (newest_hour == 0 && oldest_hour == 0);
        if count_log2 > 63 || oldest_hour > newest_hour || !empty_is_exact {
            return Err(SyncError::Malformed);
        }
        if !Filter::has_half_weight(filter) {
            return Err(SyncError::Malformed);
        }
        Ok(Self {
            count_log2,
            newest_hour,
            oldest_hour,
            filter_salt,
            filter,
        })
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), SyncError> {
        let class = FilterClass::from_bytes(self.filter.len()).ok_or(SyncError::Malformed)?;
        out.push(TYPE_HELLO);
        out.push(class.id());
        out.push(self.count_log2);
        out.extend_from_slice(&self.newest_hour.to_le_bytes());
        out.extend_from_slice(&self.oldest_hour.to_le_bytes());
        out.extend_from_slice(&self.filter_salt[..]);
        out.extend_from_slice(self.filter);
        Ok(())
    }
}

impl<'a> Chunk<'a> {
    fn read(reader: &mut Reader<'a>) -> Result<Self, SyncError> {
        let transfer_id = reader.u16()?;
        let seq = reader.u16()?;
        let flags = reader.byte()?;
        let copies = reader.byte()?;
        let reserved = reader.byte()?;
        let data = reader.0;
        reader.0 = &[];
        let first = flags & CHUNK_FIRST != 0;
        // Нуль на першій частині означає збіг фільтра адресата: bundle для нього, а не копія (ADR-0063).
        let copies_valid = if first {
            copies <= MAX_COPIES
        } else {
            copies == 0
        };
        if flags & !(CHUNK_FIRST | CHUNK_LAST) != 0
            || reserved != 0
            || data.is_empty()
            || first != (seq == 0)
            || !copies_valid
        {
            return Err(SyncError::Malformed);
        }
        Ok(Self {
            transfer_id,
            seq,
            last: flags & CHUNK_LAST != 0,
            copies,
            data,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        let mut flags = 0;
        if self.seq == 0 {
            flags |= CHUNK_FIRST;
        }
        if self.last {
            flags |= CHUNK_LAST;
        }
        out.push(TYPE_CHUNK);
        out.extend_from_slice(&self.transfer_id.to_le_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.push(flags);
        out.push(self.copies);
        out.push(0);
        out.extend_from_slice(self.data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Типове значення задано тут, мутаційний режим знижує його через `PROPTEST_CASES`
    /// (`docs/research/mutation-testing.md`).
    fn cases(default: u32) -> u32 {
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|text| text.parse().ok())
            .unwrap_or(default)
    }

    fn half(len: usize) -> Vec<u8> {
        let mut bits = vec![0u8; len];
        bits[..len / 2].fill(0xff);
        bits
    }

    fn round_trip(bytes: &[u8]) {
        let message = Message::decode(bytes).unwrap();
        assert_eq!(message.encode().unwrap(), bytes);
    }

    fn rejected(bytes: &[u8]) {
        assert_eq!(
            Message::decode(bytes),
            Err(SyncError::Malformed),
            "{bytes:02x?}"
        );
    }

    fn hello_bytes(class: u8, count: u8, newest: u32, oldest: u32, filter: &[u8]) -> Vec<u8> {
        let mut out = vec![TYPE_HELLO, class, count];
        out.extend_from_slice(&newest.to_le_bytes());
        out.extend_from_slice(&oldest.to_le_bytes());
        out.extend_from_slice(&[7u8; SALT_LEN]);
        out.extend_from_slice(filter);
        out
    }

    #[test]
    fn hello_has_exactly_the_published_length_and_field_offsets() {
        let filter = half(2048);
        let bytes = hello_bytes(0, 9, 500_000, 400_000, &filter);
        assert_eq!(bytes.len(), 2_091);
        round_trip(&bytes);
        let Message::Hello(hello) = Message::decode(&bytes).unwrap() else {
            panic!("не hello");
        };
        assert_eq!(hello.count_log2, 9);
        assert_eq!(hello.newest_hour, 500_000);
        assert_eq!(hello.oldest_hour, 400_000);
        assert_eq!(hello.filter_salt, &[7u8; SALT_LEN]);
        assert_eq!(hello.filter, &filter[..]);

        let large = hello_bytes(1, 0, 0, 0, &half(4096));
        assert_eq!(large.len(), 4_139);
        round_trip(&large);
    }

    #[test]
    fn hello_rejects_every_field_out_of_range() {
        let filter = half(2048);
        rejected(&hello_bytes(2, 1, 2, 1, &filter));
        rejected(&hello_bytes(1, 1, 2, 1, &filter));
        rejected(&hello_bytes(0, 64, 2, 1, &filter));
        rejected(&hello_bytes(0, 1, 1, 2, &filter));
        // Порожнє сховище має рівно одне кодування.
        rejected(&hello_bytes(0, 0, 1, 0, &filter));
        rejected(&hello_bytes(0, 0, 1, 1, &filter));
        round_trip(&hello_bytes(0, 63, 2, 2, &filter));

        let mut heavy = filter.clone();
        heavy[1024] = 1;
        rejected(&hello_bytes(0, 1, 2, 1, &heavy));
        let mut light = filter.clone();
        light[0] = 0xfe;
        rejected(&hello_bytes(0, 1, 2, 1, &light));
        rejected(&hello_bytes(0, 1, 2, 1, &vec![0xff; 2048]));
        rejected(&hello_bytes(0, 1, 2, 1, &vec![0; 2048]));
        rejected(&hello_bytes(0, 1, 2, 1, &filter[..2047]));
        let mut long = hello_bytes(0, 1, 2, 1, &filter);
        long.push(0);
        rejected(&long);
    }

    #[test]
    fn pq_messages_have_exact_lengths() {
        for (kind, len) in [(TYPE_PQ_INIT, 1216), (TYPE_PQ_RESP, 1120)] {
            let mut bytes = vec![kind];
            bytes.resize(1 + len, 3);
            round_trip(&bytes);
            rejected(&bytes[..len]);
            bytes.push(0);
            rejected(&bytes);
        }
    }

    #[test]
    fn reveal_has_a_constant_length() {
        let mut bytes = vec![TYPE_REVEAL];
        bytes.resize(129, 3);
        round_trip(&bytes);
        rejected(&bytes[..128]);
        bytes.push(0);
        rejected(&bytes);
    }

    #[test]
    fn lists_match_their_counts() {
        round_trip(&[TYPE_CONTACTS, 0, 0]);
        let mut contacts = vec![TYPE_CONTACTS, 2, 0];
        contacts.extend_from_slice(&[9u8; 16]);
        round_trip(&contacts);
        rejected(&contacts[..18]);
        contacts.push(0);
        rejected(&contacts);

        let mut acks = vec![TYPE_ACKS, 1];
        acks.extend_from_slice(&[9u8; 32]);
        round_trip(&acks);
        rejected(&acks[..33]);
        rejected(&[TYPE_ACKS, 0]);
        let mut full = vec![TYPE_ACKS, 255];
        full.extend_from_slice(&vec![9u8; 255 * 32]);
        round_trip(&full);

        round_trip(&[TYPE_RECEIVED, 2, 1, 0, 2, 0]);
        rejected(&[TYPE_RECEIVED, 0]);
        rejected(&[TYPE_RECEIVED, 2, 1, 0, 2]);
    }

    fn prophet_entry(value: [u8; 4]) -> Vec<u8> {
        let mut bytes = vec![TYPE_PROPHET, 1, 0];
        bytes.extend_from_slice(&[9u8; 8]);
        bytes.extend_from_slice(&value);
        bytes
    }

    #[test]
    fn prophet_values_stay_within_probability() {
        round_trip(&[TYPE_PROPHET, 0, 0]);
        round_trip(&prophet_entry(0.0f32.to_le_bytes()));
        round_trip(&prophet_entry(1.0f32.to_le_bytes()));
        round_trip(&prophet_entry(0.5f32.to_le_bytes()));
        rejected(&prophet_entry(1.0000001f32.to_le_bytes()));
        rejected(&prophet_entry((-0.5f32).to_le_bytes()));
        rejected(&prophet_entry((-0.0f32).to_le_bytes()));
        rejected(&prophet_entry(f32::NAN.to_le_bytes()));
        rejected(&prophet_entry(f32::INFINITY.to_le_bytes()));
    }

    fn reconcile_bytes(log2_bytes: u8, filter: &[u8]) -> Vec<u8> {
        let mut out = vec![TYPE_RECONCILE];
        out.extend_from_slice(&[5u8; SALT_LEN]);
        out.push(log2_bytes);
        out.extend_from_slice(filter);
        out
    }

    #[test]
    fn reconcile_bounds_are_exact() {
        round_trip(&reconcile_bytes(6, &half(64)));
        round_trip(&reconcile_bytes(15, &half(32_768)));
        rejected(&reconcile_bytes(5, &half(32)));
        rejected(&reconcile_bytes(16, &half(65_400)));
        rejected(&reconcile_bytes(6, &half(128)));
        rejected(&reconcile_bytes(7, &half(64)));
        rejected(&reconcile_bytes(6, &[0xff; 64]));
    }

    fn chunk_bytes(flags: u8, seq: u16, copies: u8, reserved: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![TYPE_CHUNK];
        out.extend_from_slice(&42u16.to_le_bytes());
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&[flags, copies, reserved]);
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn chunk_flags_copies_and_reserved_are_exact() {
        round_trip(&chunk_bytes(0b01, 0, 1, 0, b"x"));
        round_trip(&chunk_bytes(0b11, 0, 16, 0, b"x"));
        // Нуль на першій частині: збіг фільтра адресата, а не копія (ADR-0063).
        round_trip(&chunk_bytes(0b01, 0, 0, 0, b"x"));
        round_trip(&chunk_bytes(0b00, 1, 0, 0, b"x"));
        round_trip(&chunk_bytes(0b10, 7, 0, 0, b"x"));
        let bytes = chunk_bytes(0b10, 7, 0, 0, b"xy");
        let Message::Chunk(chunk) = Message::decode(&bytes).unwrap() else {
            panic!("не chunk");
        };
        assert_eq!(
            (
                chunk.transfer_id,
                chunk.seq,
                chunk.last,
                chunk.copies,
                chunk.data
            ),
            (42, 7, true, 0, &b"xy"[..])
        );

        rejected(&chunk_bytes(0b01, 0, 17, 0, b"x"));
        rejected(&chunk_bytes(0b00, 1, 1, 0, b"x"));
        rejected(&chunk_bytes(0b100, 1, 0, 0, b"x"));
        rejected(&chunk_bytes(0b01, 0, 1, 1, b"x"));
        rejected(&chunk_bytes(0b01, 0, 1, 0, b""));
        rejected(&chunk_bytes(0b01, 1, 1, 0, b"x"));
        rejected(&chunk_bytes(0b00, 0, 0, 0, b"x"));
        rejected(&chunk_bytes(0b01, 0, 1, 0, &[0u8; MAX_PLAINTEXT - 7]));
        round_trip(&chunk_bytes(0b01, 0, 1, 0, &vec![0u8; MAX_PLAINTEXT - 8]));
    }

    #[test]
    fn small_messages_match_the_published_bytes() {
        assert_eq!(Message::Done.encode().unwrap(), [0x50]);
        assert_eq!(
            Message::Decline {
                transfer_id: 42,
                reason: DeclineReason::PeerQuota
            }
            .encode()
            .unwrap(),
            [0x42, 0x2a, 0x00, 0x01]
        );
        assert_eq!(
            Message::Abort {
                reason: AbortReason::Violations
            }
            .encode()
            .unwrap(),
            [0x51, 0x01]
        );
        rejected(&[0x50, 0]);
        round_trip(&[TYPE_DECLINE, 0, 0, 5]);
        rejected(&[TYPE_DECLINE, 0, 0, 6]);
        rejected(&[TYPE_DECLINE, 0, 0]);
        rejected(&[TYPE_ABORT, 3]);
        rejected(&[TYPE_ABORT]);
        rejected(&[]);
        rejected(&[0x7f]);
    }

    #[test]
    fn every_reason_round_trips() {
        for reason in 0..=4 {
            round_trip(&[TYPE_DECLINE, 1, 0, reason]);
        }
        for reason in 0..=2 {
            round_trip(&[TYPE_ABORT, reason]);
        }
    }

    #[test]
    fn values_without_an_encoding_are_refused() {
        let filter = half(100);
        let hello = Hello {
            count_log2: 1,
            newest_hour: 1,
            oldest_hour: 1,
            filter_salt: &[0; SALT_LEN],
            filter: &filter,
        };
        assert_eq!(Message::Hello(hello).encode(), Err(SyncError::Malformed));
        assert_eq!(
            Message::Acks { proofs: &[] }.encode(),
            Err(SyncError::Malformed)
        );
        assert_eq!(
            Message::Contacts { prefixes: &[0; 7] }.encode(),
            Err(SyncError::Malformed)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: cases(256),
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        /// Будь-який прийнятий вхід кодується назад у ті самі байти.
        #[test]
        fn accepted_input_is_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            if let Ok(message) = Message::decode(&bytes) {
                prop_assert_eq!(message.encode().unwrap(), bytes);
            }
        }

        #[test]
        fn accepted_input_of_a_known_type_is_canonical(
            kind in prop::sample::select(vec![
                TYPE_REVEAL, TYPE_CONTACTS, TYPE_PROPHET, TYPE_ACKS, TYPE_CHUNK, TYPE_RECEIVED,
                TYPE_DECLINE, TYPE_DONE, TYPE_ABORT,
            ]),
            tail in proptest::collection::vec(any::<u8>(), 0..300),
        ) {
            let mut bytes = vec![kind];
            bytes.extend_from_slice(&tail);
            if let Ok(message) = Message::decode(&bytes) {
                prop_assert_eq!(message.encode().unwrap(), bytes);
            }
        }
    }
}
