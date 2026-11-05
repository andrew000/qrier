//! Bundle: заголовок і payload, збирання, розбір, `bundle_id`, `challenge` для PoW.
//!
//! ```text
//! immutable := version ‖ kind ‖ flags ‖ dest_tag ‖ ack_commit ‖ created_at ‖ ttl ‖ priority ‖ size_class
//! aad       := immutable
//! challenge := BLAKE3-derive_key("qrier 2026-11-04 bundle-pow v1", immutable ‖ payload)
//! bundle_id := BLAKE3-derive_key("qrier 2026-11-04 bundle-id v1", immutable ‖ pow ‖ payload)
//! ```
//!
//! **`bundle_id` не є автентифікацією.** Це хеш без ключа: кур'єр може змінити поле, перерахувати
//! ідентифікатор і отримати новий чинний bundle. Адресат відкине такий варіант, бо не зійдеться AAD,
//! а від заповнення сховищ варіантами захищають лише квоти на peer (ADR-0019).
//!
//! # Приклад
//!
//! ```
//! use qrier_bundle::{Bundle, BundleParams, Flags, Kind, SizeClass};
//! use qrier_crypto::tags::DestTag;
//! use rand_core::UnwrapErr;
//!
//! let mut rng = UnwrapErr(getrandom::SysRng);
//! let params = BundleParams {
//!     kind: Kind::Direct,
//!     flags: Flags::NONE,
//!     dest_tag: DestTag::from_bytes([7; 16]),
//!     route_hint: None,
//!     ack_commit: None,
//!     created_at: 1_800_000_000,
//!     ttl: 7 * 24 * 60 * 60,
//!     priority: 1,
//!     size_class: SizeClass::K1,
//! };
//! let prepared = params.prepare(&mut rng)?;
//! // Тут payload дає `Session::encrypt` із `prepared.aad()`.
//! let payload = vec![0u8; prepared.payload_capacity()];
//! let bundle = prepared.seal(payload, &mut rng)?;
//!
//! let bytes = bundle.to_bytes();
//! assert_eq!(bytes.len(), 1024);
//! assert_eq!(Bundle::from_bytes(&bytes)?.id(), bundle.id());
//! # Ok::<(), qrier_bundle::BundleError>(())
//! ```

use qrier_crypto::kdf::derive_key;
use qrier_crypto::tags::{AckCommit, DestTag, RouteHint};
use qrier_crypto::{PowParams, pow_solve, pow_verify};
use rand_core::CryptoRng;

use crate::BundleError;
use crate::class::SizeClass;
use crate::header::{
    AAD_LEN, CREATED_AT_PRECISION, Flags, HEADER_LEN, Header, Kind, VERSION, flags_byte, kind_byte,
    validate_priority, validate_ttl,
};

const CONTEXT_ID: &str = "qrier 2026-11-04 bundle-id v1";
const CONTEXT_POW: &str = "qrier 2026-11-04 bundle-pow v1";

/// Незмінні поля майбутнього bundle.
#[derive(Clone, Copy, Debug)]
pub struct BundleParams {
    /// Вид. [`Kind::Ack`] створює лише [`crate::AckProof::to_bundle`].
    pub kind: Kind,
    /// Прапорці.
    pub flags: Flags,
    /// Тег адресата.
    pub dest_tag: DestTag,
    /// Підказка для контактів адресата. За `None` поле заповнюється випадковими байтами, тому
    /// кур'єр не бачить вибору відправника, а довжина не змінюється.
    pub route_hint: Option<RouteHint>,
    /// Зобов'язання ACK. За `None`, як-от у групах, поле заповнюється випадковими байтами.
    pub ack_commit: Option<AckCommit>,
    /// Час створення, секунди Unix. Округлюється вниз до години.
    pub created_at: u64,
    /// Час життя в секундах, від 1 до 30 діб.
    pub ttl: u32,
    /// Пріоритет від 0 (найвищий) до 3 (найнижчий).
    pub priority: u8,
    /// Клас розміру.
    pub size_class: SizeClass,
}

impl BundleParams {
    /// Перевіряє значення й заповнює відсутні поля випадковими байтами.
    ///
    /// # Помилки
    ///
    /// [`BundleError::InvalidPriority`], [`BundleError::InvalidTtl`], а
    /// [`BundleError::UnsupportedKind`] для [`Kind::Ack`].
    pub fn prepare<R: CryptoRng + ?Sized>(
        self,
        rng: &mut R,
    ) -> Result<PreparedBundle, BundleError> {
        if self.kind == Kind::Ack {
            return Err(BundleError::UnsupportedKind);
        }
        let route_hint = match self.route_hint {
            Some(hint) => *hint.as_bytes(),
            None => random(rng),
        };
        let ack_commit = match self.ack_commit {
            Some(commit) => *commit.as_bytes(),
            None => random(rng),
        };
        PreparedBundle::new(&self, route_hint, ack_commit)
    }
}

fn random<const N: usize, R: CryptoRng + ?Sized>(rng: &mut R) -> [u8; N] {
    let mut out = [0u8; N];
    rng.fill_bytes(&mut out);
    out
}

/// Перевірені незмінні поля. Дає AAD для шифрування і збирає bundle.
#[derive(Clone, Debug)]
pub struct PreparedBundle {
    header: Header,
}

impl PreparedBundle {
    pub(crate) fn new(
        params: &BundleParams,
        route_hint: [u8; 16],
        ack_commit: [u8; 16],
    ) -> Result<Self, BundleError> {
        validate_priority(params.priority)?;
        validate_ttl(params.ttl)?;
        let created_at = params.created_at - params.created_at % CREATED_AT_PRECISION;
        Ok(Self {
            header: Header {
                version: VERSION,
                bundle_id: [0u8; 32],
                kind: kind_byte(params.kind),
                flags: flags_byte(params.flags),
                dest_tag: *params.dest_tag.as_bytes(),
                route_hint,
                ack_commit,
                created_at: created_at.to_le_bytes(),
                ttl: params.ttl.to_le_bytes(),
                hops: 0,
                priority: params.priority,
                pow: [0u8; 8],
                size_class: params.size_class.as_byte(),
            },
        })
    }

    /// AAD для `Session::encrypt` або `SenderKeyChain::encrypt`.
    #[must_use]
    pub fn aad(&self) -> [u8; AAD_LEN] {
        self.header.aad()
    }

    /// Ємність payload цього bundle.
    #[must_use]
    pub fn payload_capacity(&self) -> usize {
        self.size_class().payload_capacity()
    }

    fn size_class(&self) -> SizeClass {
        // Значення встановлює лише `new` із типу `SizeClass`.
        self.header.size_class().unwrap_or(SizeClass::K64)
    }

    fn check_payload(&self, payload: &[u8]) -> Result<(), BundleError> {
        if payload.len() == self.payload_capacity() {
            Ok(())
        } else {
            Err(BundleError::PayloadSize)
        }
    }

    /// Збирає bundle без PoW: поле `pow` випадкове, тому кур'єр не бачить, чи є PoW.
    ///
    /// # Помилки
    ///
    /// [`BundleError::PayloadSize`], якщо довжина payload не дорівнює ємності класу.
    pub fn seal<R: CryptoRng + ?Sized>(
        self,
        payload: Vec<u8>,
        rng: &mut R,
    ) -> Result<Bundle, BundleError> {
        self.check_payload(&payload)?;
        Ok(self.finish(random(rng), payload))
    }

    /// Збирає bundle із доказом роботи. Параметри мають надходити з локальних сталих.
    ///
    /// # Помилки
    ///
    /// [`BundleError::PayloadSize`], а [`BundleError::Crypto`] за недопустимих параметрів або
    /// вичерпання спроб.
    pub fn seal_with_pow(
        self,
        payload: Vec<u8>,
        params: PowParams,
        start: u64,
        max_attempts: u64,
    ) -> Result<Bundle, BundleError> {
        self.check_payload(&payload)?;
        let challenge = challenge_of(&self.header, &payload);
        let nonce = pow_solve(&challenge, params, start, max_attempts)?;
        Ok(self.finish(nonce, payload))
    }

    pub(crate) fn finish(mut self, pow: [u8; 8], payload: Vec<u8>) -> Bundle {
        self.header.pow = pow;
        self.header.bundle_id = id_of(&self.header, &payload);
        Bundle {
            header: self.header,
            payload,
        }
    }
}

fn id_of(header: &Header, payload: &[u8]) -> [u8; 32] {
    *derive_key(CONTEXT_ID, &[&header.aad(), &header.pow, payload])
}

fn challenge_of(header: &Header, payload: &[u8]) -> [u8; 32] {
    *derive_key(CONTEXT_POW, &[&header.aad(), payload])
}

/// Перевірений bundle: об'єкта з неправильним `bundle_id` не існує.
#[derive(Clone, PartialEq, Eq)]
pub struct Bundle {
    header: Header,
    payload: Vec<u8>,
}

impl Bundle {
    /// Найбільший розмір bundle.
    pub const MAX_LEN: usize = SizeClass::K64.bytes();

    /// Розбирає і перевіряє bundle.
    ///
    /// # Помилки
    ///
    /// [`BundleError::InvalidLength`], якщо довжина не дорівнює класу розміру; помилка значення
    /// відповідного поля; [`BundleError::ClassMismatch`], якщо `size_class` не відповідає довжині;
    /// [`BundleError::IdMismatch`], якщо `bundle_id` не збігається зі вмістом.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        let class = SizeClass::from_bundle_len(bytes.len()).ok_or(BundleError::InvalidLength)?;
        let (header, payload) = Header::decode(bytes)?;
        header.validate()?;
        if header.size_class() != Some(class) {
            return Err(BundleError::ClassMismatch);
        }
        if id_of(&header, payload) != header.bundle_id {
            return Err(BundleError::IdMismatch);
        }
        Ok(Self {
            header,
            payload: payload.to_vec(),
        })
    }

    /// Байти bundle.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        self.header.encode(&mut out);
        out.extend_from_slice(&self.payload);
        out
    }

    pub(crate) const fn pow(&self) -> &[u8; 8] {
        &self.header.pow
    }

    /// Ідентифікатор: `hops` і `route_hint` до нього не входять.
    #[must_use]
    pub const fn id(&self) -> &[u8; 32] {
        &self.header.bundle_id
    }

    /// Вид.
    #[must_use]
    pub fn kind(&self) -> Kind {
        // `from_bytes` і конструктори дають лише відомі значення.
        self.header.kind().unwrap_or(Kind::Control)
    }

    /// Прапорці.
    #[must_use]
    pub fn flags(&self) -> Flags {
        self.header.flags()
    }

    /// Тег адресата.
    #[must_use]
    pub const fn dest_tag(&self) -> DestTag {
        DestTag::from_bytes(self.header.dest_tag)
    }

    /// Підказка або випадкові байти: кур'єр не може їх відрізнити.
    #[must_use]
    pub const fn route_hint(&self) -> RouteHint {
        RouteHint::from_bytes(self.header.route_hint)
    }

    /// Зобов'язання ACK.
    #[must_use]
    pub const fn ack_commit(&self) -> AckCommit {
        AckCommit::from_bytes(self.header.ack_commit)
    }

    /// Час створення, округлений до години.
    #[must_use]
    pub fn created_at(&self) -> u64 {
        self.header.created_at()
    }

    /// Час життя в секундах. Відлік іде від моменту, коли вузол уперше побачив пакет.
    #[must_use]
    pub fn ttl(&self) -> u32 {
        self.header.ttl()
    }

    /// Лічильник переходів, лише статистика.
    #[must_use]
    pub const fn hops(&self) -> u8 {
        self.header.hops
    }

    /// Пріоритет за вказівкою відправника. Дорадчий: вузол ставить власний.
    #[must_use]
    pub const fn priority(&self) -> u8 {
        self.header.priority
    }

    /// Клас розміру.
    #[must_use]
    pub fn size_class(&self) -> SizeClass {
        SizeClass::from_bundle_len(HEADER_LEN + self.payload.len()).unwrap_or(SizeClass::K64)
    }

    /// Шифротекст.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// AAD для `Session::decrypt` або `SenderKeyReceiver::decrypt`.
    #[must_use]
    pub fn aad(&self) -> [u8; AAD_LEN] {
        self.header.aad()
    }

    /// Перевіряє доказ роботи. Параметри лише з локальних сталих (ADR-0011).
    ///
    /// # Помилки
    ///
    /// [`BundleError::Crypto`], якщо складність не досягнуто або параметри недопустимі.
    pub fn verify_pow(&self, params: PowParams) -> Result<(), BundleError> {
        pow_verify(
            &challenge_of(&self.header, &self.payload),
            &self.header.pow,
            params,
        )?;
        Ok(())
    }

    /// Збільшує лічильник переходів. На 255 лічильник лишається незмінним. `bundle_id` не змінюється.
    pub const fn increment_hops(&mut self) {
        self.header.hops = self.header.hops.saturating_add(1);
    }

    /// Прибирає підказку: записує випадкові байти. Задати підказку може лише відправник у
    /// [`BundleParams`]. `bundle_id` і довжина не змінюються.
    pub fn strip_route_hint<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) {
        self.header.route_hint = random(rng);
    }
}

impl core::fmt::Debug for Bundle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bundle")
            .field("kind", &self.kind())
            .field("size_class", &self.size_class())
            .field("hops", &self.header.hops)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;
    use qrier_crypto::CryptoError;

    const POW: PowParams = PowParams {
        mem_kib: 8,
        iterations: 1,
        difficulty_bits: 4,
    };

    fn params() -> BundleParams {
        BundleParams {
            kind: Kind::Direct,
            flags: Flags::NONE,
            dest_tag: DestTag::from_bytes([0x11; 16]),
            route_hint: Some(RouteHint::from_bytes([0x22; 16])),
            ack_commit: Some(AckCommit::from_bytes([0x33; 16])),
            created_at: 1_800_000_000,
            ttl: 604_800,
            priority: 1,
            size_class: SizeClass::K1,
        }
    }

    fn payload_for(class: SizeClass, byte: u8) -> Vec<u8> {
        vec![byte; class.payload_capacity()]
    }

    fn seal(params: BundleParams, label: &[u8]) -> Bundle {
        let mut rng = TestRng::new(label);
        let prepared = params.prepare(&mut rng).unwrap();
        let payload = payload_for(params.size_class, 0xab);
        prepared.seal(payload, &mut rng).unwrap()
    }

    /// `bundle_id` за фіксованих випадкових значень: той самий `pow` у всіх варіантах.
    fn id_with(params: BundleParams, payload_byte: u8, pow: [u8; 8]) -> [u8; 32] {
        let mut rng = TestRng::new(b"id");
        let prepared = params.prepare(&mut rng).unwrap();
        let payload = payload_for(params.size_class, payload_byte);
        *prepared.finish(pow, payload).id()
    }

    #[test]
    fn every_class_round_trips_with_the_exact_length() {
        for class in SizeClass::ALL {
            let bundle = seal(
                BundleParams {
                    size_class: class,
                    ..params()
                },
                b"round trip",
            );
            let bytes = bundle.to_bytes();
            assert_eq!(bytes.len(), class.bytes());
            let parsed = Bundle::from_bytes(&bytes).unwrap();
            assert_eq!(parsed, bundle);
            assert_eq!(parsed.to_bytes(), bytes);
            assert_eq!(parsed.size_class(), class);
            assert_eq!(parsed.kind(), Kind::Direct);
            assert_eq!(parsed.dest_tag(), params().dest_tag);
            assert_eq!(parsed.route_hint().as_bytes(), &[0x22; 16]);
            assert_eq!(parsed.ack_commit().as_bytes(), &[0x33; 16]);
            assert_eq!(parsed.ttl(), 604_800);
            assert_eq!(parsed.priority(), 1);
            assert_eq!(parsed.hops(), 0);
            assert_eq!(parsed.payload().len(), class.payload_capacity());
        }
    }

    /// Кожне незмінне поле і payload змінюють `bundle_id`.
    #[test]
    fn every_immutable_field_changes_the_id() {
        let base = id_with(params(), 0xab, [1; 8]);
        let variants = [
            (
                "kind",
                BundleParams {
                    kind: Kind::Group,
                    ..params()
                },
            ),
            (
                "flags",
                BundleParams {
                    flags: Flags::NO_RELAY,
                    ..params()
                },
            ),
            (
                "dest_tag",
                BundleParams {
                    dest_tag: DestTag::from_bytes([0x99; 16]),
                    ..params()
                },
            ),
            (
                "ack_commit",
                BundleParams {
                    ack_commit: Some(AckCommit::from_bytes([0x99; 16])),
                    ..params()
                },
            ),
            (
                "created_at",
                BundleParams {
                    created_at: params().created_at + 3600,
                    ..params()
                },
            ),
            (
                "ttl",
                BundleParams {
                    ttl: 3600,
                    ..params()
                },
            ),
            (
                "priority",
                BundleParams {
                    priority: 2,
                    ..params()
                },
            ),
            (
                "size_class",
                BundleParams {
                    size_class: SizeClass::K4,
                    ..params()
                },
            ),
        ];
        for (name, variant) in variants {
            assert_ne!(id_with(variant, 0xab, [1; 8]), base, "{name}");
        }
        assert_ne!(id_with(params(), 0xab, [2; 8]), base, "pow");
        assert_ne!(id_with(params(), 0xac, [1; 8]), base, "payload");
        // `route_hint` до ідентифікатора не входить.
        let other_hint = BundleParams {
            route_hint: Some(RouteHint::from_bytes([0x99; 16])),
            ..params()
        };
        assert_eq!(id_with(other_hint, 0xab, [1; 8]), base);
    }

    /// `hops` і `route_hint` змінюються на місці, решта байтів виявляється.
    #[test]
    fn only_hops_and_route_hint_can_change_without_breaking_the_id() {
        let bytes = seal(params(), b"tamper").to_bytes();
        for position in 0..bytes.len() {
            let mut tampered = bytes.clone();
            tampered[position] ^= 0x01;
            let result = Bundle::from_bytes(&tampered);
            if position == 95 || (51..67).contains(&position) {
                assert_eq!(
                    result.unwrap().id(),
                    Bundle::from_bytes(&bytes).unwrap().id()
                );
            } else {
                assert!(result.is_err(), "байт {position}");
            }
        }
    }

    /// Кожна причина відмови дає свою помилку. Заголовок змінено, ідентифікатор перераховано.
    #[test]
    fn every_invalid_field_is_rejected_with_its_error() {
        let bundle = seal(params(), b"reject");
        let rebuilt = |change: fn(&mut Header)| {
            let mut header = bundle.header.clone();
            change(&mut header);
            header.bundle_id = id_of(&header, &bundle.payload);
            let mut bytes = Vec::new();
            header.encode(&mut bytes);
            bytes.extend_from_slice(&bundle.payload);
            bytes
        };
        type Change = fn(&mut Header);
        let cases: [(Change, BundleError); 8] = [
            (|h| h.version = 2, BundleError::UnsupportedVersion),
            (|h| h.kind = 6, BundleError::UnknownKind),
            (|h| h.flags = 2, BundleError::UnknownFlags),
            (|h| h.priority = 4, BundleError::InvalidPriority),
            (|h| h.ttl = 0u32.to_le_bytes(), BundleError::InvalidTtl),
            (
                |h| h.ttl = (crate::header::MAX_TTL_SECONDS + 1).to_le_bytes(),
                BundleError::InvalidTtl,
            ),
            (
                |h| h.created_at = 1_800_000_001u64.to_le_bytes(),
                BundleError::InvalidCreatedAt,
            ),
            (|h| h.size_class = 1, BundleError::ClassMismatch),
        ];
        for (change, error) in cases {
            assert_eq!(Bundle::from_bytes(&rebuilt(change)).unwrap_err(), error);
        }
        Bundle::from_bytes(&rebuilt(|_| {})).unwrap();

        let mut wrong_id = bundle.to_bytes();
        wrong_id[1] ^= 1;
        assert_eq!(
            Bundle::from_bytes(&wrong_id).unwrap_err(),
            BundleError::IdMismatch
        );
        for length in [0, 105, 106, 1023, 1025, 4095, 65_535, 65_537] {
            assert_eq!(
                Bundle::from_bytes(&vec![0u8; length]).unwrap_err(),
                BundleError::InvalidLength,
                "{length}"
            );
        }
    }

    #[test]
    fn missing_fields_are_filled_with_fresh_random_bytes() {
        let without = BundleParams {
            route_hint: None,
            ack_commit: None,
            ..params()
        };
        let first = seal(without, b"random one");
        let second = seal(without, b"random two");
        assert_ne!(first.route_hint(), second.route_hint());
        assert_ne!(first.ack_commit(), second.ack_commit());
        assert_ne!(first.header.pow, second.header.pow);
        assert_ne!(first.header.pow, [0u8; 8]);
        assert_ne!(first.route_hint().as_bytes(), &[0u8; 16]);
        assert_ne!(first.ack_commit().as_bytes(), &[0u8; 16]);
        assert_ne!(first.id(), second.id());
    }

    #[test]
    fn created_at_is_rounded_down_to_the_hour() {
        let bundle = seal(
            BundleParams {
                created_at: 1_800_003_599,
                ..params()
            },
            b"rounding",
        );
        assert_eq!(bundle.created_at(), 1_800_000_000);
        assert_eq!(bundle.created_at() % 3600, 0);
        let exact = seal(
            BundleParams {
                created_at: 1_800_000_000,
                ..params()
            },
            b"rounding",
        );
        assert_eq!(exact.created_at(), 1_800_000_000);
    }

    #[test]
    fn prepare_rejects_invalid_values() {
        let mut rng = TestRng::new(b"prepare");
        let cases = [
            (
                BundleParams {
                    priority: 4,
                    ..params()
                },
                BundleError::InvalidPriority,
            ),
            (BundleParams { ttl: 0, ..params() }, BundleError::InvalidTtl),
            (
                BundleParams {
                    kind: Kind::Ack,
                    ..params()
                },
                BundleError::UnsupportedKind,
            ),
        ];
        for (bad, error) in cases {
            assert_eq!(bad.prepare(&mut rng).unwrap_err(), error);
        }
    }

    #[test]
    fn payload_must_fill_the_class_exactly() {
        let mut rng = TestRng::new(b"payload size");
        for length in [0, 917, 919] {
            let prepared = params().prepare(&mut rng).unwrap();
            assert_eq!(
                prepared.seal(vec![0; length], &mut rng).unwrap_err(),
                BundleError::PayloadSize
            );
            let prepared = params().prepare(&mut rng).unwrap();
            assert_eq!(
                prepared
                    .seal_with_pow(vec![0; length], POW, 0, 1)
                    .unwrap_err(),
                BundleError::PayloadSize
            );
        }
    }

    #[test]
    fn mutable_fields_change_in_place_without_changing_the_id() {
        let mut rng = TestRng::new(b"mutable");
        let mut bundle = seal(params(), b"mutable");
        let id = *bundle.id();
        let hint = bundle.route_hint();

        bundle.increment_hops();
        assert_eq!(bundle.hops(), 1);
        bundle.strip_route_hint(&mut rng);
        assert_ne!(bundle.route_hint(), hint);

        let bytes = bundle.to_bytes();
        assert_eq!(bytes.len(), 1024);
        let parsed = Bundle::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.id(), &id);
        assert_eq!(parsed.hops(), 1);
        assert_eq!(parsed.route_hint(), bundle.route_hint());

        // Прибирання дає щоразу нове випадкове значення, а не сталу позначку.
        let stripped = bundle.route_hint();
        bundle.strip_route_hint(&mut rng);
        assert_ne!(bundle.route_hint(), stripped);
    }

    #[test]
    fn hops_saturate() {
        let mut bundle = seal(params(), b"saturate");
        for _ in 0..300 {
            bundle.increment_hops();
        }
        assert_eq!(bundle.hops(), u8::MAX);
    }

    #[test]
    fn aad_is_stable_through_the_whole_life_of_a_bundle() {
        let mut rng = TestRng::new(b"aad life");
        let prepared = params().prepare(&mut rng).unwrap();
        let aad = prepared.aad();
        let mut bundle = prepared
            .seal(payload_for(SizeClass::K1, 1), &mut rng)
            .unwrap();
        assert_eq!(bundle.aad(), aad);
        bundle.increment_hops();
        bundle.strip_route_hint(&mut rng);
        assert_eq!(Bundle::from_bytes(&bundle.to_bytes()).unwrap().aad(), aad);
    }

    #[test]
    fn proof_of_work_binds_the_addressee_and_the_payload() {
        let mut rng = TestRng::new(b"pow");
        let prepared = params().prepare(&mut rng).unwrap();
        let bundle = prepared
            .seal_with_pow(payload_for(SizeClass::K1, 5), POW, 0, 100_000)
            .unwrap();
        let parsed = Bundle::from_bytes(&bundle.to_bytes()).unwrap();
        parsed.verify_pow(POW).unwrap();

        // Без PoW поле випадкове і перевірку за такої складності майже напевно не проходить.
        let harder = PowParams {
            difficulty_bits: 32,
            ..POW
        };
        assert_eq!(
            parsed.verify_pow(harder).unwrap_err(),
            BundleError::Crypto(CryptoError::Pow)
        );

        // `challenge` залежить від адресата, payload і незмінних полів, але не від змінних.
        let base = challenge_of(&bundle.header, &bundle.payload);
        let mut other = bundle.header.clone();
        other.dest_tag = [0x99; 16];
        assert_ne!(challenge_of(&other, &bundle.payload), base);
        assert_ne!(challenge_of(&bundle.header, &[0u8; 918]), base);
        let mut mutable = bundle.header.clone();
        mutable.hops = 9;
        mutable.route_hint = [0x99; 16];
        mutable.pow = [0x99; 8];
        mutable.bundle_id = [0x99; 32];
        assert_eq!(challenge_of(&mutable, &bundle.payload), base);
    }

    #[test]
    fn exhausted_proof_of_work_is_reported() {
        let mut rng = TestRng::new(b"pow exhausted");
        let prepared = params().prepare(&mut rng).unwrap();
        let hard = PowParams {
            difficulty_bits: 255,
            ..POW
        };
        assert_eq!(
            prepared
                .seal_with_pow(payload_for(SizeClass::K1, 5), hard, 0, 2)
                .unwrap_err(),
            BundleError::Crypto(CryptoError::PowExhausted)
        );
    }

    #[test]
    fn debug_does_not_print_the_payload() {
        let bundle = seal(params(), b"debug");
        assert!(!format!("{bundle:?}").contains("171"));
    }

    fn any_kind() -> impl Strategy<Value = Kind> {
        prop_oneof![
            Just(Kind::Direct),
            Just(Kind::Group),
            Just(Kind::Channel),
            Just(Kind::PreKeyBundle),
            Just(Kind::Control),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn valid_bundles_round_trip(
            kind in any_kind(),
            no_relay in any::<bool>(),
            tag in any::<[u8; 16]>(),
            hint in proptest::option::of(any::<[u8; 16]>()),
            commit in proptest::option::of(any::<[u8; 16]>()),
            created_at in any::<u64>(),
            ttl in 1u32..=crate::header::MAX_TTL_SECONDS,
            priority in 0u8..=crate::header::MAX_PRIORITY,
            class_index in 0usize..4,
            byte in any::<u8>(),
            seed in any::<u64>(),
        ) {
            let mut rng = TestRng::new(&seed.to_le_bytes());
            let class = SizeClass::ALL[class_index];
            let prepared = BundleParams {
                kind,
                flags: if no_relay { Flags::NO_RELAY } else { Flags::NONE },
                dest_tag: DestTag::from_bytes(tag),
                route_hint: hint.map(RouteHint::from_bytes),
                ack_commit: commit.map(AckCommit::from_bytes),
                created_at,
                ttl,
                priority,
                size_class: class,
            }
            .prepare(&mut rng)
            .unwrap();
            let bundle = prepared.seal(payload_for(class, byte), &mut rng).unwrap();
            let bytes = bundle.to_bytes();
            prop_assert_eq!(bytes.len(), class.bytes());
            let parsed = Bundle::from_bytes(&bytes).unwrap();
            prop_assert_eq!(parsed.to_bytes(), bytes);
            prop_assert_eq!(parsed.flags().no_relay(), no_relay);
            prop_assert_eq!(parsed.created_at(), created_at - created_at % 3600);
        }

        #[test]
        fn parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = Bundle::from_bytes(&bytes);
        }
    }
}
