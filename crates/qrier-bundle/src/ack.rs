//! Підтвердження доставки: доказ, який релей перевіряє без ключів.
//!
//! Адресат розкриває `ack_secret` із конверта. Будь-який релей перевіряє його за відкритим
//! `ack_commit` збереженого bundle, тому підроблений ACK не змусить його викинути недоставлене.
//!
//! **Куди йде ACK.** У DTN немає шляху назад: ACK є новим самостійним bundle, який доставляється
//! як звичайний. Його `dest_tag` є pairwise-тегом напрямку від адресата до оригінального
//! відправника: `session.send_tag_key().dest_tag(epoch)` на сесії адресата. Відправник упізнає його
//! у вікні `session.recv_tag_key()`.
//!
//! Payload не зашифровано: релей мусить його прочитати, тому бачить, який bundle підтверджено.
//! `ack_commit` і `pow` нульові, а доповнення складається з нулів: повторні ACK того самого bundle
//! за однакових `dest_tag`, `ttl` і години `created_at` мають однаковий `bundle_id` і дедуплікуються.
//! Для груп і каналів ACK немає.

use qrier_crypto::AckSecret;
use qrier_crypto::tags::{AckCommit, DestTag};
use rand_core::CryptoRng;

use crate::BundleError;
use crate::bundle::{Bundle, BundleParams, PreparedBundle};
use crate::class::SizeClass;
use crate::header::{Flags, Kind};

const ID_LEN: usize = 32;

/// Доказ доставки: `bundle_id (32) ‖ ack_secret (32)`.
#[derive(Clone, PartialEq, Eq)]
pub struct AckProof {
    /// Ідентифікатор підтвердженого bundle.
    pub bundle_id: [u8; ID_LEN],
    /// Розкритий секрет. Після розкриття він уже не є секретом.
    pub secret: [u8; AckSecret::LEN],
}

impl AckProof {
    /// Довжина доказу.
    pub const LEN: usize = ID_LEN + AckSecret::LEN;

    /// Створює доказ для отриманого bundle із секретом із його конверта.
    #[must_use]
    pub fn new(bundle: &Bundle, secret: &AckSecret) -> Self {
        Self {
            bundle_id: *bundle.id(),
            secret: *secret.as_bytes(),
        }
    }

    /// Розбирає доказ.
    ///
    /// # Помилки
    ///
    /// [`BundleError::InvalidEncoding`] за неправильної довжини.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        let bytes: &[u8; Self::LEN] = bytes.try_into().map_err(|_| BundleError::InvalidEncoding)?;
        let (bundle_id, secret) = bytes.split_at(ID_LEN);
        Ok(Self {
            bundle_id: bundle_id
                .try_into()
                .map_err(|_| BundleError::InvalidEncoding)?,
            secret: secret
                .try_into()
                .map_err(|_| BundleError::InvalidEncoding)?,
        })
    }

    /// Кодує доказ.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..ID_LEN].copy_from_slice(&self.bundle_id);
        out[ID_LEN..].copy_from_slice(&self.secret);
        out
    }

    /// Для релея: чи підтверджує цей доказ саме цей bundle. Перевіряє пару ідентифікатора й
    /// секрету, тому варіант bundle із чужим `ack_commit` не зачіпає оригінал.
    #[must_use]
    pub fn matches(&self, bundle: &Bundle) -> bool {
        self.bundle_id == *bundle.id() && AckSecret::verify(&self.secret, &bundle.ack_commit())
    }

    /// Створює bundle підтвердження. `dest_tag` має бути pairwise-тегом напрямку до оригінального
    /// відправника: `session.send_tag_key().dest_tag(epoch)` на сесії адресата. Випадковість
    /// потрібна лише для `route_hint`, що не входить до `bundle_id`.
    ///
    /// # Помилки
    ///
    /// [`BundleError::InvalidTtl`], якщо `ttl` поза межами.
    pub fn to_bundle<R: CryptoRng + ?Sized>(
        &self,
        dest_tag: DestTag,
        created_at: u64,
        ttl: u32,
        rng: &mut R,
    ) -> Result<Bundle, BundleError> {
        let params = BundleParams {
            kind: Kind::Ack,
            flags: Flags::NONE,
            dest_tag,
            route_hint: None,
            ack_commit: None,
            created_at,
            ttl,
            priority: 0,
            size_class: SizeClass::K1,
        };
        let mut route_hint = [0u8; 16];
        rng.fill_bytes(&mut route_hint);
        let prepared = PreparedBundle::new(&params, route_hint, [0u8; 16])?;
        let mut payload = vec![0u8; SizeClass::K1.payload_capacity()];
        payload[..Self::LEN].copy_from_slice(&self.to_bytes());
        Ok(prepared.finish([0u8; 8], payload))
    }

    /// Читає доказ із bundle підтвердження.
    ///
    /// # Помилки
    ///
    /// [`BundleError::UnsupportedKind`], якщо це не ACK; [`BundleError::InvalidEncoding`], якщо
    /// формат не той: клас, нульові `ack_commit` і доповнення.
    pub fn from_bundle(bundle: &Bundle) -> Result<Self, BundleError> {
        if bundle.kind() != Kind::Ack {
            return Err(BundleError::UnsupportedKind);
        }
        if bundle.size_class() != SizeClass::K1
            || bundle.ack_commit() != AckCommit::from_bytes([0u8; 16])
        {
            return Err(BundleError::InvalidEncoding);
        }
        let (proof, padding) = bundle.payload().split_at(Self::LEN);
        if padding.iter().any(|byte| *byte != 0) {
            return Err(BundleError::InvalidEncoding);
        }
        Self::from_bytes(proof)
    }
}

impl core::fmt::Debug for AckProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AckProof")
            .field("bundle_id", &self.bundle_id)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;

    const NOW: u64 = 1_800_000_000;

    fn original(secret: &AckSecret, label: &[u8]) -> Bundle {
        let mut rng = TestRng::new(label);
        let prepared = BundleParams {
            kind: Kind::Direct,
            flags: Flags::NONE,
            dest_tag: DestTag::from_bytes([1; 16]),
            route_hint: None,
            ack_commit: Some(secret.commit()),
            created_at: NOW,
            ttl: 3600,
            priority: 1,
            size_class: SizeClass::K1,
        }
        .prepare(&mut rng)
        .unwrap();
        prepared
            .seal(vec![9; SizeClass::K1.payload_capacity()], &mut rng)
            .unwrap()
    }

    #[test]
    fn proof_matches_only_its_bundle_and_secret() {
        let mut rng = TestRng::new(b"ack");
        let secret = AckSecret::generate(&mut rng);
        let bundle = original(&secret, b"one");
        let proof = AckProof::new(&bundle, &secret);
        assert!(proof.matches(&bundle));

        // Правильний секрет, але інший bundle.
        let other = original(&secret, b"two");
        assert_ne!(other.id(), bundle.id());
        assert!(!proof.matches(&other));

        // Правильний bundle, але чужий секрет: релей не викине недоставлене.
        let forged = AckProof {
            secret: *AckSecret::generate(&mut rng).as_bytes(),
            ..proof.clone()
        };
        assert!(!forged.matches(&bundle));

        // Bundle без справжнього зобов'язання, наприклад групове: доказ не проходить.
        let group = AckProof {
            bundle_id: *bundle.id(),
            secret: [0u8; 32],
        };
        assert!(!group.matches(&bundle));
    }

    #[test]
    fn bytes_round_trip_and_length_is_exact() {
        let proof = AckProof {
            bundle_id: [1; 32],
            secret: [2; 32],
        };
        let bytes = proof.to_bytes();
        assert_eq!(&bytes[..32], &[1; 32]);
        assert_eq!(&bytes[32..], &[2; 32]);
        assert_eq!(AckProof::from_bytes(&bytes).unwrap(), proof);
        assert_eq!(
            AckProof::from_bytes(&bytes[..63]).unwrap_err(),
            BundleError::InvalidEncoding
        );
    }

    #[test]
    fn ack_bundle_round_trips_through_the_wire() {
        let mut rng = TestRng::new(b"ack bundle");
        let secret = AckSecret::generate(&mut rng);
        let bundle = original(&secret, b"one");
        let proof = AckProof::new(&bundle, &secret);
        let dest_tag = DestTag::from_bytes([0x77; 16]);

        let ack = proof.to_bundle(dest_tag, NOW + 5, 3600, &mut rng).unwrap();
        assert_eq!(ack.kind(), Kind::Ack);
        assert_eq!(ack.size_class(), SizeClass::K1);
        assert_eq!(ack.dest_tag(), dest_tag);
        assert_eq!(ack.ack_commit(), AckCommit::from_bytes([0; 16]));
        assert_eq!(ack.priority(), 0);

        let parsed = Bundle::from_bytes(&ack.to_bytes()).unwrap();
        let read = AckProof::from_bundle(&parsed).unwrap();
        assert_eq!(read, proof);
        assert!(read.matches(&bundle));
    }

    /// Повторні ACK у межах години мають той самий `bundle_id`, навіть за різних `route_hint`.
    #[test]
    fn repeated_acks_deduplicate_within_the_hour() {
        let mut rng = TestRng::new(b"dedup");
        let secret = AckSecret::generate(&mut rng);
        let proof = AckProof::new(&original(&secret, b"one"), &secret);
        let dest_tag = DestTag::from_bytes([0x77; 16]);
        let first = proof.to_bundle(dest_tag, NOW, 3600, &mut rng).unwrap();
        let second = proof.to_bundle(dest_tag, NOW + 1, 3600, &mut rng).unwrap();
        assert_eq!(first.id(), second.id());
        assert_ne!(first.route_hint(), second.route_hint());

        let next_hour = proof
            .to_bundle(dest_tag, NOW + 3600, 3600, &mut rng)
            .unwrap();
        assert_ne!(first.id(), next_hour.id());
    }

    #[test]
    fn from_bundle_rejects_what_is_not_an_ack() {
        let mut rng = TestRng::new(b"not ack");
        let secret = AckSecret::generate(&mut rng);
        let bundle = original(&secret, b"one");
        assert_eq!(
            AckProof::from_bundle(&bundle).unwrap_err(),
            BundleError::UnsupportedKind
        );

        let proof = AckProof::new(&bundle, &secret);
        let dest_tag = DestTag::from_bytes([7; 16]);
        let good = proof.to_bundle(dest_tag, NOW, 3600, &mut rng).unwrap();
        let build = |class: SizeClass, commit: [u8; 16], fill: u8| {
            let params = BundleParams {
                kind: Kind::Ack,
                flags: Flags::NONE,
                dest_tag,
                route_hint: None,
                ack_commit: None,
                created_at: NOW,
                ttl: 3600,
                priority: 0,
                size_class: class,
            };
            let prepared = PreparedBundle::new(&params, [0; 16], commit).unwrap();
            let mut payload = vec![fill; class.payload_capacity()];
            payload[..AckProof::LEN].copy_from_slice(&proof.to_bytes());
            prepared.finish([0; 8], payload)
        };
        assert_eq!(AckProof::from_bundle(&good).unwrap(), proof);
        AckProof::from_bundle(&build(SizeClass::K1, [0; 16], 0)).unwrap();
        for bad in [
            build(SizeClass::K4, [0; 16], 0),
            build(SizeClass::K1, [1; 16], 0),
            build(SizeClass::K1, [0; 16], 1),
        ] {
            assert_eq!(
                AckProof::from_bundle(&bad).unwrap_err(),
                BundleError::InvalidEncoding
            );
        }
    }

    #[test]
    fn invalid_ttl_is_rejected() {
        let mut rng = TestRng::new(b"ttl");
        let proof = AckProof {
            bundle_id: [1; 32],
            secret: [2; 32],
        };
        assert_eq!(
            proof
                .to_bundle(DestTag::from_bytes([7; 16]), NOW, 0, &mut rng)
                .unwrap_err(),
            BundleError::InvalidTtl
        );
    }

    #[test]
    fn debug_shows_only_the_identifier() {
        let proof = AckProof {
            bundle_id: [1; 32],
            secret: [0xab; 32],
        };
        assert!(!format!("{proof:?}").contains("171"));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
            let _ = AckProof::from_bytes(&bytes);
        }
    }
}
