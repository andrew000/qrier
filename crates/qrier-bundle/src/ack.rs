//! Підтвердження доставки: доказ, який релей перевіряє без ключів.
//!
//! Адресат розкриває `ack_secret` із конверта. Будь-який релей обчислює від нього `ack_commit`,
//! шукає в сховищі bundle із таким зобов'язанням і може їх видалити, тому підроблений ACK не змусить
//! його викинути недоставлене. Відправник упізнає ACK так само: за своїми збереженими секретами.
//!
//! **Посилання на bundle в ACK немає.** Вузол, який не бачив bundle, отримує лише секрет, що ні на
//! що не вказує. Вузол, який бачив bundle, зв'язує два напрямки сесії: без цього він не міг би
//! видалити свою копію. Варіанти bundle зі збереженим `ack_commit` підтверджуються разом із
//! оригіналом (ADR-0021).
//!
//! **Куди йде ACK.** У DTN немає шляху назад: ACK є новим самостійним bundle, який доставляється
//! як звичайний. Його `dest_tag` є pairwise-тегом напрямку від адресата до оригінального
//! відправника: `session.send_tag_key().dest_tag(epoch)` на сесії адресата. Відправник упізнає його
//! у вікні `session.recv_tag_key()`.
//!
//! Payload не зашифровано, бо релей мусить його прочитати. `ack_commit` і `pow` нульові, а
//! доповнення складається з нулів: повторні ACK того самого секрету за однакових `dest_tag`, `ttl`
//! і години `created_at` мають однаковий `bundle_id` і дедуплікуються. Для груп і каналів ACK немає.

use qrier_crypto::AckSecret;
use qrier_crypto::tags::{AckCommit, DestTag};
use rand_core::CryptoRng;

use crate::BundleError;
use crate::bundle::{Bundle, BundleParams, PreparedBundle};
use crate::class::SizeClass;
use crate::header::{Flags, Kind};

/// Доказ доставки: розкритий `ack_secret (32)`. Після розкриття він уже не є секретом.
#[derive(Clone, PartialEq, Eq)]
pub struct AckProof {
    secret: [u8; AckSecret::LEN],
}

impl AckProof {
    /// Довжина доказу.
    pub const LEN: usize = AckSecret::LEN;

    /// Створює доказ із секрету з конверта отриманого bundle.
    #[must_use]
    pub fn from_secret(secret: &AckSecret) -> Self {
        Self {
            secret: *secret.as_bytes(),
        }
    }

    /// Розбирає доказ.
    ///
    /// # Помилки
    ///
    /// [`BundleError::InvalidEncoding`] за неправильної довжини.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        let secret: &[u8; Self::LEN] =
            bytes.try_into().map_err(|_| BundleError::InvalidEncoding)?;
        Ok(Self { secret: *secret })
    }

    /// Кодує доказ.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.secret
    }

    /// Зобов'язання, за яким релей шукає підтверджені bundle у своєму індексі.
    #[must_use]
    pub fn commit(&self) -> AckCommit {
        AckSecret::from_bytes(&self.secret).commit()
    }

    /// Чи підтверджує цей доказ цей bundle: порівнює зобов'язання за сталий час.
    ///
    /// Прив'язки до `bundle_id` немає, тому один ACK підтверджує всі bundle з цим `ack_commit`,
    /// зокрема варіанти, які створив кур'єр. Варіант із чужим `ack_commit` оригіналу не зачіпає.
    #[must_use]
    pub fn matches(&self, bundle: &Bundle) -> bool {
        AckSecret::verify(&self.secret, &bundle.ack_commit())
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
    /// формат не той: клас, нульові `ack_commit`, `flags`, `priority`, `pow` і доповнення. Інакше
    /// кур'єр міг би зробити з одного ACK багато чинних варіантів і обійти дедуплікацію.
    pub fn from_bundle(bundle: &Bundle) -> Result<Self, BundleError> {
        if bundle.kind() != Kind::Ack {
            return Err(BundleError::UnsupportedKind);
        }
        if bundle.size_class() != SizeClass::K1
            || bundle.ack_commit() != AckCommit::from_bytes([0u8; 16])
            || bundle.flags() != Flags::NONE
            || bundle.priority() != 0
            || bundle.pow() != &[0u8; 8]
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
        f.debug_struct("AckProof").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;

    const NOW: u64 = 1_800_000_000;

    fn original_with_commit(commit: AckCommit, ttl: u32, label: &[u8]) -> Bundle {
        let mut rng = TestRng::new(label);
        let prepared = BundleParams {
            kind: Kind::Direct,
            flags: Flags::NONE,
            dest_tag: DestTag::from_bytes([1; 16]),
            route_hint: None,
            ack_commit: Some(commit),
            created_at: NOW,
            ttl,
            priority: 1,
            size_class: SizeClass::K1,
        }
        .prepare(&mut rng)
        .unwrap();
        prepared
            .seal(vec![9; SizeClass::K1.payload_capacity()], &mut rng)
            .unwrap()
    }

    fn original(secret: &AckSecret, label: &[u8]) -> Bundle {
        original_with_commit(secret.commit(), 3600, label)
    }

    #[test]
    fn proof_matches_only_its_secret() {
        let mut rng = TestRng::new(b"ack");
        let secret = AckSecret::generate(&mut rng);
        let bundle = original(&secret, b"one");
        let proof = AckProof::from_secret(&secret);
        assert!(proof.matches(&bundle));
        assert_eq!(proof.commit(), bundle.ack_commit());

        // Інший bundle зі своїм секретом: доказ не проходить.
        let other_secret = AckSecret::generate(&mut rng);
        let other = original(&other_secret, b"two");
        assert!(!proof.matches(&other));

        // Правильний bundle, але чужий секрет: релей не викине недоставлене.
        assert!(!AckProof::from_secret(&other_secret).matches(&bundle));

        // Bundle без справжнього зобов'язання, наприклад групове: доказ не проходить.
        assert!(!AckProof::from_bytes(&[0u8; 32]).unwrap().matches(&bundle));
    }

    /// Прив'язки до `bundle_id` немає: один ACK підтверджує і оригінал, і варіант, який кур'єр
    /// створив зі збереженим зобов'язанням. Варіант зі своїм зобов'язанням оригіналу не зачіпає.
    #[test]
    fn one_ack_confirms_every_bundle_with_the_commit() {
        let mut rng = TestRng::new(b"variants");
        let secret = AckSecret::generate(&mut rng);
        let bundle = original(&secret, b"one");
        let variant = original_with_commit(bundle.ack_commit(), 7200, b"variant");
        assert_ne!(variant.id(), bundle.id());
        let proof = AckProof::from_secret(&secret);
        assert!(proof.matches(&bundle) && proof.matches(&variant));

        let courier_secret = AckSecret::generate(&mut rng);
        let foreign = original_with_commit(courier_secret.commit(), 7200, b"foreign");
        let courier_proof = AckProof::from_secret(&courier_secret);
        assert!(courier_proof.matches(&foreign));
        assert!(!courier_proof.matches(&bundle));
    }

    #[test]
    fn bytes_round_trip_and_length_is_exact() {
        let proof = AckProof::from_bytes(&[2; 32]).unwrap();
        assert_eq!(proof.to_bytes(), [2; 32]);
        assert_eq!(AckProof::LEN, 32);
        for bad in [&[2u8; 31][..], &[2u8; 33], &[]] {
            assert_eq!(
                AckProof::from_bytes(bad).unwrap_err(),
                BundleError::InvalidEncoding
            );
        }
    }

    #[test]
    fn commit_is_the_commit_of_the_secret() {
        let secret = AckSecret::from_bytes(&[3; 32]);
        assert_eq!(AckProof::from_secret(&secret).commit(), secret.commit());
    }

    #[test]
    fn ack_bundle_round_trips_through_the_wire() {
        let mut rng = TestRng::new(b"ack bundle");
        let secret = AckSecret::generate(&mut rng);
        let bundle = original(&secret, b"one");
        let proof = AckProof::from_secret(&secret);
        let dest_tag = DestTag::from_bytes([0x77; 16]);

        let ack = proof.to_bundle(dest_tag, NOW + 5, 3600, &mut rng).unwrap();
        assert_eq!(ack.kind(), Kind::Ack);
        assert_eq!(ack.size_class(), SizeClass::K1);
        assert_eq!(ack.dest_tag(), dest_tag);
        assert_eq!(ack.ack_commit(), AckCommit::from_bytes([0; 16]));
        assert_eq!(ack.priority(), 0);
        assert_eq!(&ack.payload()[..32], secret.as_bytes());
        assert!(ack.payload()[32..].iter().all(|byte| *byte == 0));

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
        let proof = AckProof::from_secret(&secret);
        let dest_tag = DestTag::from_bytes([0x77; 16]);
        let first = proof.to_bundle(dest_tag, NOW, 3600, &mut rng).unwrap();
        let second = proof.to_bundle(dest_tag, NOW + 1, 3600, &mut rng).unwrap();
        assert_eq!(first.id(), second.id());
        assert_ne!(first.route_hint(), second.route_hint());

        let next_hour = proof
            .to_bundle(dest_tag, NOW + 3600, 3600, &mut rng)
            .unwrap();
        assert_ne!(first.id(), next_hour.id());

        let other = AckProof::from_secret(&AckSecret::generate(&mut rng))
            .to_bundle(dest_tag, NOW, 3600, &mut rng)
            .unwrap();
        assert_ne!(first.id(), other.id());
    }

    /// `from_bundle` приймає лише ті значення, які дає `to_bundle`: варіанти із зміненими фіксованими
    /// полями мали б власний `bundle_id` і обходили б дедуплікацію.
    #[test]
    fn from_bundle_rejects_changed_fixed_fields() {
        let secret = [0x42; AckProof::LEN];
        let build = |flags: Flags, priority: u8, pow: [u8; 8]| {
            let params = BundleParams {
                kind: Kind::Ack,
                flags,
                dest_tag: DestTag::from_bytes([7; 16]),
                route_hint: None,
                ack_commit: None,
                created_at: NOW,
                ttl: 3600,
                priority,
                size_class: SizeClass::K1,
            };
            let mut payload = vec![0u8; SizeClass::K1.payload_capacity()];
            payload[..AckProof::LEN].copy_from_slice(&secret);
            PreparedBundle::new(&params, [0; 16], [0; 16])
                .unwrap()
                .finish(pow, payload)
        };
        assert_eq!(
            AckProof::from_bundle(&build(Flags::NONE, 0, [0; 8]))
                .unwrap()
                .to_bytes(),
            secret
        );
        for changed in [
            build(Flags::NO_RELAY, 0, [0; 8]),
            build(Flags::NONE, 1, [0; 8]),
            build(Flags::NONE, 0, [1, 0, 0, 0, 0, 0, 0, 0]),
        ] {
            let parsed = Bundle::from_bytes(&changed.to_bytes()).unwrap();
            assert_eq!(
                AckProof::from_bundle(&parsed).unwrap_err(),
                BundleError::InvalidEncoding
            );
        }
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

        let proof = AckProof::from_secret(&secret);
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
        let proof = AckProof::from_bytes(&[2; 32]).unwrap();
        assert_eq!(
            proof
                .to_bundle(DestTag::from_bytes([7; 16]), NOW, 0, &mut rng)
                .unwrap_err(),
            BundleError::InvalidTtl
        );
    }

    #[test]
    fn debug_shows_nothing() {
        let proof = AckProof::from_bytes(&[0xab; 32]).unwrap();
        assert_eq!(format!("{proof:?}"), "AckProof { .. }");
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
            let _ = AckProof::from_bytes(&bytes);
        }
    }
}
