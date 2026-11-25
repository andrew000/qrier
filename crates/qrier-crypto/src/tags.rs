//! Теги адресата і зобов'язання ACK.
//!
//! Кур'єр бачить лише відкриті значення: `dest_tag`, `route_hint`, `ack_commit`. Теги змінюються
//! щодоби й обчислюються так, що значення різних епох, ключів і видів не пов'язані між собою
//! як вихід PRF HMAC-SHA-256 (ADR-0001):
//!
//! ```text
//! dest_tag(key, epoch)   = HMAC-SHA-256(key, "qrier 2026-11-25 dest-tag v1"   ‖ epoch_le)[0..16]
//! route_hint(key, epoch) = HMAC-SHA-256(key, "qrier 2026-11-25 route-hint v1" ‖ epoch_le)[0..16]
//! epoch                  = floor(unix_seconds / 86400)
//! ack_commit             = H_tag("qrier 2026-11-25 ack-commit v1", ack_secret)[0..16]
//! ```
//!
//! # Приклад
//!
//! ```
//! use qrier_crypto::tags::{AckSecret, Epoch};
//! use qrier_crypto::TagKey;
//! use rand_core::UnwrapErr;
//!
//! let mut rng = UnwrapErr(getrandom::SysRng);
//! let key = TagKey::generate(&mut rng);
//!
//! // Годинник відправника відстає на добу: адресат усе одно впізнає тег у своєму вікні.
//! let sender_now = Epoch::from_unix(1_800_000_000);
//! let receiver_now = Epoch::from_unix(1_800_000_000 + 86_400);
//! assert!(key.window(receiver_now).contains(&key.dest_tag(sender_now)));
//!
//! // ACK розкриває секрет, а релей перевіряє його за відкритим зобов'язанням.
//! let secret = AckSecret::generate(&mut rng);
//! let commit = secret.commit();
//! assert!(AckSecret::verify(secret.as_bytes(), &commit));
//! ```
//!
//! Секрет ACK не можна скопіювати:
//!
//! ```compile_fail
//! # use qrier_crypto::tags::AckSecret;
//! # fn f(secret: &AckSecret) {
//! let _: AckSecret = secret.clone();
//! # }
//! ```

use core::fmt;

use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::hash::tagged;
use crate::kdf::hmac;

const DEST_TAG_LABEL: &[u8] = b"qrier 2026-11-25 dest-tag v1";
const ROUTE_HINT_LABEL: &[u8] = b"qrier 2026-11-25 route-hint v1";
const CONTEXT_ACK_COMMIT: &str = "qrier 2026-11-25 ack-commit v1";
const TAG_LEN: usize = 16;

/// Тривалість епохи: одна доба.
pub const SECONDS_PER_EPOCH: u64 = 86_400;
/// Кількість тегів у вікні ±2 доби.
pub const WINDOW_LEN: usize = 5;

/// Добовий номер ротації тегів.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Epoch(u64);

impl Epoch {
    /// Обчислює епоху за часом у секундах Unix.
    #[must_use]
    pub const fn from_unix(seconds: u64) -> Self {
        Self(seconds / SECONDS_PER_EPOCH)
    }

    /// Номер епохи.
    #[must_use]
    pub const fn index(self) -> u64 {
        self.0
    }

    /// Епохи вікна ±2 доби від найстарішої до найновішої. Поблизу нульової епохи ранні позиції
    /// повторюють нульову.
    const fn window_at(self, position: usize) -> Self {
        Self((self.0 + position as u64).saturating_sub((WINDOW_LEN as u64 - 1) / 2))
    }
}

/// Оголошує відкрите значення тега. Порівняння звичайне, бо тег не є секретом: він іде в
/// заголовку bundle.
macro_rules! tag_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $name([u8; TAG_LEN]);

        impl $name {
            /// Довжина значення.
            pub const LEN: usize = TAG_LEN;

            /// Відновлює значення з байтів заголовка.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; TAG_LEN]) -> Self {
                Self(bytes)
            }

            /// Байти значення.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; TAG_LEN] {
                &self.0
            }
        }
    };
}

tag_type!(
    /// `dest_tag`: тег адресата в заголовку bundle.
    DestTag
);
tag_type!(
    /// `route_hint`: підказка для контактів адресата в заголовку bundle.
    RouteHint
);

/// Симетричний ключ, з якого обчислюються теги. Очищається при знищенні.
pub struct TagKey(Zeroizing<[u8; Self::LEN]>);

impl TagKey {
    /// Довжина ключа.
    pub const LEN: usize = 32;

    /// Створює новий випадковий ключ.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut key = Zeroizing::new([0u8; Self::LEN]);
        rng.fill_bytes(&mut key[..]);
        Self(key)
    }

    /// Відновлює ключ із байтів.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// Байти ключа.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// Порівнює ключі за сталий час.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0[..].ct_eq(&other.0[..]).into()
    }

    fn tag(&self, label: &[u8], epoch: Epoch) -> [u8; TAG_LEN] {
        let output = hmac(&self.0[..], &[label, &epoch.0.to_le_bytes()]);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&output[..TAG_LEN]);
        tag
    }

    /// `dest_tag` цього ключа в заданій епосі. Для сесії ключ береться з
    /// [`crate::Session::send_tag_key`] або [`crate::Session::recv_tag_key`].
    #[must_use]
    pub fn dest_tag(&self, epoch: Epoch) -> DestTag {
        DestTag(self.tag(DEST_TAG_LABEL, epoch))
    }

    /// `dest_tag` повідомлень до першої відповіді. `self` тут є `first_contact_tag_key` із
    /// контактної картки адресата: pairwise-ключа ще немає. Адресат перевіряє ці теги окремим
    /// вікном [`Self::window`] того самого ключа.
    #[must_use]
    pub fn first_contact_tag(&self, epoch: Epoch) -> DestTag {
        self.dest_tag(epoch)
    }

    /// `route_hint` цього ключа в заданій епосі. Мітка домену відрізняється від `dest_tag`, тому
    /// значення не збігаються навіть для того самого ключа й епохи (ADR-0009).
    #[must_use]
    pub fn route_hint(&self, epoch: Epoch) -> RouteHint {
        RouteHint(self.tag(ROUTE_HINT_LABEL, epoch))
    }

    /// Усі `dest_tag` вікна ±2 доби від найстарішого до найновішого.
    #[must_use]
    pub fn window(&self, now: Epoch) -> [DestTag; WINDOW_LEN] {
        core::array::from_fn(|position| self.dest_tag(now.window_at(position)))
    }

    /// Усі `route_hint` вікна ±2 доби від найстарішого до найновішого.
    #[must_use]
    pub fn route_hint_window(&self, now: Epoch) -> [RouteHint; WINDOW_LEN] {
        core::array::from_fn(|position| self.route_hint(now.window_at(position)))
    }
}

impl fmt::Debug for TagKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TagKey([REDACTED])")
    }
}

/// `ack_commit`: відкрите зобов'язання на секрет ACK у заголовку bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AckCommit([u8; TAG_LEN]);

impl AckCommit {
    /// Довжина значення.
    pub const LEN: usize = TAG_LEN;

    /// Відновлює значення з байтів заголовка.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; TAG_LEN]) -> Self {
        Self(bytes)
    }

    /// Байти значення.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; TAG_LEN] {
        &self.0
    }
}

fn ack_commit_of(secret: &[u8; AckSecret::LEN]) -> [u8; TAG_LEN] {
    let hash = tagged(CONTEXT_ACK_COMMIT, &[secret]);
    let mut commit = [0u8; TAG_LEN];
    commit.copy_from_slice(&hash[..TAG_LEN]);
    commit
}

/// Секрет ACK. Лежить у зашифрованому тілі, а ACK його розкриває. Очищається при знищенні.
pub struct AckSecret(Zeroizing<[u8; Self::LEN]>);

impl AckSecret {
    /// Довжина секрету.
    pub const LEN: usize = 32;

    /// Створює новий випадковий секрет.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut secret = Zeroizing::new([0u8; Self::LEN]);
        rng.fill_bytes(&mut secret[..]);
        Self(secret)
    }

    /// Відновлює секрет із байтів.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// Байти секрету.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// Зобов'язання для заголовка bundle.
    #[must_use]
    pub fn commit(&self) -> AckCommit {
        AckCommit(ack_commit_of(&self.0))
    }

    /// Перевіряє розкритий секрет за зобов'язанням за сталий час. Релею ключі не потрібні.
    #[must_use]
    pub fn verify(revealed: &[u8; Self::LEN], commit: &AckCommit) -> bool {
        ack_commit_of(revealed).ct_eq(&commit.0).into()
    }
}

impl fmt::Debug for AckSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AckSecret([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;

    const NOW: u64 = 1_800_000_000;

    fn key(byte: u8) -> TagKey {
        TagKey::from_bytes(&[byte; TagKey::LEN])
    }

    #[test]
    fn epoch_changes_exactly_on_the_day_boundary() {
        assert_eq!(Epoch::from_unix(0).index(), 0);
        assert_eq!(Epoch::from_unix(86_399).index(), 0);
        assert_eq!(Epoch::from_unix(86_400).index(), 1);
        assert_eq!(Epoch::from_unix(u64::MAX).index(), u64::MAX / 86_400);
    }

    #[test]
    fn tags_differ_between_epochs_keys_and_kinds() {
        let now = Epoch::from_unix(NOW);
        let next = Epoch::from_unix(NOW + 86_400);
        let (a, b) = (key(1), key(2));
        assert_ne!(a.dest_tag(now), a.dest_tag(next));
        assert_ne!(a.dest_tag(now), b.dest_tag(now));
        assert_ne!(a.route_hint(now), a.route_hint(next));
        assert_ne!(a.route_hint(now), b.route_hint(now));
        // Вимога власника: мітки домену різні, значення одного ключа й епохи не збігаються.
        assert_ne!(a.dest_tag(now).as_bytes(), a.route_hint(now).as_bytes());
        assert_ne!(DEST_TAG_LABEL, ROUTE_HINT_LABEL);
    }

    #[test]
    fn window_holds_five_consecutive_days_in_order() {
        let k = key(3);
        let now = Epoch::from_unix(NOW);
        let window = k.window(now);
        assert_eq!(window.len(), 5);
        for (position, offset) in (-2i64..=2).enumerate() {
            let seconds = NOW.checked_add_signed(offset * 86_400).unwrap();
            assert_eq!(window[position], k.dest_tag(Epoch::from_unix(seconds)));
        }
        let hints = k.route_hint_window(now);
        for (position, offset) in (-2i64..=2).enumerate() {
            let seconds = NOW.checked_add_signed(offset * 86_400).unwrap();
            assert_eq!(hints[position], k.route_hint(Epoch::from_unix(seconds)));
        }
        // Поза вікном тег не впізнається.
        for offset in [-3i64, 3] {
            let seconds = NOW.checked_add_signed(offset * 86_400).unwrap();
            assert!(!window.contains(&k.dest_tag(Epoch::from_unix(seconds))));
        }
    }

    #[test]
    fn window_does_not_overflow_at_the_extremes() {
        let k = key(4);
        let start = k.window(Epoch::from_unix(0));
        assert_eq!(start[0], k.dest_tag(Epoch::from_unix(0)));
        assert_eq!(start[2], k.dest_tag(Epoch::from_unix(0)));
        assert_eq!(start[4], k.dest_tag(Epoch::from_unix(2 * 86_400)));
        let end = k.window(Epoch::from_unix(u64::MAX));
        assert_eq!(end[2], k.dest_tag(Epoch::from_unix(u64::MAX)));
    }

    #[test]
    fn first_contact_tag_is_recognized_in_the_window_of_the_card_key() {
        let k = key(5);
        let now = Epoch::from_unix(NOW);
        let tag = k.first_contact_tag(now);
        assert!(k.window(now).contains(&tag));
        assert!(!key(6).window(now).contains(&tag));
        assert_ne!(tag.as_bytes(), k.route_hint(now).as_bytes());
    }

    #[test]
    fn revealed_ack_secret_matches_only_its_commit() {
        let mut rng = TestRng::new(b"ack");
        let secret = AckSecret::generate(&mut rng);
        let commit = secret.commit();
        assert!(AckSecret::verify(secret.as_bytes(), &commit));
        assert_eq!(
            AckSecret::from_bytes(secret.as_bytes()).commit(),
            commit,
            "відновлений секрет дає те саме зобов'язання"
        );

        let other = AckSecret::generate(&mut rng);
        assert!(!AckSecret::verify(other.as_bytes(), &commit));
        let mut flipped = *secret.as_bytes();
        flipped[31] ^= 1;
        assert!(!AckSecret::verify(&flipped, &commit));
        let mut bad_commit = *commit.as_bytes();
        bad_commit[15] ^= 1;
        assert!(!AckSecret::verify(
            secret.as_bytes(),
            &AckCommit::from_bytes(bad_commit)
        ));
    }

    #[test]
    fn debug_does_not_reveal_secrets() {
        let k = key(0xab);
        assert!(!format!("{k:?}").contains("171"));
        let secret = AckSecret::from_bytes(&[0xab; AckSecret::LEN]);
        assert!(!format!("{secret:?}").contains("171"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn window_recognizes_any_clock_skew_within_two_days(
            seconds in 200_000u64..4_000_000_000,
            skew in -2i64..=2,
        ) {
            let k = key(7);
            let sender = Epoch::from_unix(seconds);
            let receiver = Epoch::from_unix(seconds.checked_add_signed(skew * 86_400).unwrap());
            prop_assert!(k.window(receiver).contains(&k.dest_tag(sender)));
            prop_assert!(k.route_hint_window(receiver).contains(&k.route_hint(sender)));
        }
    }
}
