//! Bloom-фільтр сталої ваги: фільтр адресата в `Hello` і фільтр звіряння в `Reconcile`.
//!
//! Індекси дає тегований SHA-256 над `сіль ‖ елемент ‖ лічильник` (64 байти, ADR-0001), а довжина є степенем двійки, тому
//! маска не дає зміщення. Рівно половина бітів завжди одиниці: випадкові біти доповнюють фільтр, а
//! якщо самі елементи вже дали більше половини, будується новий фільтр із новою сіллю (ADR-0034,
//! ADR-0039). Звідси стала частка хибних збігів `0,5^k`, яка не залежить від кількості елементів.

use qrier_crypto::hash::tagged;
use qrier_crypto::tags::{DestTag, SECONDS_PER_EPOCH};
use qrier_crypto::{Epoch, TagKey};
use rand_core::CryptoRng;

use crate::SyncError;
use crate::command::SessionKeys;

/// Кількість хеш-функцій фільтра адресата (ADR-0034).
pub const RECIPIENT_HASHES: usize = 10;
/// Кількість хеш-функцій фільтра звіряння: `0,5^11` хибних збігів (`docs/plan-sync.md` §8).
pub const RECONCILE_HASHES: usize = 11;
/// Скільки разів будується фільтр із новою сіллю, перш ніж здатися.
pub const MAX_ATTEMPTS: u32 = 32;
/// Найменший `log2` довжини фільтра звіряння в байтах.
pub const MIN_RECONCILE_LOG2: u8 = 6;
/// Найбільший `log2` довжини фільтра звіряння в байтах.
pub const MAX_RECONCILE_LOG2: u8 = 15;

/// Найбільша кількість хеш-функцій серед усіх фільтрів протоколу.
const MAX_HASHES: usize = 11;
const CAPACITY_K2: usize = 93;
const CAPACITY_K4: usize = 188;

/// Найбільший TTL bundle, якого адресат шукає за тегом: direct і група, 7 діб (ADR-0059).
pub const RECOGNITION_TTL_DAYS: u64 = 7;
/// Запас на збитий годинник, діб: лише назад разом із TTL і вперед.
pub const CLOCK_SKEW_DAYS: u64 = 2;
/// Епох у вікні впізнавання: від `now − TTL − 2 доби` до `now + 2 доби` включно.
pub const RECOGNITION_EPOCHS: usize = (RECOGNITION_TTL_DAYS + 2 * CLOCK_SKEW_DAYS + 1) as usize;

/// Теги ключа за вікном впізнавання, від найстарішої епохи до найновішої (ADR-0059). Вікно асиметричне:
/// bundle, створений до 7 діб тому, ще живий, а вперед вікно сягає лише на збитий годинник. Поблизу
/// нульової епохи ранні позиції повторюють нульову.
#[must_use]
pub fn recognition_window(key: &TagKey, now: Epoch) -> [DestTag; RECOGNITION_EPOCHS] {
    let first = now
        .index()
        .saturating_sub(RECOGNITION_TTL_DAYS + CLOCK_SKEW_DAYS);
    core::array::from_fn(|position| {
        let index = first + position as u64;
        key.dest_tag(Epoch::from_unix(index.saturating_mul(SECONDS_PER_EPOCH)))
    })
}

/// Клас фільтра адресата: розмір видно на лінку, тому класів лише два.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterClass {
    /// 2 KiB, до 93 сесій.
    K2,
    /// 4 KiB, до 188 сесій.
    K4,
}

impl FilterClass {
    /// Довжина фільтра в байтах.
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::K2 => 2048,
            Self::K4 => 4096,
        }
    }

    /// Найбільша кількість сесій: `n ≤ m · ln 2 / k` елементів при [`RECOGNITION_EPOCHS`] тегах на сесію
    /// і стільки ж власних тегах першого контакту (ADR-0034, ADR-0059).
    #[must_use]
    pub const fn capacity(self) -> usize {
        match self {
            Self::K2 => CAPACITY_K2,
            Self::K4 => CAPACITY_K4,
        }
    }

    /// Найменший клас для такої кількості контактів; понад [`Self::K4`] теж він, а зайві контакти
    /// цієї зустрічі не входять до фільтра.
    #[must_use]
    pub const fn for_contacts(contacts: usize) -> Self {
        if contacts <= CAPACITY_K2 {
            Self::K2
        } else {
            Self::K4
        }
    }

    pub(crate) const fn id(self) -> u8 {
        match self {
            Self::K2 => 0,
            Self::K4 => 1,
        }
    }

    pub(crate) const fn from_id(id: u8) -> Option<Self> {
        match id {
            0 => Some(Self::K2),
            1 => Some(Self::K4),
            _ => None,
        }
    }

    pub(crate) const fn from_bytes(bytes: usize) -> Option<Self> {
        match bytes {
            2048 => Some(Self::K2),
            4096 => Some(Self::K4),
            _ => None,
        }
    }
}

/// Фільтр із сіллю. Біти не секретні: вони йдуть на лінк.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    salt: [u8; 32],
    bits: Vec<u8>,
    hashes: usize,
}

/// Мітка тегованого хешу індексів фільтра.
const CONTEXT_FILTER: &str = "qrier 2026-11-25 filter v1";

/// Потік індексів елемента: `H_tag(«filter», salt ‖ item ‖ 0) ‖ H_tag(«filter», salt ‖ item ‖ 1)`, 64 байти —
/// досить на [`MAX_HASHES`] слів по 4 байти. Сіль і елемент відкриті.
fn stream(salt: &[u8; 32], item: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&tagged(CONTEXT_FILTER, &[salt, item, &[0]]));
    out[32..].copy_from_slice(&tagged(CONTEXT_FILTER, &[salt, item, &[1]]));
    out
}

/// Індекси елемента: `u32_le(stream[4i .. 4i + 4]) & (m − 1)`. Довжина має бути степенем двійки.
fn positions(salt: &[u8; 32], item: &[u8], bits: usize, hashes: usize) -> [usize; MAX_HASHES] {
    debug_assert!(bits.is_power_of_two() && hashes <= MAX_HASHES);
    let stream = stream(salt, item);
    core::array::from_fn(|index| {
        let word = u32::from_le_bytes([
            stream[index * 4],
            stream[index * 4 + 1],
            stream[index * 4 + 2],
            stream[index * 4 + 3],
        ]);
        word as usize & (bits - 1)
    })
}

fn weight(bits: &[u8]) -> u64 {
    bits.iter().map(|byte| u64::from(byte.count_ones())).sum()
}

/// Рівномірне число менше за `bound` без зміщення: відкидання значень понад найбільше кратне.
fn below<R: CryptoRng + ?Sized>(rng: &mut R, bound: u32) -> u32 {
    let zone = u32::MAX - u32::MAX.wrapping_rem(bound);
    loop {
        let mut bytes = [0u8; 4];
        rng.fill_bytes(&mut bytes);
        let value = u32::from_le_bytes(bytes);
        if value < zone {
            return value % bound;
        }
    }
}

impl Filter {
    /// Будує фільтр сталої ваги, повертає його і кількість спроб.
    ///
    /// # Помилки
    ///
    /// [`SyncError::Filter`], якщо за [`MAX_ATTEMPTS`] спроб елементи щоразу давали більше за
    /// половину бітів, тобто їх забагато для цього класу.
    pub fn build<'i, R: CryptoRng + ?Sized>(
        bytes: usize,
        hashes: usize,
        items: impl Iterator<Item = &'i [u8]> + Clone,
        rng: &mut R,
    ) -> Result<(Self, u32), SyncError> {
        let total = bytes * 8;
        for attempt in 1..=MAX_ATTEMPTS {
            let mut salt = [0u8; 32];
            rng.fill_bytes(&mut salt);
            let mut bits = vec![0u8; bytes];
            for item in items.clone() {
                for &position in &positions(&salt, item, total, hashes)[..hashes] {
                    bits[position / 8] |= 1 << (position % 8);
                }
            }
            if weight(&bits) <= (total / 2) as u64 {
                fill_to_half(&mut bits, rng);
                return Ok((Self { salt, bits, hashes }, attempt));
            }
        }
        Err(SyncError::Filter)
    }

    /// Приймає фільтр співрозмовника.
    ///
    /// # Помилки
    ///
    /// [`SyncError::Malformed`], якщо довжина не є степенем двійки або вага не дорівнює половині.
    /// Фільтр із самих одиниць зробив би кожен bundle збігом і віддав би стороннього все сховище.
    pub fn parse(salt: &[u8; 32], bits: &[u8], hashes: usize) -> Result<Self, SyncError> {
        if !bits.len().is_power_of_two() || !Self::has_half_weight(bits) || hashes > MAX_HASHES {
            return Err(SyncError::Malformed);
        }
        Ok(Self {
            salt: *salt,
            bits: bits.to_vec(),
            hashes,
        })
    }

    /// Чи рівно половина бітів дорівнює одиниці.
    #[must_use]
    pub fn has_half_weight(bits: &[u8]) -> bool {
        weight(bits) == (bits.len() as u64) * 4
    }

    /// Чи проходить елемент. Читає всі індекси без раннього виходу: свій тег не має давати
    /// різний час залежно від того, де перший нульовий біт.
    #[must_use]
    pub fn contains(&self, item: &[u8]) -> bool {
        let total = self.bits.len() * 8;
        let mut all = 1u8;
        for &position in &positions(&self.salt, item, total, self.hashes)[..self.hashes] {
            all &= self.bits[position / 8] >> (position % 8);
        }
        all & 1 == 1
    }

    /// Сіль.
    #[must_use]
    pub const fn salt(&self) -> &[u8; 32] {
        &self.salt
    }

    /// Біти.
    #[must_use]
    pub fn bits(&self) -> &[u8] {
        &self.bits
    }
}

/// Ставить одиниці на випадково обрані нульові біти, поки їх не стане рівно половина.
fn fill_to_half<R: CryptoRng + ?Sized>(bits: &mut [u8], rng: &mut R) {
    let total = bits.len() * 8;
    let mut zeros: Vec<u32> = (0..total)
        .filter(|position| bits[position / 8] & (1 << (position % 8)) == 0)
        .map(|position| position as u32)
        .collect();
    let needed = zeros.len() - total / 2;
    for taken in 0..needed {
        // Часткове тасування Фішера–Єйтса: кожна нульова позиція рівноймовірна.
        let rest = zeros.len() - taken;
        let pick = taken + below(rng, rest as u32) as usize;
        zeros.swap(taken, pick);
        let position = zeros[taken] as usize;
        bits[position / 8] |= 1 << (position % 8);
    }
}

/// Скільки `bundle_id` вміщує фільтр звіряння: `n ≤ m · ln 2 / k`.
#[must_use]
pub fn reconcile_capacity(log2_bytes: u8) -> usize {
    let bits = (8usize << log2_bytes) as f64;
    (bits * core::f64::consts::LN_2 / RECONCILE_HASHES as f64) as usize
}

/// Найменша довжина для такої кількості `bundle_id`, у межах класу лінка. Лише степені двійки: точну
/// кількість сторонній не побачить.
#[must_use]
pub fn reconcile_log2(count: usize, max_log2: u8) -> u8 {
    (MIN_RECONCILE_LOG2..max_log2)
        .find(|log2| count <= reconcile_capacity(*log2))
        .unwrap_or(max_log2)
}

/// Фільтр адресата: вікно впізнавання кожної сесії плюс власні теги першого контакту (кожної непогашеної
/// картки, ADR-0102) за тим самим вікном.
pub(crate) fn recipient_filter<R: CryptoRng + ?Sized>(
    class: FilterClass,
    sessions: &[SessionKeys],
    first_contact: &[TagKey],
    now: Epoch,
    rng: &mut R,
) -> Result<(Filter, u32), SyncError> {
    let tags: Vec<[u8; 16]> = sessions
        .iter()
        .map(|session| &session.recv_tag_key)
        .chain(first_contact)
        .flat_map(|key| recognition_window(key, now))
        .map(|tag| *tag.as_bytes())
        .collect();
    Filter::build(
        class.bytes(),
        RECIPIENT_HASHES,
        tags.iter().map(<[u8; 16]>::as_slice),
        rng,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;

    fn item(index: u64) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&index.to_le_bytes());
        out
    }

    fn items(count: u64) -> Vec<[u8; 16]> {
        (0..count).map(item).collect()
    }

    fn build(
        bytes: usize,
        list: &[[u8; 16]],
        rng: &mut TestRng,
    ) -> Result<(Filter, u32), SyncError> {
        Filter::build(
            bytes,
            RECIPIENT_HASHES,
            list.iter().map(<[u8; 16]>::as_slice),
            rng,
        )
    }

    /// Елементів рівно стільки, скільки дає межа класу.
    fn at_capacity(class: FilterClass) -> Vec<[u8; 16]> {
        items(RECOGNITION_EPOCHS as u64 * (class.capacity() as u64 + 1))
    }

    #[test]
    fn capacity_follows_from_the_half_weight_bound() {
        // n = m · ln 2 / k, по 12 елементів на сесію і ще 12 власних.
        for class in [FilterClass::K2, FilterClass::K4] {
            let bound = (class.bytes() * 8) as f64 * core::f64::consts::LN_2 / 10.0;
            let contacts = class.capacity() + 1;
            assert!((contacts * RECOGNITION_EPOCHS) as f64 <= bound, "{class:?}");
            assert!(
                ((contacts + 1) * RECOGNITION_EPOCHS) as f64 > bound,
                "{class:?}"
            );
        }
    }

    #[test]
    fn class_changes_exactly_after_its_capacity() {
        assert_eq!(FilterClass::for_contacts(0), FilterClass::K2);
        assert_eq!(FilterClass::for_contacts(93), FilterClass::K2);
        assert_eq!(FilterClass::for_contacts(94), FilterClass::K4);
        assert_eq!(FilterClass::for_contacts(10_000), FilterClass::K4);
        assert_eq!(FilterClass::K2.bytes(), 2048);
        assert_eq!(FilterClass::K4.bytes(), 4096);
    }

    #[test]
    fn weight_is_exactly_half_for_any_load_and_every_item_passes() {
        let mut rng = TestRng::new(b"filter weight");
        for class in [FilterClass::K2, FilterClass::K4] {
            for count in [0, 1, 5, 500, at_capacity(class).len() as u64] {
                let list = items(count);
                let (filter, _) = build(class.bytes(), &list, &mut rng).unwrap();
                assert_eq!(weight(filter.bits()), (class.bytes() * 4) as u64);
                assert!(Filter::has_half_weight(filter.bits()));
                assert!(
                    list.iter().all(|one| filter.contains(one)),
                    "{class:?} {count}"
                );
            }
        }
    }

    /// На межі ємності вага за новою сіллю незалежна, а половину перевищує приблизно кожна друга
    /// спроба; значення зберігаються в `research/sync-budget.md`.
    #[test]
    fn at_capacity_a_new_salt_is_enough() {
        let mut rng = TestRng::new(b"filter capacity");
        for class in [FilterClass::K2, FilterClass::K4] {
            let list = at_capacity(class);
            let (mut worst, mut sum) = (0, 0);
            for _ in 0..200 {
                let (filter, attempts) = build(class.bytes(), &list, &mut rng).unwrap();
                assert!(Filter::has_half_weight(filter.bits()));
                worst = worst.max(attempts);
                sum += attempts;
            }
            assert!(
                worst > 1,
                "{class:?}: повторна сіль не знадобилась жодного разу"
            );
            assert!(worst <= 16, "{class:?}: {worst} спроб");
            assert!(sum < 200 * 4, "{class:?}: {sum}");
        }
    }

    #[test]
    fn too_many_items_are_an_error_and_not_a_heavy_filter() {
        let mut rng = TestRng::new(b"filter overload");
        let list = items(2 * at_capacity(FilterClass::K2).len() as u64);
        assert_eq!(
            build(FilterClass::K2.bytes(), &list, &mut rng),
            Err(SyncError::Filter)
        );
    }

    #[test]
    fn false_positives_stay_at_half_to_the_power_of_k() {
        let mut rng = TestRng::new(b"filter rate");
        let list = at_capacity(FilterClass::K2);
        let (filter, _) = build(FilterClass::K2.bytes(), &list, &mut rng).unwrap();
        let tries: u64 = 1 << 20;
        let hits = (1_000_000..1_000_000 + tries)
            .filter(|index| filter.contains(&item(*index)))
            .count() as f64;
        let expected = tries as f64 * 0.5f64.powi(10);
        // Чотири стандартні відхилення біноміального розподілу.
        assert!(
            (hits - expected).abs() < 4.0 * expected.sqrt(),
            "{hits} проти {expected}"
        );
    }

    #[test]
    fn different_salts_give_unrelated_bits() {
        let mut rng = TestRng::new(b"filter salts");
        let list = items(100);
        let (first, _) = build(2048, &list, &mut rng).unwrap();
        let (second, _) = build(2048, &list, &mut rng).unwrap();
        assert_ne!(first.salt(), second.salt());
        let differing: u32 = first
            .bits()
            .iter()
            .zip(second.bits())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum();
        // Незалежні половинні фільтри відрізняються приблизно в половині бітів.
        assert!((7_500..8_900).contains(&differing), "{differing}");
    }

    #[test]
    fn random_fill_is_not_concentrated_at_the_start() {
        let mut rng = TestRng::new(b"filter fill");
        let (filter, _) = build(2048, &[], &mut rng).unwrap();
        let first_half = weight(&filter.bits()[..1024]);
        assert!((3_800..4_400).contains(&first_half), "{first_half}");
    }

    #[test]
    fn parse_requires_a_power_of_two_and_half_weight() {
        let salt = [1u8; 32];
        let mut bits = vec![0u8; 2048];
        bits[..1024].fill(0xff);
        let filter = Filter::parse(&salt, &bits, RECIPIENT_HASHES).unwrap();
        assert_eq!(filter.bits(), &bits[..]);
        assert_eq!(filter.salt(), &salt);

        bits[2047] = 1;
        assert_eq!(
            Filter::parse(&salt, &bits, RECIPIENT_HASHES),
            Err(SyncError::Malformed)
        );
        assert_eq!(
            Filter::parse(&salt, &[0xff; 2048], RECIPIENT_HASHES),
            Err(SyncError::Malformed)
        );
        assert_eq!(
            Filter::parse(&salt, &[0xf0; 2047], RECIPIENT_HASHES),
            Err(SyncError::Malformed)
        );
        assert_eq!(
            Filter::parse(&salt, &[0xf0; 2048], 12),
            Err(SyncError::Malformed)
        );
    }

    /// Точні індекси за опублікованим визначенням: ключ є сіллю, слова LE, маска.
    #[test]
    fn positions_follow_the_published_definition() {
        let salt = [9u8; 32];
        let mut stream = [0u8; 64];
        stream[..32].copy_from_slice(&tagged(
            "qrier 2026-11-25 filter v1",
            &[&salt, b"probe", &[0]],
        ));
        stream[32..].copy_from_slice(&tagged(
            "qrier 2026-11-25 filter v1",
            &[&salt, b"probe", &[1]],
        ));
        let got = positions(&salt, b"probe", 16_384, RECIPIENT_HASHES);
        for index in 0..RECIPIENT_HASHES {
            let word = u32::from_le_bytes(stream[index * 4..index * 4 + 4].try_into().unwrap());
            assert_eq!(got[index], (word & 16_383) as usize);
        }
    }

    #[test]
    fn reconcile_capacity_is_as_published() {
        assert_eq!(reconcile_capacity(12), 2_064);
        assert_eq!(reconcile_capacity(15), 16_518);
        assert_eq!(reconcile_capacity(6), 32);
    }

    #[test]
    fn reconcile_length_is_the_smallest_power_that_fits() {
        assert_eq!(reconcile_log2(0, 12), 6);
        assert_eq!(reconcile_log2(32, 12), 6);
        assert_eq!(reconcile_log2(33, 12), 7);
        assert_eq!(reconcile_log2(2_064, 12), 12);
        assert_eq!(reconcile_log2(2_064, 15), 12);
        assert_eq!(reconcile_log2(2_065, 15), 13);
        // Понад межу класу довжина не росте: у фільтр ідуть лише найновіші.
        assert_eq!(reconcile_log2(1_000_000, 12), 12);
    }

    #[test]
    fn reconcile_false_positives_stay_at_half_to_the_power_of_k() {
        let mut rng = TestRng::new(b"reconcile rate");
        let list = items(reconcile_capacity(10) as u64);
        let (filter, _) = Filter::build(
            1 << 10,
            RECONCILE_HASHES,
            list.iter().map(<[u8; 16]>::as_slice),
            &mut rng,
        )
        .unwrap();
        assert!(list.iter().all(|one| filter.contains(one)));
        let tries: u64 = 1 << 20;
        let hits = (1_000_000..1_000_000 + tries)
            .filter(|index| filter.contains(&item(*index)))
            .count() as f64;
        let expected = tries as f64 * 0.5f64.powi(11);
        assert!(
            (hits - expected).abs() < 4.0 * expected.sqrt(),
            "{hits} проти {expected}"
        );
    }

    #[test]
    fn recipient_filter_holds_the_whole_window_of_every_key() {
        let mut rng = TestRng::new(b"recipient");
        let keys: Vec<SessionKeys> = (0..3)
            .map(|_| SessionKeys {
                peer: qrier_crypto::NodeId::from_bytes([1; 32]),
                send_tag_key: TagKey::generate(&mut rng),
                recv_tag_key: TagKey::generate(&mut rng),
            })
            .collect();
        // Два ключі першого контакту: дві непогашені картки (ADR-0102).
        let own = [TagKey::generate(&mut rng), TagKey::generate(&mut rng)];
        let other = TagKey::generate(&mut rng);
        let now = Epoch::from_unix(1_800_000_000);
        let (filter, _) = recipient_filter(FilterClass::K2, &keys, &own, now, &mut rng).unwrap();
        for key in keys
            .iter()
            .map(|session| &session.recv_tag_key)
            .chain(own.iter())
        {
            for tag in recognition_window(key, now) {
                assert!(filter.contains(tag.as_bytes()));
            }
        }
        // Чужого ключа у фільтрі немає: 12 його тегів разом проходять із імовірністю 2^-120.
        assert!(
            !recognition_window(&other, now)
                .iter()
                .all(|tag| filter.contains(tag.as_bytes()))
        );
    }

    /// Вікно від `now − 9 діб` до `now + 2 діб`: bundle direct живе 7 діб, а годинник може бути збитий
    /// на 2 доби в обидва боки.
    #[test]
    fn recognition_window_is_asymmetric_and_twelve_epochs_long() {
        let key = TagKey::generate(&mut TestRng::new(b"window"));
        let day = 86_400;
        let now = 1_800_000_000;
        let window = recognition_window(&key, Epoch::from_unix(now));
        assert_eq!(window.len(), 12);
        assert_eq!(window[0], key.dest_tag(Epoch::from_unix(now - 9 * day)));
        assert_eq!(window[9], key.dest_tag(Epoch::from_unix(now)));
        assert_eq!(window[11], key.dest_tag(Epoch::from_unix(now + 2 * day)));
        for outside in [now - 10 * day, now + 3 * day] {
            assert!(!window.contains(&key.dest_tag(Epoch::from_unix(outside))));
        }
        // Біля нульової епохи вікно не переходить через нуль.
        let early = recognition_window(&key, Epoch::from_unix(day));
        assert_eq!(early[0], key.dest_tag(Epoch::from_unix(0)));
        assert_eq!(early[1], key.dest_tag(Epoch::from_unix(day)));
    }

    /// Ємність класу з формули ADR-0034 за 12 тегів на сесію й 12 власних тегів першого контакту.
    #[test]
    fn capacities_follow_the_formula() {
        for class in [FilterClass::K2, FilterClass::K4] {
            let bits = class.bytes() as f64 * 8.0;
            let elements =
                (bits * core::f64::consts::LN_2 / RECIPIENT_HASHES as f64).floor() as usize;
            let expected = (elements - RECOGNITION_EPOCHS) / RECOGNITION_EPOCHS;
            assert_eq!(class.capacity(), expected, "{class:?}");
        }
        assert_eq!(FilterClass::K2.capacity(), 93);
        assert_eq!(FilterClass::K4.capacity(), 188);
    }
}
