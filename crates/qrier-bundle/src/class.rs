//! Класи розміру: кожен bundle доповнюється до одного з чотирьох розмірів.

use crate::BundleError;
use crate::header::HEADER_LEN;

/// Клас розміру bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SizeClass {
    /// 1 KiB.
    K1,
    /// 4 KiB.
    K4,
    /// 16 KiB.
    K16,
    /// 64 KiB.
    K64,
}

impl SizeClass {
    /// Усі класи від найменшого до найбільшого.
    pub const ALL: [Self; 4] = [Self::K1, Self::K4, Self::K16, Self::K64];

    /// Повний розмір bundle цього класу в байтах, разом із заголовком.
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::K1 => 1024,
            Self::K4 => 4 * 1024,
            Self::K16 => 16 * 1024,
            Self::K64 => 64 * 1024,
        }
    }

    /// Ємність payload: розмір класу без заголовка.
    #[must_use]
    pub const fn payload_capacity(self) -> usize {
        self.bytes() - HEADER_LEN
    }

    /// Ємність відкритого тексту за заданих накладних витрат шифрування.
    ///
    /// # Помилки
    ///
    /// [`BundleError::TooLarge`], якщо накладні витрати не вміщуються в цей клас.
    pub const fn plaintext_capacity(self, overhead: usize) -> Result<usize, BundleError> {
        match self.payload_capacity().checked_sub(overhead) {
            Some(capacity) => Ok(capacity),
            None => Err(BundleError::TooLarge),
        }
    }

    /// Найменший клас, у який вміщується відкритий текст за цих накладних витрат.
    ///
    /// # Помилки
    ///
    /// [`BundleError::TooLarge`], якщо не вміщується навіть у 64 KiB.
    pub fn smallest_for(plaintext_len: usize, overhead: usize) -> Result<Self, BundleError> {
        Self::ALL
            .into_iter()
            .find(|class| {
                class
                    .plaintext_capacity(overhead)
                    .is_ok_and(|capacity| plaintext_len <= capacity)
            })
            .ok_or(BundleError::TooLarge)
    }

    pub(crate) const fn as_byte(self) -> u8 {
        match self {
            Self::K1 => 0,
            Self::K4 => 1,
            Self::K16 => 2,
            Self::K64 => 3,
        }
    }

    pub(crate) const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::K1),
            1 => Some(Self::K4),
            2 => Some(Self::K16),
            3 => Some(Self::K64),
            _ => None,
        }
    }

    pub(crate) fn from_bundle_len(length: usize) -> Option<Self> {
        Self::ALL.into_iter().find(|class| class.bytes() == length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_capacities_match_the_format() {
        let expected = [
            (SizeClass::K1, 1024, 926),
            (SizeClass::K4, 4096, 3998),
            (SizeClass::K16, 16_384, 16_286),
            (SizeClass::K64, 65_536, 65_438),
        ];
        for (class, bytes, capacity) in expected {
            assert_eq!(class.bytes(), bytes);
            assert_eq!(class.payload_capacity(), capacity);
            assert_eq!(SizeClass::from_bundle_len(bytes), Some(class));
            assert_eq!(SizeClass::from_byte(class.as_byte()), Some(class));
        }
        assert_eq!(SizeClass::from_bundle_len(1023), None);
        assert_eq!(SizeClass::from_byte(4), None);
    }

    /// Кожна межа класу: рівно ємність вміщується, на байт більше переходить до наступного.
    #[test]
    fn smallest_class_is_chosen_on_every_boundary() {
        let overhead = 99;
        for pair in SizeClass::ALL.windows(2) {
            let capacity = pair[0].plaintext_capacity(overhead).unwrap();
            assert_eq!(
                SizeClass::smallest_for(capacity, overhead).unwrap(),
                pair[0]
            );
            assert_eq!(
                SizeClass::smallest_for(capacity + 1, overhead).unwrap(),
                pair[1]
            );
        }
        let largest = SizeClass::K64.plaintext_capacity(overhead).unwrap();
        assert_eq!(
            SizeClass::smallest_for(largest, overhead).unwrap(),
            SizeClass::K64
        );
        assert_eq!(
            SizeClass::smallest_for(largest + 1, overhead).unwrap_err(),
            BundleError::TooLarge
        );
    }

    /// Накладні витрати можуть не вміщуватися в малий клас: перше повідомлення не йде в 1 KiB.
    #[test]
    fn overhead_larger_than_a_class_skips_it() {
        assert_eq!(
            SizeClass::K1.plaintext_capacity(2442).unwrap_err(),
            BundleError::TooLarge
        );
        assert_eq!(SizeClass::smallest_for(0, 2442).unwrap(), SizeClass::K4);
        assert_eq!(SizeClass::smallest_for(0, 5642).unwrap(), SizeClass::K16);
        assert_eq!(
            SizeClass::K1.plaintext_capacity(926).unwrap(),
            0,
            "накладні витрати рівно на весь payload"
        );
    }
}
