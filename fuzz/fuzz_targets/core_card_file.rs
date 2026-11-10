//! Файл картки `.qrier-card` (ADR-0073) — недовірений вхід: будь-які байти без паніки, а прийнятий файл
//! кодується назад у ті самі байти, тобто має рівно одне написання.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qrier_core::card::{decode, encode};

fuzz_target!(|bytes: &[u8]| {
    if let Ok(card) = decode(bytes) {
        assert_eq!(encode(&card), bytes);
    }
});
