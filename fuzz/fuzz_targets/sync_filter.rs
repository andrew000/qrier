//! Розбір фільтра з чужих байтів: без паніки, прийнятий має вагу рівно половину, а перевірка
//! елемента не виходить за межі бітів. Виділення обмежено довжиною входу.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qrier_sync::{Filter, RECIPIENT_HASHES, RECONCILE_HASHES};

fuzz_target!(|bytes: &[u8]| {
    let Some((salt, rest)) = bytes.split_first_chunk::<32>() else {
        return;
    };
    let Some((item, bits)) = rest.split_first_chunk::<16>() else {
        return;
    };
    for hashes in [RECIPIENT_HASHES, RECONCILE_HASHES] {
        let Ok(filter) = Filter::parse(salt, bits, hashes) else {
            continue;
        };
        assert!(Filter::has_half_weight(filter.bits()));
        assert_eq!(filter.bits(), bits);
        // Довільний елемент: важливо лише, що обчислення не панікує.
        let _ = filter.contains(item);
    }
});
