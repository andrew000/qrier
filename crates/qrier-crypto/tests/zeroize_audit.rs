//! Аудит затирання станів після заміни криптографії (вимога власника 2026-11-25 до злиття): стани SHA-256,
//! HMAC (а отже й HKDF, що стоїть на HMAC), SHA3 і зерно X-Wing затираються при знищенні. Перевірка — на рівні
//! типів: якщо оновлення крейта чи фіча в `Cargo.toml` прибере `ZeroizeOnDrop`, тест не збереться.
//!
//! Чого тест не бачить: стек і регістри, копії, які крейт робить усередині й не затирає; PRK HKDF
//! затирає `kdf::hkdf` сам (`hkdf` 0.13 фічі `zeroize` не має). Купу в містку перевіряють `qrier-ffi`
//! (`tests/zeroize.rs`, аллокатор-свідок) і JVM-тест прив'язок (лічильник `ZeroizingAlloc`).

use zeroize::ZeroizeOnDrop;

fn wiped_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn hash_states_are_wiped_on_drop() {
    wiped_on_drop::<sha2::Sha256>();
    wiped_on_drop::<sha3::Sha3_256>();
    wiped_on_drop::<sha3::Sha3_512>();
}

/// `hmac` 0.13 не ставить `ZeroizeOnDrop` на сам `Hmac<Sha256>` (його `buffer_fixed!` оголошено без цієї
/// позначки), але `Hmac` не тримає нічого, крім двох станів SHA-256 (внутрішній і зовнішній, обидва вже
/// змішані з ключем) і буфера блока: кожне з них затирає себе при знищенні. Тож стан HMAC і HKDF затирається
/// полями; цей тест стежить, щоб так і лишилось.
#[test]
fn hmac_parts_are_wiped_on_drop() {
    use sha2::digest::block_buffer::{BlockBuffer, Eager};
    use sha2::digest::consts::U64;

    wiped_on_drop::<sha2::block_api::Sha256VarCore>();
    wiped_on_drop::<BlockBuffer<U64, Eager>>();
}

#[test]
fn x_wing_decapsulation_key_is_wiped_on_drop() {
    wiped_on_drop::<x_wing::DecapsulationKey>();
}

#[test]
fn our_key_types_are_wiped_on_drop() {
    wiped_on_drop::<qrier_crypto::xwing::HybridKemSecretKey>();
    wiped_on_drop::<qrier_crypto::AuthKemSecretKey>();
    wiped_on_drop::<zeroize::Zeroizing<[u8; 32]>>();
}
