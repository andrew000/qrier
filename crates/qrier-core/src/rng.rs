//! Системна випадковість ОС для застосунків над ядром.
//!
//! ```
//! use rand_core::Rng;
//!
//! let mut rng = qrier_core::rng::system_rng();
//! let mut bytes = [0u8; 16];
//! rng.fill_bytes(&mut bytes);
//! assert_ne!(bytes, [0u8; 16]);
//! ```

/// Генератор ОС (`getrandom`). Помилка ОС під час читання випадковості — паніка: працювати без неї
/// не можна.
pub type SystemRng = rand_core::UnwrapErr<getrandom::SysRng>;

/// Новий генератор ОС.
#[must_use]
pub const fn system_rng() -> SystemRng {
    rand_core::UnwrapErr(getrandom::SysRng)
}
