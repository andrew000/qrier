//! Точки падіння для тестів атомарності.
//!
//! За фічі `test-support` процес викликає `abort`, якщо ім'я точки збігається зі значенням змінної
//! середовища `QRIER_STORE_FAILPOINT`. Без фічі виклик не робить нічого.

/// Усі точки падіння. Тест проходить кожну з них.
#[cfg(feature = "test-support")]
pub const FAILPOINTS: &[&str] = &[
    "migrate:before_commit",
    "accept:after_peer",
    "accept:after_evict",
    "accept:after_insert",
    "accept:before_commit",
    "accept:after_commit",
    "batch:between_items",
    "ack:after_delete",
    "acks:between_items",
    "ack:before_commit",
    "ack:after_commit",
    "copies:between_items",
    "copies:before_commit",
    "copies:after_commit",
    "own:before_commit",
    "own:after_commit",
    "deliver:after_session",
    "deliver:after_pool",
    "deliver:after_inbox",
    "deliver:after_ack",
    "deliver:before_commit",
    "deliver:after_commit",
    "send:after_session",
    "send:before_commit",
    "send:after_commit",
    "prekey:before_commit",
    "prekey:after_commit",
    "request:accept",
    "request:decline",
    "contact:after_card",
    "sweep:before_commit",
    "sweep:after_commit",
    "slots:before_rename",
    "slots:after_rename",
    "takeover:mid_scrub",
    "takeover:after_scrub",
    "takeover:after_head",
    "takeover:after_rename",
    "provision:before_close",
];

#[cfg(feature = "test-support")]
pub(crate) fn hit(name: &'static str) {
    debug_assert!(FAILPOINTS.contains(&name), "невідома точка падіння {name}");
    if std::env::var("QRIER_STORE_FAILPOINT").is_ok_and(|value| value == name) {
        std::process::abort();
    }
}

#[cfg(not(feature = "test-support"))]
#[inline(always)]
pub(crate) const fn hit(_name: &'static str) {}

/// Точка падіння в коді викликача (`qrier-core`: особа нового профілю записана, база ще не закрита,
/// ADR-0098). Без фічі `test-support` не робить нічого.
#[inline]
pub fn external(name: &'static str) {
    hit(name);
}
