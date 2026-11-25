//! Паніка й падіння без аварійного дампа (ADR-0100, гілки `system-hygiene` і `native-hygiene`).
//!
//! Збірка release має `panic = "abort"` (`AGENTS.md` §6): паніка закінчується `abort`. Для ОС це аварія, і вона
//! збирає про неї дані:
//! - Windows (WER): звіт, а за налаштувань системи й дамп пам'яті процесу;
//! - Linux: core dump, якщо його дозволяє `ulimit -c` або його приймає `systemd-coredump`;
//! - Android: tombstone від `debuggerd` (стек і пам'ять біля регістрів).
//!
//! Дамп пам'яті може містити ключі розблокованого профілю. Тут два захисти:
//! - [`quiet_panics`] ставить обробник паніки, який після звичайного повідомлення завершує процес звичайним
//!   виходом із кодом [`PANIC_EXIT_CODE`], ще до `abort`. Для ОС це не аварія, тож ні дампа, ні звіту немає;
//! - [`harden_process`] на Linux і Android ще й забороняє дамп ядру ОС: `PR_SET_DUMPABLE = 0` і
//!   `RLIMIT_CORE = 0`. Це діє і на падіння нативного коду (SQLCipher, OpenSSL), яке обробник паніки не бачить.
//!   Заодно `/proc/<pid>/mem` і `ptrace` стають недоступні іншим процесам того самого користувача.
//!
//! На Windows звіт WER для нативного падіння вимикає сам десктоп (`qrier-desktop`, `SetErrorMode`): `windows-sys`
//! — його залежність, а не ядра (рішення власника 2026-11-25).

/// Код виходу після паніки: `EX_SOFTWARE` з `sysexits.h` («внутрішня помилка програми»). Відрізняється від 101,
/// з яким закінчується процес, що впав у тестовому середовищі Rust, тож тест бачить, що спрацював саме обробник.
pub const PANIC_EXIT_CODE: i32 = 70;

/// Ставить обробник паніки: стандартне повідомлення (у `stderr`), потім `std::process::exit(PANIC_EXIT_CODE)`.
/// Діє на весь процес; повторний виклик нічого не робить. Точки входу кличуть [`harden_process`], що ставить і
/// його.
pub fn quiet_panics() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            default(info);
            // Без деструкторів і без `abort`: процес закінчується звичайним виходом.
            std::process::exit(PANIC_EXIT_CODE);
        }));
    });
}

/// Усе, що ядро робить проти аварійних дампів: [`quiet_panics`], а на Linux і Android — ще й
/// `PR_SET_DUMPABLE = 0` і `RLIMIT_CORE = 0` (у всіх збірках, рішення власника 2026-11-25). Кличуть точки
/// входу: `main` десктопа й CLI, конструктор вузла в містку Android. Повертає, чи заборонено дамп ядру ОС; на
/// інших платформах — `false`.
pub fn harden_process() -> bool {
    quiet_panics();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        os::no_dumps()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        false
    }
}

/// Чи заборонено дамп процесу зараз: `Some((dumpable, жорстка межа core dump))` на Linux і Android, `None`
/// деінде. Жорстка, бо м'яку межу часто вже ставить 0 оточення (Docker), а підняти жорстку назад процес не може.
/// Для тестів і діагностики.
#[must_use]
pub fn dump_state() -> Option<(bool, u64)> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        Some(os::state())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
}

/// Виклики ОС: єдиний модуль `qrier-core` з `unsafe` (ADR-0100).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
mod os {
    /// `PR_SET_DUMPABLE = 0` і `RLIMIT_CORE = 0` (м'яка й жорстка межі: підняти назад процес не зможе).
    pub(super) fn no_dumps() -> bool {
        // SAFETY: `prctl` з `PR_SET_DUMPABLE` бере ціле значення й не торкається пам'яті процесу.
        let dumpable =
            unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0) } == 0;
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: вказівник на локальну структуру, живу на час виклику.
        let core = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const limit) } == 0;
        dumpable && core
    }

    /// Поточні `dumpable` і жорстка межа core dump.
    pub(super) fn state() -> (bool, u64) {
        // SAFETY: `prctl` з `PR_GET_DUMPABLE` лише повертає значення.
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } != 0;
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: вказівник на локальну структуру, живу на час виклику; функція її заповнює.
        let read = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut limit) } == 0;
        (dumpable, if read { limit.rlim_max } else { u64::MAX })
    }
}
