//! Паніка — звичайний вихід, а не аварія ОС (ADR-0100): дочірній процес ставить обробник і панікує.

use std::process::Command;

/// Дочірній процес: обробник, потім паніка (двічі поставлений — один раз діє).
#[test]
fn child_panics_with_quiet_hook() {
    if std::env::var("QRIER_TEST_PANIC_CHILD").is_err() {
        return;
    }
    qrier_core::crash::quiet_panics();
    qrier_core::crash::quiet_panics();
    panic!("перевірка обробника паніки");
}

#[test]
fn a_panic_ends_the_process_with_an_exit_code_not_an_abort() {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_panics_with_quiet_hook",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("QRIER_TEST_PANIC_CHILD", "1")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Без обробника тестове середовище закінчилось би з кодом 101 і рядком «test result: FAILED».
    assert_eq!(
        output.status.code(),
        Some(qrier_core::crash::PANIC_EXIT_CODE),
        "стан {:?}, stderr: {stderr}",
        output.status
    );
    assert!(
        stderr.contains("перевірка обробника паніки"),
        "повідомлення паніки: {stderr}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            output.status.signal(),
            None,
            "процес убито сигналом — це аварія"
        );
    }
}

/// Дочірній процес: заборона дампа й звіт стану в stdout.
#[test]
fn child_hardens_itself() {
    if std::env::var("QRIER_TEST_HARDEN_CHILD").is_err() {
        return;
    }
    let before = qrier_core::crash::dump_state();
    let hardened = qrier_core::crash::harden_process();
    let after = qrier_core::crash::dump_state();
    println!("before={before:?} hardened={hardened} after={after:?}");
}

/// Linux і Android: після `harden_process` процес не `dumpable`, а межа core dump — нуль (рішення власника
/// 2026-11-25, ADR-0100). Окремий процес, щоб не змінювати тестового.
#[test]
fn a_hardened_process_is_not_dumpable_and_has_no_core_limit() {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_hardens_itself",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("QRIER_TEST_HARDEN_CHILD", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    if cfg!(any(target_os = "linux", target_os = "android")) {
        assert!(
            stdout.contains("hardened=true after=Some((false, 0))"),
            "{stdout}"
        );
        // До виклику процес був `dumpable`, а жорстка межа — не нуль: інакше тест нічого не доводив би.
        assert!(stdout.contains("before=Some((true,"), "{stdout}");
        assert!(!stdout.contains("before=Some((true, 0))"), "{stdout}");
    } else {
        assert!(stdout.contains("hardened=false after=None"), "{stdout}");
    }
}
