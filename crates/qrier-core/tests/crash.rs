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
