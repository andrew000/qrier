//! Журнал діагностики між запусками (доповнення власника до відповіді 7): лише з фічею `debug-diagnostics`.
//! Вимикач — наявність файлу; файл переживає перезапуск, видаляється вимкненням і знищенням профілю; вміст —
//! за тими самими правилами, що кільце.

#![cfg(feature = "debug-diagnostics")]

mod common;

use std::sync::Arc;

use common::{FakeVault, Progress, TempDir, node, pin};
use qrier_ffi::{DiagnosticKind, ProfileSizeChoice, VaultLevel};

#[test]
fn the_journal_survives_restarts_until_switched_off_or_nuked() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let temp = TempDir::new("journal");
        let file = temp.0.join("diagnostics.log");
        let vault = FakeVault::new(VaultLevel::Tee);
        {
            let (node, _) = node(&temp, vault.clone());
            assert!(!node.diagnostics_persistent(), "типово вимкнено");
            node.set_diagnostics_persistent(true).unwrap();
            assert!(node.diagnostics_persistent());
            node.create(
                pin("481516"),
                ProfileSizeChoice::M256,
                Arc::new(Progress::default()),
            )
            .await
            .unwrap();
            // Процес «убито» без блокування: вузол просто зникає.
        }
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("\topened\t"), "{text}");

        let (node, _) = node(&temp, vault.clone());
        assert!(node.diagnostics_persistent(), "вимикач пережив перезапуск");
        assert!(
            node.diagnostics()
                .iter()
                .any(|entry| entry.kind == DiagnosticKind::Opened),
            "записи попереднього запуску видно після перезапуску"
        );

        node.unlock(pin("481516")).await.unwrap();
        node.lock().await.unwrap();
        assert!(node.diagnostics().is_empty(), "блокування очищає кільце");
        assert!(file.exists(), "але не файл");
        assert!(
            std::fs::read_to_string(&file)
                .unwrap()
                .contains("\tlocked\t")
        );

        node.set_diagnostics_persistent(false).unwrap();
        assert!(!file.exists(), "вимкнення видаляє файл");
        node.set_diagnostics_persistent(true).unwrap();
        node.unlock(pin("481516")).await.unwrap();
        node.nuke().await.unwrap();
        assert!(!file.exists(), "знищення профілю видаляє файл");
        assert!(!node.diagnostics_persistent());
    });
}

#[test]
fn the_file_keeps_the_last_entries_only() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let temp = TempDir::new("journal-cap");
        let vault = FakeVault::new(VaultLevel::Tee);
        let (node, _) = node(&temp, vault.clone());
        node.set_diagnostics_persistent(true).unwrap();
        node.create(
            pin("481516"),
            ProfileSizeChoice::M256,
            Arc::new(Progress::default()),
        )
        .await
        .unwrap();
        node.lock().await.unwrap();
        for _ in 0..(2 * qrier_ffi::RING + 30) {
            assert!(
                node.lock().await.is_err(),
                "уже заблоковано: запис без Argon2"
            );
        }
        let lines = std::fs::read_to_string(temp.0.join("diagnostics.log"))
            .unwrap()
            .lines()
            .count();
        assert!(
            lines <= 2 * qrier_ffi::RING,
            "файл не росте без меж: {lines}"
        );
        drop(node);
        let (node, _) = common::node(&temp, vault);
        assert_eq!(
            node.diagnostics().len(),
            qrier_ffi::RING,
            "після перезапуску — останні записи"
        );
    });
}
