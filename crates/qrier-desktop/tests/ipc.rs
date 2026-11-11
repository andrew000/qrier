//! Команди через справжній IPC Tauri без WebView (`tauri::test`, [Ref 81]): контекст і ACL — ті самі,
//! що в застосунку (`tauri.conf.json`, `capabilities/main.json`). Перевіряє, що невідома команда й
//! команди плагінів без дозволу відхиляються, а відповіді після сценарію не містять секретів профілю й PIN
//! (`docs/plan-ui.md`, «Що ніколи не перетинає IPC»).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use qrier_core::SlotParams;
use qrier_core::profile::Size;
use qrier_desktop::app::{App, Config};
use tauri::ipc::{CallbackFn, InvokeBody, InvokeResponseBody};
use tauri::test::{INVOKE_KEY, MockRuntime, get_ipc_response, mock_builder};
use tauri::webview::InvokeRequest;
use tauri::{WebviewUrl, WebviewWindow, WebviewWindowBuilder};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qrier-desktop-ipc-{label}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn window(dir: &Path) -> (tauri::App<MockRuntime>, WebviewWindow<MockRuntime>) {
    let config = Config {
        dir: dir.to_path_buf(),
        size_override: Some(Size::Test(4 * 1024 * 1024)),
        slot_params: SlotParams {
            mem_kib: 16 * 1024,
            iterations: 1,
            parallelism: 1,
        },
        transports: Arc::new(|_| Ok(Vec::new())),
    };
    let app = qrier_desktop::with_commands(mock_builder())
        .plugin(tauri_plugin_dialog::init())
        .manage(App::new(config, Arc::new(|_| {})))
        .build(tauri::generate_context!())
        .unwrap();
    let window = WebviewWindowBuilder::new(&app, "main", WebviewUrl::default())
        .build()
        .unwrap();
    (app, window)
}

fn invoke(window: &WebviewWindow<MockRuntime>, cmd: &str, args: &str) -> Result<String, String> {
    let request = InvokeRequest {
        cmd: cmd.into(),
        callback: CallbackFn(0),
        error: CallbackFn(1),
        // Власна адреса сторінки застосунку: під Windows (WebView2) — http://tauri.localhost.
        url: if cfg!(windows) {
            "http://tauri.localhost"
        } else {
            "tauri://localhost"
        }
        .parse()
        .unwrap(),
        // Значення JSON без прямої залежності від `serde_json`: тип виводиться з `InvokeBody::Json`.
        body: InvokeBody::Json(
            InvokeResponseBody::Json(args.to_owned())
                .deserialize()
                .unwrap(),
        ),
        headers: Default::default(),
        invoke_key: INVOKE_KEY.to_owned(),
    };
    match get_ipc_response(window, request) {
        Ok(InvokeResponseBody::Json(json)) => Ok(json),
        Ok(InvokeResponseBody::Raw(bytes)) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Err(value) => Err(value.to_string()),
    }
}

#[test]
fn unknown_commands_and_plugin_commands_without_permission_are_refused() {
    let temp = TempDir::new("refused");
    let (_app, window) = window(temp.path());
    assert!(invoke(&window, "profile_state", "{}").is_ok());
    for (cmd, args) in [
        ("no_such_command", "{}"),
        ("plugin:fs|read_file", r#"{"path": "/etc/passwd"}"#),
        ("plugin:dialog|open", "{}"),
        ("plugin:dialog|save", "{}"),
        ("plugin:shell|open", r#"{"path": "https://example.org"}"#),
        ("plugin:http|fetch", "{}"),
    ] {
        assert!(invoke(&window, cmd, args).is_err(), "{cmd} пропущено");
    }
    // Плагін діалогів зареєстровано, але дозволу у вікна немає: відмовляє саме ACL, а не відсутність команди.
    let refused = invoke(&window, "plugin:dialog|open", "{}").unwrap_err();
    assert!(refused.contains("not allowed"), "{refused}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn responses_carry_no_secrets_and_no_pin() {
    let temp = TempDir::new("secrets");
    let (_app, window) = window(temp.path());
    let pin = "246813579";
    let mut responses = Vec::new();
    let mut call = |cmd: &str, args: &str| {
        let response = invoke(&window, cmd, args);
        responses.push(format!("{cmd}: {response:?}"));
        response
    };
    call(
        "create_profile",
        &format!(r#"{{"pin": "{pin}", "sizeMib": 256, "insecureFile": true}}"#),
    )
    .unwrap();
    for (cmd, args) in [
        ("profile_state", "{}"),
        ("status", "{}"),
        ("my_fingerprint", "{}"),
        ("contacts", "{}"),
        ("nearby", "{}"),
        ("set_presence", r#"{"passive": true}"#),
        (
            "add_pin",
            r#"{"kind": "duress", "normalPin": "000000", "newPin": "135792468"}"#,
        ),
        ("unlock", &format!(r#"{{"pin": "{pin}"}}"#)),
        ("lock", "{}"),
        ("unlock", r#"{"pin": "999999999"}"#),
        ("unlock", &format!(r#"{{"pin": "{pin}"}}"#)),
        ("status", "{}"),
    ] {
        let _ = call(cmd, args);
    }
    let secrets = std::fs::read(temp.path().join("secrets.insecure")).unwrap();
    assert_eq!(secrets.len(), 64);
    let text = responses.join("\n");
    for (name, bytes) in [
        ("pepper", &secrets[..32]),
        ("first contact", &secrets[32..]),
    ] {
        let as_array = bytes
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",");
        for form in [hex(bytes), hex(bytes).to_uppercase(), as_array] {
            assert!(!text.contains(&form), "{name} у відповіді");
        }
    }
    assert!(!text.contains(pin), "PIN у відповіді");
    assert!(!text.contains("135792468"), "новий PIN у відповіді");
    assert!(
        text.contains("wrongPin"),
        "неправильний PIN дає відмову: {text}"
    );
    let _ = invoke(&window, "lock", "{}");
}
