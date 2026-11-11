//! Збирання Tauri: контекст, вбудований `ui/dist`, дозволи лише для перелічених команд.

fn main() {
    // Кожна команда з цього переліку дістає власний дозвіл `allow-…`; команда поза ним недоступна жодному
    // вікну (docs/plan-ui.md, «Безпека Tauri»).
    let manifest = tauri_build::AppManifest::new().commands(&[
        "profile_state",
        "create_profile",
        "unlock",
        "lock",
        "nuke",
        "add_pin",
        "export_my_card",
        "inspect_card",
        "add_contact",
        "contacts",
        "set_label",
        "verify",
        "my_fingerprint",
        "conversation",
        "send",
        "set_presence",
        "status",
        "nearby",
    ]);
    let mut attributes = tauri_build::Attributes::new().app_manifest(manifest);
    let windows_msvc = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if windows_msvc {
        // tauri-build вбудовує маніфест (Common Controls v6) лише в бінарник застосунку, тож тестові бінарники
        // не завантажувалися (`STATUS_ENTRYPOINT_NOT_FOUND`). Той самий маніфест вбудовує лінкер у всі цілі,
        // зокрема в тести; власний маніфест tauri-build вимкнено, щоб не було двох.
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("windows-app-manifest.xml");
        println!("cargo:rerun-if-changed={}", path.display());
        println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", path.display());
        attributes = attributes
            .windows_attributes(tauri_build::WindowsAttributes::new_without_app_manifest());
    }
    tauri_build::try_build(attributes).expect("tauri-build");
}
