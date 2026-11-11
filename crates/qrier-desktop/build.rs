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
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
        .expect("tauri-build");
}
