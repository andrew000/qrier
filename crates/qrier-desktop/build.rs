//! Збирання Tauri: контекст, вбудований `ui/dist`, дозволи лише для перелічених команд.

fn main() {
    // Кожна команда з цього переліку дістає власний дозвіл `allow-…`; команда поза ним недоступна жодному
    // вікну (docs/plan-ui.md, «Безпека Tauri»).
    let manifest = tauri_build::AppManifest::new().commands(&["profile_state"]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
        .expect("tauri-build");
}
