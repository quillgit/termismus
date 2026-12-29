const COMMANDS: &[&str] = &["status", "enable", "unlock", "disable"];

fn main() {
    tauri_plugin::Builder::new(COMMANDS)
        .android_path("android")
        .build();
}
