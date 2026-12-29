//! Android-only: the commands live in `BiometricVaultPlugin.kt` and are called
//! straight from the frontend. On other platforms the plugin does nothing.
use tauri::plugin::{Builder, TauriPlugin};
use tauri::Runtime;

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("biometric-vault")
        .setup(|_app, _api| {
            #[cfg(target_os = "android")]
            _api.register_android_plugin("com.mktr.termismus.biometric", "BiometricVaultPlugin")?;
            Ok(())
        })
        .build()
}
