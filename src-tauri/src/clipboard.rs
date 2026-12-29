// Native clipboard access for the terminals. Going through the OS directly
// avoids WebView2's clipboard-permission prompts on navigator.clipboard.

#[cfg(any(target_os = "android", target_os = "ios"))]
#[tauri::command]
pub fn clipboard_read() -> Result<String, String> {
    // frontend falls back to navigator.clipboard on error
    Err("native clipboard unavailable on mobile".into())
}

#[cfg(any(target_os = "android", target_os = "ios"))]
#[tauri::command]
pub fn clipboard_write(_text: String) -> Result<(), String> {
    Err("native clipboard unavailable on mobile".into())
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tauri::command]
pub fn clipboard_read() -> Result<String, String> {
    arboard::Clipboard::new()
        .and_then(|mut c| c.get_text())
        .map_err(|e| e.to_string())
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tauri::command]
pub fn clipboard_write(text: String) -> Result<(), String> {
    arboard::Clipboard::new()
        .and_then(|mut c| c.set_text(text))
        .map_err(|e| e.to_string())
}
