// Mobile stand-in for pty.rs: Android/iOS have no usable local shell, so the
// commands exist (the frontend invokes them) but report "unsupported".
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub struct LocalSession;
pub type LocalSessions = Arc<Mutex<HashMap<String, LocalSession>>>;

pub fn new_sessions() -> LocalSessions {
    Arc::new(Mutex::new(HashMap::new()))
}

#[derive(serde::Serialize, Clone)]
pub struct ShellProfile {
    pub id: String,
    pub name: String,
    pub path: String,
    pub args: Vec<String>,
}

const MSG: &str = "local terminal is not available on mobile";

#[tauri::command]
pub fn pty_list_shells() -> Vec<ShellProfile> {
    Vec::new()
}

#[tauri::command]
pub fn pty_open_local(
    _session_id: String,
    _rows: u16,
    _cols: u16,
    _shell: Option<String>,
    _args: Option<Vec<String>>,
    _name: Option<String>,
) -> Result<String, String> {
    Err(MSG.into())
}

#[tauri::command]
pub fn pty_input_local(_session_id: String, _data: String) -> Result<(), String> {
    Err(MSG.into())
}

#[tauri::command]
pub fn pty_resize_local(_session_id: String, _rows: u16, _cols: u16) -> Result<(), String> {
    Err(MSG.into())
}

#[tauri::command]
pub fn pty_close_local(_session_id: String) -> Result<(), String> {
    Ok(())
}
