// Platform data locations. Desktop uses %APPDATA% / $HOME; Android has no
// such variables, so the app-private data dir is injected once at startup.
use std::path::PathBuf;
use std::sync::OnceLock;

static DATA_ROOT: OnceLock<PathBuf> = OnceLock::new();

/// Called from `setup` on mobile with the app-private data directory.
#[cfg_attr(not(any(target_os = "android", target_os = "ios")), allow(dead_code))]
pub fn set_data_root(p: PathBuf) {
    let _ = DATA_ROOT.set(p);
}

pub fn data_root() -> Option<PathBuf> {
    DATA_ROOT.get().cloned()
}

/// "Home" used for ~ expansion and the default local browse dir.
pub fn home_dir() -> Option<String> {
    if let Some(r) = data_root() {
        return Some(r.to_string_lossy().to_string());
    }
    std::env::var("USERPROFILE")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOME").ok().filter(|s| !s.is_empty()))
}
