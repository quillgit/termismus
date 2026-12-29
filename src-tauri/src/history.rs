//! Shell history used for command suggestions. Read-only, never written to disk.
use std::collections::VecDeque;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

use russh::ChannelMsg;

const MAX_ENTRIES: usize = 2000;
const MAX_BYTES: usize = 1024 * 1024;
const MARKER: &str = "@@TERMISMUS ";

/// Runs in its own exec channel, so it never shows up in the user's terminal.
/// `sh -c` because the login shell may be fish.
const REMOTE_CMD: &str = r#"sh -c 'for f in "$HOME/.local/share/fish/fish_history" "$HOME/.zsh_history" "$HOME/.bash_history"; do if [ -r "$f" ]; then echo "@@TERMISMUS $f"; tail -n 2000 "$f"; echo; fi; done'"#;

/// A suggestion is typed into a live shell, so an entry with a control
/// character (a newline would run it) must never get through.
fn is_safe(cmd: &str) -> bool {
    let n = cmd.chars().count();
    (2..=500).contains(&n) && !cmd.chars().any(|c| c.is_control() || c == '\u{fffd}')
}

/// Oldest first. `path` decides the file format.
fn parse(path: &str, text: &str) -> Vec<String> {
    let fish = path.ends_with("fish_history");
    let zsh = path.ends_with(".zsh_history");
    let powershell = path.ends_with("ConsoleHost_history.txt");
    // zsh ends a continued line with '\', PSReadLine with '`'
    let cont = if zsh { Some('\\') } else if powershell { Some('`') } else { None };
    let mut out: VecDeque<String> = VecDeque::new();
    let mut in_multiline = false;
    for raw in text.lines() {
        let line = raw.trim_end();
        let continues = cont.is_some_and(|c| line.ends_with(c));
        if in_multiline || continues {
            in_multiline = continues;
            continue; // multi-line commands cannot be suggested on one line
        }
        let cmd = if fish {
            match line.strip_prefix("- cmd: ") {
                // fish escapes newlines and backslashes; skip those entries
                Some(c) if !c.contains('\\') => c,
                _ => continue,
            }
        } else if zsh && line.starts_with(": ") {
            // extended format, ": 1700000000:0;command"
            line.split_once(';').map_or(line, |(_, c)| c)
        } else if line.len() > 1 && line.starts_with('#') && line[1..].bytes().all(|b| b.is_ascii_digit()) {
            continue; // bash HISTTIMEFORMAT timestamp
        } else {
            line
        };
        let cmd = cmd.trim();
        if is_safe(cmd) {
            if out.len() == MAX_ENTRIES {
                out.pop_front();
            }
            out.push_back(cmd.to_string());
        }
    }
    out.into()
}

fn parse_remote(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in text.split(MARKER).skip(1) {
        if let Some((path, body)) = part.split_once('\n') {
            out.extend(parse(path.trim(), body));
        }
    }
    out
}

fn read_tail(path: &Path) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let start = len.saturating_sub(MAX_BYTES as u64);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    f.take(MAX_BYTES as u64).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    // the first line is probably cut in half
    Some(if start > 0 { text.split_once('\n').map(|(_, r)| r.to_string()).unwrap_or_default() } else { text })
}

fn local_history_file(shell: &str) -> Option<PathBuf> {
    let name = Path::new(shell).file_stem()?.to_string_lossy().to_lowercase();
    let home = PathBuf::from(crate::paths::home_dir()?);
    match name.as_str() {
        "pwsh" | "powershell" => Some(
            PathBuf::from(std::env::var("APPDATA").ok()?)
                .join(r"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"),
        ),
        "bash" => Some(home.join(".bash_history")),
        "zsh" => Some(home.join(".zsh_history")),
        "fish" => Some(home.join(".local/share/fish/fish_history")),
        _ => None, // cmd.exe and wsl.exe have no history file we can read
    }
}

#[tauri::command]
pub async fn local_history(shell: String) -> Vec<String> {
    let Some(path) = local_history_file(&shell) else { return Vec::new() };
    let name = path.to_string_lossy().to_string();
    read_tail(&path).map(|t| parse(&name, &t)).unwrap_or_default()
}

#[tauri::command]
pub async fn ssh_history(
    state: tauri::State<'_, crate::AppState>,
    session_id: String,
) -> Result<Vec<String>, String> {
    let conn = {
        let sessions = state.ssh_sessions.lock().await;
        sessions.get(&session_id).ok_or("session not found")?.conn.clone()
    };
    let fetch = async {
        let mut ch = conn.handle.channel_open_session().await.map_err(|e| e.to_string())?;
        ch.exec(true, REMOTE_CMD).await.map_err(|e| e.to_string())?;
        let mut buf: Vec<u8> = Vec::new();
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    buf.extend_from_slice(data.as_ref());
                    if buf.len() > MAX_BYTES {
                        break;
                    }
                }
                ChannelMsg::Failure | ChannelMsg::Close => break,
                _ => {}
            }
        }
        let _ = ch.close().await;
        Ok::<_, String>(parse_remote(&String::from_utf8_lossy(&buf)))
    };
    // devices without a Unix shell just get suggestions from this session
    tokio::time::timeout(Duration::from_secs(10), fetch)
        .await
        .map_err(|_| "history timed out".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bash_skips_timestamps_and_control_characters() {
        let t = "#1700000000\nls -la\n#not a timestamp\necho a\x1b[2J\nx\ngit status  \n";
        assert_eq!(parse("/root/.bash_history", t), ["ls -la", "#not a timestamp", "git status"]);
    }

    #[test]
    fn zsh_extended_and_multiline() {
        let t = ": 1700000000:0;docker ps; ls\nplain cmd\n: 1:0;for i in 1\\\ndo x\\\ndone\nafter\n";
        assert_eq!(parse("/h/.zsh_history", t), ["docker ps; ls", "plain cmd", "after"]);
    }

    #[test]
    fn fish_format() {
        let t = "- cmd: systemctl status nginx\n  when: 1700000000\n  paths:\n    - /etc\n- cmd: echo a\\nb\n";
        assert_eq!(parse("/h/fish_history", t), ["systemctl status nginx"]);
    }

    #[test]
    fn powershell_multiline() {
        let t = "Get-Process\nforeach ($a in 1) {`\n  $a`\n}\ncd C:\\\n";
        assert_eq!(parse(r"C:\x\ConsoleHost_history.txt", t), ["Get-Process", "cd C:\\"]);
    }

    #[test]
    fn remote_output_with_several_files_and_noise() {
        let t = "banner\n@@TERMISMUS /h/.zsh_history\n: 1:0;one two\n\n@@TERMISMUS /h/.bash_history\nthree\n\n";
        assert_eq!(parse_remote(t), ["one two", "three"]);
        assert!(parse_remote("bad command name sh (line 1 column 1)").is_empty());
    }

    #[test]
    fn keeps_only_the_newest_entries() {
        let t: String = (0..MAX_ENTRIES + 5).map(|i| format!("cmd{i}\n")).collect();
        let v = parse("/h/.bash_history", &t);
        assert_eq!((v.len(), v[0].as_str()), (MAX_ENTRIES, "cmd5"));
    }
}
