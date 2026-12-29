//! SSH port forwarding: local (-L) and dynamic SOCKS5 (-D). Each running
//! tunnel owns its own SSH connection and a localhost listener.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tauri::Emitter;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::{JoinHandle, JoinSet};

use crate::models::{Host, Tunnel, TunnelEvent};
use crate::ssh::{connect_and_auth, SshConn};

pub struct RunningTunnel {
    task: JoinHandle<()>,
}

pub type Tunnels = Arc<Mutex<HashMap<String, RunningTunnel>>>;

pub fn new_tunnels() -> Tunnels {
    Arc::new(Mutex::new(HashMap::new()))
}

fn tunnel_key(host_id: &str, tunnel_id: &str) -> String {
    format!("{host_id}:{tunnel_id}")
}

/// SOCKS5 (no auth, CONNECT only). Returns the requested destination.
async fn socks5_handshake(s: &mut TcpStream) -> Result<(String, u16), String> {
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    if hdr[0] != 5 {
        return Err("not SOCKS5".into());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    s.read_exact(&mut methods).await.map_err(|e| e.to_string())?;
    if !methods.contains(&0) {
        let _ = s.write_all(&[5, 0xff]).await;
        return Err("no acceptable auth method".into());
    }
    s.write_all(&[5, 0]).await.map_err(|e| e.to_string())?;

    let mut req = [0u8; 4];
    s.read_exact(&mut req).await.map_err(|e| e.to_string())?;
    if req[0] != 5 || req[1] != 1 {
        let _ = s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Err("only CONNECT supported".into());
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await.map_err(|e| e.to_string())?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            let mut n = vec![0u8; l[0] as usize];
            s.read_exact(&mut n).await.map_err(|e| e.to_string())?;
            String::from_utf8_lossy(&n).into_owned()
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await.map_err(|e| e.to_string())?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => {
            let _ = s.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err("unsupported address type".into());
        }
    };
    let mut p = [0u8; 2];
    s.read_exact(&mut p).await.map_err(|e| e.to_string())?;
    Ok((host, u16::from_be_bytes(p)))
}

async fn handle_client(
    conn: Arc<SshConn>,
    mut sock: TcpStream,
    peer_port: u16,
    fixed: Option<(String, u16)>,
) {
    let socks = fixed.is_none();
    let (host, port) = match fixed {
        Some(d) => d,
        None => match tokio::time::timeout(Duration::from_secs(10), socks5_handshake(&mut sock)).await {
            Ok(Ok(d)) => d,
            _ => return,
        },
    };
    let chan = conn
        .handle
        .channel_open_direct_tcpip(host, port as u32, "127.0.0.1", peer_port as u32)
        .await;
    let chan = match chan {
        Ok(c) => c,
        Err(_) => {
            if socks {
                let _ = sock.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            }
            return;
        }
    };
    if socks && sock.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.is_err() {
        return;
    }
    let mut stream = chan.into_stream();
    let _ = tokio::io::copy_bidirectional(&mut sock, &mut stream).await;
}

fn parse_port(s: &str, what: &str) -> Result<u16, String> {
    match s.trim().parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(format!("{what} port invalid")),
    }
}

#[tauri::command]
pub async fn tunnel_start(
    app: tauri::AppHandle,
    state: tauri::State<'_, crate::AppState>,
    host: Host,
    tunnel: Tunnel,
) -> Result<(), String> {
    let key = tunnel_key(&host.id, &tunnel.id);
    if state.tunnels.lock().await.contains_key(&key) {
        return Ok(());
    }
    let bind = parse_port(&tunnel.bind_port, "local")?;
    let fixed = if tunnel.kind == "dynamic" {
        None
    } else {
        let dh = tunnel.dest_host.trim();
        if dh.is_empty() {
            return Err("destination host is empty".into());
        }
        Some((dh.to_string(), parse_port(&tunnel.dest_port, "destination")?))
    };

    let listener = TcpListener::bind(("127.0.0.1", bind))
        .await
        .map_err(|e| format!("cannot listen on 127.0.0.1:{bind}: {e}"))?;
    let conn = Arc::new(connect_and_auth(&host).await?);

    let tunnels = state.tunnels.clone();
    let task_key = key.clone();
    let task = tokio::spawn(async move {
        let mut set: JoinSet<()> = JoinSet::new();
        let mut tick = tokio::time::interval(Duration::from_secs(3));
        let err: Option<String> = loop {
            tokio::select! {
                acc = listener.accept() => match acc {
                    Ok((sock, peer)) => {
                        set.spawn(handle_client(conn.clone(), sock, peer.port(), fixed.clone()));
                    }
                    Err(e) => break Some(format!("listener error: {e}")),
                },
                _ = tick.tick() => {
                    if conn.handle.is_closed() {
                        break Some("SSH connection lost".to_string());
                    }
                    while set.try_join_next().is_some() {}
                }
            }
        };
        drop(set); // aborts in-flight forwards
        drop(listener);
        tunnels.lock().await.remove(&task_key);
        let _ = app.emit(
            "tunnel-state",
            TunnelEvent { key: task_key, running: false, error: err },
        );
    });

    state.tunnels.lock().await.insert(key.clone(), RunningTunnel { task });
    Ok(())
}

#[tauri::command]
pub async fn tunnel_stop(
    app: tauri::AppHandle,
    state: tauri::State<'_, crate::AppState>,
    host_id: String,
    tunnel_id: String,
) -> Result<(), String> {
    let key = tunnel_key(&host_id, &tunnel_id);
    if let Some(t) = state.tunnels.lock().await.remove(&key) {
        t.task.abort();
        let _ = app.emit("tunnel-state", TunnelEvent { key, running: false, error: None });
    }
    Ok(())
}

#[tauri::command]
pub async fn tunnel_list(state: tauri::State<'_, crate::AppState>) -> Result<Vec<String>, String> {
    Ok(state.tunnels.lock().await.keys().cloned().collect())
}
