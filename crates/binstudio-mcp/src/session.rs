//! Studio session metadata management under `~/.binstudio/sessions/<pid>.json`.

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::security;

/// Session descriptor written by `binstudio-app` or `binstudio mcp --http`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionInfo {
    pub pid: u32,
    pub binary_path: String,
    pub binary_sha256: String,
    pub mcp_url: String,
    pub bearer_token: String,
    #[serde(default)]
    pub started_at_unix_ms: u64,
}

/// Resolves the session directory (`$BINSTUDIO_SESSIONS_DIR` or `$HOME/.binstudio/sessions`).
pub fn default_sessions_dir() -> Result<PathBuf, String> {
    if let Ok(override_dir) = std::env::var("BINSTUDIO_SESSIONS_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| "cannot resolve HOME directory for binstudio sessions".to_string())?;
    Ok(PathBuf::from(home).join(".binstudio").join("sessions"))
}

/// Atomically writes `<sessions_dir>/<pid>.json` with `0600` permissions on Unix.
pub fn write_session_file(sessions_dir: &Path, info: &SessionInfo) -> Result<PathBuf, String> {
    security::validate_loopback_mcp_url(&info.mcp_url)?;
    if info.bearer_token.trim().is_empty() {
        return Err("session bearer_token cannot be empty".to_string());
    }

    std::fs::create_dir_all(sessions_dir).map_err(|e| {
        format!(
            "failed to create sessions directory `{}`: {e}",
            sessions_dir.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(sessions_dir, std::fs::Permissions::from_mode(0o700));
    }

    let final_path = sessions_dir.join(format!("{}.json", info.pid));
    let tmp_path = sessions_dir.join(format!(".{}.json.tmp", info.pid));

    let payload = serde_json::to_vec_pretty(info)
        .map_err(|e| format!("failed to serialize session JSON: {e}"))?;

    {
        let mut file = create_private_file(&tmp_path)?;
        file.write_all(&payload)
            .map_err(|e| format!("failed to write `{}`: {e}", tmp_path.display()))?;
        file.write_all(b"\n")
            .map_err(|e| format!("failed to write newline to `{}`: {e}", tmp_path.display()))?;
        file.sync_data()
            .map_err(|e| format!("failed to sync `{}`: {e}", tmp_path.display()))?;
    }

    std::fs::rename(&tmp_path, &final_path).map_err(|e| {
        format!(
            "failed to publish session file `{}`: {e}",
            final_path.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&final_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to chmod 0600 `{}`: {e}", final_path.display()))?;
    }

    Ok(final_path)
}

fn create_private_file(path: &Path) -> Result<File, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("failed to open `{}`: {e}", path.display()))
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .map_err(|e| format!("failed to open `{}`: {e}", path.display()))
    }
}

/// Removes `<sessions_dir>/<pid>.json`, ignoring missing files.
pub fn remove_session_file(sessions_dir: &Path, pid: u32) -> Result<(), String> {
    let path = sessions_dir.join(format!("{pid}.json"));
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("failed to remove `{}`: {e}", path.display())),
    }
}

/// Reads and validates `<sessions_dir>/<pid>.json` (strictly rejecting non-loopback URLs).
pub fn read_session_by_pid(sessions_dir: &Path, pid: u32) -> Result<SessionInfo, String> {
    let path = sessions_dir.join(format!("{pid}.json"));
    read_and_validate_session_file(&path, Some(pid))
}

fn read_and_validate_session_file(
    path: &Path,
    expected_pid: Option<u32>,
) -> Result<SessionInfo, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read session file `{}`: {e}", path.display()))?;
    let info: SessionInfo = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid session JSON in `{}`: {e}", path.display()))?;
    if let Some(pid) = expected_pid
        && info.pid != pid
    {
        return Err(format!(
            "session file `{}` pid mismatch (expected {pid}, found {})",
            path.display(),
            info.pid
        ));
    }
    security::validate_loopback_mcp_url(&info.mcp_url)?;
    if info.bearer_token.trim().is_empty() {
        return Err(format!(
            "session file `{}` has an empty bearer_token",
            path.display()
        ));
    }
    Ok(info)
}

/// Lists valid loopback sessions in `sessions_dir`, sorted newest-first.
pub fn list_sessions(sessions_dir: &Path) -> Result<Vec<SessionInfo>, String> {
    if !sessions_dir.exists() {
        return Ok(Vec::new());
    }
    let entries = std::fs::read_dir(sessions_dir).map_err(|e| {
        format!(
            "failed to read sessions directory `{}`: {e}",
            sessions_dir.display()
        )
    })?;

    let mut found: Vec<(u64, u128, u32, SessionInfo)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let mtime_ms = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis())
            .unwrap_or(0);
        if let Ok(info) = read_and_validate_session_file(&path, None) {
            found.push((info.started_at_unix_ms, mtime_ms, info.pid, info));
        }
    }

    found.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
    });
    Ok(found.into_iter().map(|(_, _, _, info)| info).collect())
}

/// Finds the newest valid session whose loopback TCP endpoint accepts connections,
/// automatically skipping stale session files left behind by terminated processes.
pub async fn find_latest_reachable_session(sessions_dir: &Path) -> Result<SessionInfo, String> {
    let sessions = list_sessions(sessions_dir)?;
    if sessions.is_empty() {
        return Err(format!(
            "no active binstudio sessions found in `{}`",
            sessions_dir.display()
        ));
    }
    for info in sessions {
        let Ok((addr, _, _)) = security::validate_loopback_mcp_url(&info.mcp_url) else {
            continue;
        };
        if let Ok(Ok(_stream)) = timeout(Duration::from_millis(250), TcpStream::connect(addr)).await
        {
            return Ok(info);
        }
    }
    Err(format!(
        "found session files in `{}`, but none are accepting loopback TCP connections",
        sessions_dir.display()
    ))
}

/// Returns current UNIX epoch milliseconds as `u64`.
pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
