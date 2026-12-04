//! Embedded live `binstudio-mcp` Streamable HTTP session management and
//! `~/.binstudio/sessions/<pid>.json` (`0600`) discovery lifecycle.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use binstudio_db::BinDb;
use binstudio_mcp::{McpServerError, StreamableHttpHandle, start_streamable_http_server};
use serde_json::json;

/// Metadata written to `~/.binstudio/sessions/<pid>.json` for external AI clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    pub pid: u32,
    pub binary_path: String,
    pub binary_sha256: String,
    pub mcp_url: String,
    pub bearer_token: String,
}

impl SessionInfo {
    /// Serializes session discovery metadata as pretty JSON.
    pub fn to_json_string(&self) -> String {
        let val = json!({
            "pid": self.pid,
            "binary_path": self.binary_path,
            "binary_sha256": self.binary_sha256,
            "mcp_url": self.mcp_url,
            "bearer_token": self.bearer_token,
        });
        serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string())
    }
}

/// Errors emitted while starting or recording an [`EmbeddedMcpSession`].
#[derive(Debug)]
pub enum SessionError {
    Mcp(McpServerError),
    Io(io::Error),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mcp(e) => write!(f, "MCP server error: {e}"),
            Self::Io(e) => write!(f, "session file I/O error: {e}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<McpServerError> for SessionError {
    fn from(value: McpServerError) -> Self {
        Self::Mcp(value)
    }
}

impl From<io::Error> for SessionError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Returns the default session discovery directory (`~/.binstudio/sessions`).
pub fn default_sessions_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(".binstudio").join("sessions")
}

/// Generates a random 256-bit (64-hex-character) Bearer token.
pub fn generate_bearer_token() -> String {
    let mut bytes = [0u8; 32];
    if let Ok(mut f) = File::open("/dev/urandom")
        && f.read_exact(&mut bytes).is_ok()
    {
        return encode_hex(&bytes);
    }

    // Fallback entropy mixer for platforms without `/dev/urandom`.
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for (i, chunk) in bytes.chunks_exact_mut(8).enumerate() {
        let mut h = RandomState::new().build_hasher();
        h.write_u128(nanos ^ ((i as u128).wrapping_mul(0x9e37_79b9_7f4a_7c15)));
        h.write_u32(std::process::id());
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    encode_hex(&bytes)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Writes `<sessions_dir>/<pid>.json` with `0600` file permissions on Unix.
pub fn write_session_file(sessions_dir: &Path, info: &SessionInfo) -> io::Result<PathBuf> {
    fs::create_dir_all(sessions_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(sessions_dir, fs::Permissions::from_mode(0o700))?;
    }

    let path = sessions_dir.join(format!("{}.json", info.pid));
    let body = info.to_json_string();

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(body.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(path)
}

/// Live embedded `binstudio-mcp` Streamable HTTP session + discovery file guard.
///
/// Removes `~/.binstudio/sessions/<pid>.json` and cancels the background HTTP listener
/// cleanly on [`Self::shutdown`] or [`Drop`].
pub struct EmbeddedMcpSession {
    info: SessionInfo,
    session_file: PathBuf,
    handle: Option<StreamableHttpHandle>,
}

impl EmbeddedMcpSession {
    /// Starts `binstudio-mcp` Streamable HTTP on `127.0.0.1:0`, writes `<pid>.json`
    /// (`0600` on Unix), and returns the managed session handle.
    pub async fn start(
        db: Arc<BinDb>,
        binary_path: impl AsRef<Path>,
        sessions_dir: Option<PathBuf>,
    ) -> Result<Self, SessionError> {
        let token = generate_bearer_token();
        let handle = start_streamable_http_server(db.clone(), &token).await?;
        let canonical_bin = fs::canonicalize(binary_path.as_ref())
            .unwrap_or_else(|_| binary_path.as_ref().to_path_buf());
        let info = SessionInfo {
            pid: std::process::id(),
            binary_path: canonical_bin.to_string_lossy().into_owned(),
            binary_sha256: db.base.sha256_hex(),
            mcp_url: handle.endpoint_url.clone(),
            bearer_token: token,
        };
        let dir = sessions_dir.unwrap_or_else(default_sessions_dir);
        let session_file = match write_session_file(&dir, &info) {
            Ok(p) => p,
            Err(err) => {
                let _ = handle.shutdown().await;
                return Err(SessionError::Io(err));
            }
        };

        Ok(Self {
            info,
            session_file,
            handle: Some(handle),
        })
    }

    /// Returns the recorded session discovery metadata.
    pub fn info(&self) -> &SessionInfo {
        &self.info
    }

    /// Loopback socket address bound by the embedded HTTP server.
    pub fn addr(&self) -> Option<SocketAddr> {
        self.handle.as_ref().map(|h| h.addr)
    }

    /// Full Streamable HTTP endpoint URL (`http://127.0.0.1:<port>/mcp`).
    pub fn endpoint_url(&self) -> &str {
        &self.info.mcp_url
    }

    /// Random 256-bit Bearer token required in `Authorization: Bearer ...`.
    pub fn bearer_token(&self) -> &str {
        &self.info.bearer_token
    }

    /// Path to the written `<pid>.json` discovery file.
    pub fn session_file_path(&self) -> &Path {
        &self.session_file
    }

    /// Removes the `<pid>.json` discovery file and shuts down the HTTP listener gracefully.
    pub async fn shutdown(mut self) -> Result<(), McpServerError> {
        self.remove_session_file();
        if let Some(handle) = self.handle.take() {
            handle.shutdown().await?;
        }
        Ok(())
    }

    fn remove_session_file(&self) {
        let _ = fs::remove_file(&self.session_file);
    }
}

impl Drop for EmbeddedMcpSession {
    fn drop(&mut self) {
        self.remove_session_file();
        self.handle.take();
    }
}
