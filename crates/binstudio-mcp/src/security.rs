//! Security primitives for `binstudio-mcp`: 256-bit Bearer authentication,
//! constant-time comparison, symlink-safe `--workspace-root` canonical path
//! validation, and loopback-only URL validation.

use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

static TOKEN_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Generates a 256-bit (64 lowercase hex characters) random Bearer token.
pub fn generate_bearer_token() -> String {
    let mut bytes = [0u8; 32];
    if !fill_os_random(&mut bytes) {
        fill_fallback_random(&mut bytes);
    }
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(unix)]
fn fill_os_random(buf: &mut [u8; 32]) -> bool {
    use std::io::Read as _;
    let Ok(mut file) = std::fs::File::open("/dev/urandom") else {
        return false;
    };
    file.read_exact(buf).is_ok()
}

#[cfg(not(unix))]
fn fill_os_random(_buf: &mut [u8; 32]) -> bool {
    false
}

fn fill_fallback_random(buf: &mut [u8; 32]) {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    for chunk in buf.chunks_exact_mut(8) {
        let seq = TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let state = RandomState::new();
        let mut h = state.build_hasher();
        h.write_u64(seq);
        h.write_u64(nanos);
        h.write_u32(pid);
        let word = h.finish().to_le_bytes();
        chunk.copy_from_slice(&word);
    }
}

/// Constant-time byte slice equality check used for Bearer token verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Axum middleware enforcing `Authorization: Bearer <token>` on `/mcp`.
pub async fn bearer_auth_middleware(
    req: Request<Body>,
    next: Next,
    expected_token: Arc<str>,
) -> Response {
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| {
            if raw.len() >= 7 && raw[..7].eq_ignore_ascii_case("bearer ") {
                Some(raw[7..].trim())
            } else {
                None
            }
        });

    let authorized = !expected_token.is_empty()
        && matches!(
            provided,
            Some(tok) if !tok.is_empty() && constant_time_eq(tok.as_bytes(), expected_token.as_bytes())
        );

    if !authorized {
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            "Unauthorized: missing or invalid Bearer token",
        )
            .into_response();
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"binstudio-mcp\""),
        );
        return resp;
    }

    next.run(req).await
}

/// Canonicalizes an existing file path and enforces optional `--workspace-root` containment,
/// preventing symlink escapes and `..` traversal.
pub fn validate_read_path(
    raw_path: &str,
    workspace_root: Option<&Path>,
) -> Result<PathBuf, String> {
    if raw_path.trim().is_empty() || raw_path.contains('\0') {
        return Err("path cannot be empty or contain NUL bytes".to_string());
    }

    let canonical_root =
        match workspace_root {
            Some(root) => Some(std::fs::canonicalize(root).map_err(|e| {
                format!("failed to resolve workspace_root `{}`: {e}", root.display())
            })?),
            None => None,
        };

    let raw = Path::new(raw_path);
    let candidate = if raw.is_relative() {
        match canonical_root {
            Some(ref root) => root.join(raw),
            None => std::env::current_dir()
                .map_err(|e| format!("failed to resolve current directory: {e}"))?
                .join(raw),
        }
    } else {
        raw.to_path_buf()
    };

    let canonical_target = std::fs::canonicalize(&candidate)
        .map_err(|e| format!("failed to resolve path `{}`: {e}", candidate.display()))?;

    if let Some(ref root) = canonical_root
        && !canonical_target.starts_with(root)
    {
        return Err(format!(
            "path `{}` escapes configured workspace_root `{}`",
            canonical_target.display(),
            root.display()
        ));
    }

    Ok(canonical_target)
}

/// Validates a target write path (which may not exist yet) against symlinks, dangling symlinks,
/// `..` traversal, and optional `--workspace-root` containment.
pub fn validate_write_path(
    raw_path: &str,
    workspace_root: Option<&Path>,
) -> Result<PathBuf, String> {
    if raw_path.trim().is_empty() || raw_path.contains('\0') {
        return Err("path cannot be empty or contain NUL bytes".to_string());
    }

    let canonical_root =
        match workspace_root {
            Some(root) => Some(std::fs::canonicalize(root).map_err(|e| {
                format!("failed to resolve workspace_root `{}`: {e}", root.display())
            })?),
            None => None,
        };

    let raw = Path::new(raw_path);
    let candidate = if raw.is_relative() {
        match canonical_root {
            Some(ref root) => root.join(raw),
            None => std::env::current_dir()
                .map_err(|e| format!("failed to resolve current directory: {e}"))?
                .join(raw),
        }
    } else {
        raw.to_path_buf()
    };

    let mut current = PathBuf::new();
    let mut missing_tail = false;

    for comp in candidate.components() {
        match comp {
            Component::Prefix(p) => current.push(p.as_os_str()),
            Component::RootDir => current.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !missing_tail && current.exists() {
                    current = std::fs::canonicalize(&current).map_err(|e| {
                        format!("failed to resolve path `{}`: {e}", current.display())
                    })?;
                }
                if !current.pop() {
                    return Err(format!(
                        "path `{}` traverses above filesystem root",
                        candidate.display()
                    ));
                }
                if missing_tail && current.exists() {
                    current = std::fs::canonicalize(&current).map_err(|e| {
                        format!("failed to resolve path `{}`: {e}", current.display())
                    })?;
                    missing_tail = false;
                }
            }
            Component::Normal(seg) => {
                current.push(seg);
                if !missing_tail {
                    match std::fs::symlink_metadata(&current) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                current = std::fs::canonicalize(&current).map_err(|e| {
                                    format!(
                                        "dangling or unresolvable symlink `{}` is not permitted: {e}",
                                        current.display()
                                    )
                                })?;
                            } else {
                                current = std::fs::canonicalize(&current).map_err(|e| {
                                    format!("failed to resolve path `{}`: {e}", current.display())
                                })?;
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            missing_tail = true;
                        }
                        Err(err) => {
                            return Err(format!(
                                "failed to inspect path `{}`: {err}",
                                current.display()
                            ));
                        }
                    }
                }
            }
        }
    }

    if let Some(ref root) = canonical_root
        && !current.starts_with(root)
    {
        return Err(format!(
            "path `{}` escapes configured workspace_root `{}`",
            current.display(),
            root.display()
        ));
    }

    Ok(current)
}

/// Validates that an MCP endpoint URL targets strictly HTTP on `127.0.0.1:<port>` or
/// `localhost:<port>`, returning `(SocketAddr, host_header, request_path)`.
pub fn validate_loopback_mcp_url(url: &str) -> Result<(SocketAddr, String, String), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(format!("invalid MCP URL `{url}`"));
    }
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| format!("MCP URL `{url}` must use http:// loopback transport"))?;

    let (authority, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/mcp"),
    };

    if authority.contains('@') || authority.contains('?') || authority.contains('#') {
        return Err(format!(
            "MCP URL `{url}` contains forbidden authority characters"
        ));
    }
    if path_raw.contains('#') {
        return Err(format!("MCP URL `{url}` must not contain URL fragments"));
    }

    let (host, port_str) = authority
        .rsplit_once(':')
        .ok_or_else(|| format!("MCP URL `{url}` must specify an explicit port"))?;

    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port `{port_str}` in MCP URL `{url}`"))?;
    if port == 0 {
        return Err(format!("port 0 is invalid in MCP URL `{url}`"));
    }

    let host_lc = host.to_ascii_lowercase();
    if host_lc != "127.0.0.1" && host_lc != "localhost" {
        return Err(format!(
            "non-loopback MCP host `{host}` rejected; only 127.0.0.1 or localhost is allowed"
        ));
    }

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port);
    let host_header = format!("{host_lc}:{port}");
    let path = if path_raw.is_empty() {
        "/".to_string()
    } else {
        path_raw.to_string()
    };
    Ok((addr, host_header, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_token_is_256_bits_hex_and_unique() {
        let t1 = generate_bearer_token();
        let t2 = generate_bearer_token();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert!(t1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(t1, t2);
        assert!(constant_time_eq(t1.as_bytes(), t1.as_bytes()));
        assert!(!constant_time_eq(t1.as_bytes(), t2.as_bytes()));
    }

    #[test]
    fn workspace_root_blocks_symlink_and_traversal_escapes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let inside_file = root.join("sample.bin");
        let outside_file = outside.join("secret.bin");
        std::fs::write(&inside_file, b"ok").unwrap();
        std::fs::write(&outside_file, b"secret").unwrap();

        assert!(validate_read_path(inside_file.to_str().unwrap(), Some(&root)).is_ok());
        assert!(validate_read_path("sample.bin", Some(&root)).is_ok());
        assert!(validate_read_path("../outside/secret.bin", Some(&root)).is_err());

        #[cfg(unix)]
        {
            let link_file = root.join("escape_file");
            std::os::unix::fs::symlink(&outside_file, &link_file).unwrap();
            assert!(validate_read_path(link_file.to_str().unwrap(), Some(&root)).is_err());

            let link_dir = root.join("escape_dir");
            std::os::unix::fs::symlink(&outside, &link_dir).unwrap();
            let nested_new = link_dir.join("new_sub/out.c");
            assert!(validate_write_path(nested_new.to_str().unwrap(), Some(&root)).is_err());

            let dangling = root.join("dangling_link");
            std::os::unix::fs::symlink(outside.join("missing.bst"), &dangling).unwrap();
            assert!(validate_write_path(dangling.to_str().unwrap(), Some(&root)).is_err());
        }

        let valid_out = root.join("exports/c_proj");
        assert!(validate_write_path(valid_out.to_str().unwrap(), Some(&root)).is_ok());
    }

    #[test]
    fn loopback_url_validator_accepts_loopback_and_rejects_remote_or_https() {
        let (addr, host, path) = validate_loopback_mcp_url("http://127.0.0.1:43210/mcp").unwrap();
        assert_eq!(addr.port(), 43210);
        assert_eq!(host, "127.0.0.1:43210");
        assert_eq!(path, "/mcp");

        let (addr2, host2, _) = validate_loopback_mcp_url("http://localhost:9001/mcp").unwrap();
        assert_eq!(addr2, SocketAddr::from(([127, 0, 0, 1], 9001)));
        assert_eq!(host2, "localhost:9001");

        assert!(validate_loopback_mcp_url("https://127.0.0.1:9001/mcp").is_err());
        assert!(validate_loopback_mcp_url("http://evil.example:9001/mcp").is_err());
        assert!(validate_loopback_mcp_url("http://127.0.0.1@evil.example:9001/mcp").is_err());
        assert!(validate_loopback_mcp_url("http://127.0.0.1/mcp").is_err());
    }
}
