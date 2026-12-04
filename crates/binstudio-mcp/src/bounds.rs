//! Response payload byte limits, pagination defaults, and cursor parsing helpers.

use binstudio_db::parse_rva;
use rmcp::ErrorData as McpError;
use serde::Serialize;
use serde_json::json;

/// Hard serialized JSON response byte cap (32 KiB) for every MCP tool call.
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024;

pub const LIST_FUNCTIONS_DEFAULT: usize = 50;
pub const LIST_FUNCTIONS_MAX: usize = 200;

pub const SEARCH_STRINGS_DEFAULT: usize = 50;
pub const SEARCH_STRINGS_MAX: usize = 200;

pub const GET_XREFS_DEFAULT: usize = 50;
pub const GET_XREFS_MAX: usize = 200;

pub const GET_DISASM_DEFAULT: usize = 120;
pub const GET_DISASM_MAX: usize = 400;

pub const DECOMPILE_LINES_DEFAULT: usize = 200;
pub const DECOMPILE_LINES_MAX: usize = 600;

pub const CALLGRAPH_DEPTH_DEFAULT: usize = 2;
pub const CALLGRAPH_DEPTH_MAX: usize = 4;

pub const CALLGRAPH_NODES_DEFAULT: usize = 100;
pub const CALLGRAPH_NODES_MAX: usize = 250;

pub const EXPORT_C_DEFAULT: usize = 200;
pub const EXPORT_C_MAX: usize = 2000;

/// Serializes the largest prefix of `items` whose JSON representation fits within
/// [`MAX_RESPONSE_BYTES`], using binary search when trimming is required.
pub fn serialize_bounded_items<T, O, F>(
    items: &[T],
    total_count: Option<usize>,
    mut make_out: F,
) -> Result<String, McpError>
where
    O: Serialize,
    F: FnMut(&[T], bool) -> O,
{
    let full = serde_json::to_string(&make_out(items, false))
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
    if full.len() <= MAX_RESPONSE_BYTES {
        return Ok(full);
    }
    if items.is_empty() {
        return Ok(clamp_json_text_with_total(full, total_count));
    }

    let mut lo = 0usize;
    let mut hi = items.len();
    let mut best: Option<String> = None;

    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let candidate = serde_json::to_string(&make_out(&items[..mid], true))
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        if candidate.len() <= MAX_RESPONSE_BYTES {
            best = Some(candidate);
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    if let Some(encoded) = best {
        return Ok(encoded);
    }

    let empty_encoded = serde_json::to_string(&make_out(&items[..0], true))
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
    Ok(clamp_json_text_with_total(empty_encoded, total_count))
}

/// Ensures `encoded` never exceeds [`MAX_RESPONSE_BYTES`], emitting a structured truncation
/// envelope if the serialized payload was still too large.
pub fn clamp_json_text(encoded: String) -> String {
    clamp_json_text_with_total(encoded, None)
}

pub fn clamp_json_text_with_total(encoded: String, total_count: Option<usize>) -> String {
    if encoded.len() <= MAX_RESPONSE_BYTES {
        return encoded;
    }
    json!({
        "truncated": true,
        "total_count": total_count,
        "returned_count": 0,
        "next_cursor": null,
        "hint": "Response exceeded 32 KiB limit; narrow query or use pagination.",
    })
    .to_string()
}

/// Returns a UTF-8 char-boundary prefix of `s` of at most `max_bytes` bytes.
pub fn safe_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if max_bytes >= s.len() {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Truncates `s` on a UTF-8 char boundary to at most `max_bytes`, appending `"..."` if shortened.
pub fn safe_utf8_preview(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    if max_bytes <= 3 {
        return safe_utf8_prefix(s, max_bytes).to_string();
    }
    let prefix = safe_utf8_prefix(s, max_bytes - 3);
    format!("{prefix}...")
}

/// Parses `"offset:<n>"` or `"<n>"` cursor strings.
pub fn parse_offset_cursor(cursor: Option<&str>) -> Result<usize, String> {
    let Some(raw) = cursor else {
        return Ok(0);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("invalid cursor ``; expected `offset:<n>`".to_string());
    }
    let rest = trimmed.strip_prefix("offset:").unwrap_or(trimmed);
    rest.parse::<usize>()
        .map_err(|_| format!("invalid cursor `{raw}`; expected `offset:<n>`"))
}

/// Parses `"line:<n>"` or `"<n>"` cursor strings.
pub fn parse_line_cursor(cursor: Option<&str>) -> Result<usize, String> {
    let Some(raw) = cursor else {
        return Ok(0);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("invalid cursor ``; expected `line:<n>`".to_string());
    }
    let rest = trimmed.strip_prefix("line:").unwrap_or(trimmed);
    rest.parse::<usize>()
        .map_err(|_| format!("invalid cursor `{raw}`; expected `line:<n>`"))
}

/// Parses `"rva:0x..."`, `"0x..."`, or decimal RVA cursor strings.
pub fn parse_rva_cursor(cursor: Option<&str>) -> Result<Option<u64>, String> {
    let Some(raw) = cursor else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("invalid RVA cursor ``; expected `rva:0x...` or hex RVA".to_string());
    }
    let rest = trimmed.strip_prefix("rva:").unwrap_or(trimmed);
    parse_rva(rest).map(Some).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialize_bounded_items_packs_largest_fitting_prefix() {
        let items: Vec<String> = (0..120)
            .map(|i| format!("{i:03}_") + &"A".repeat(400))
            .collect();
        let encoded = serialize_bounded_items(&items, Some(items.len()), |slice, trimmed| {
            json!({
                "items": slice,
                "total_count": items.len(),
                "returned_count": slice.len(),
                "truncated": trimmed,
                "next_cursor": trimmed.then(|| format!("offset:{}", slice.len())),
                "hint": if trimmed { "Use next_cursor" } else { "Complete" },
            })
        })
        .expect("serialize bounded");
        assert!(encoded.len() <= MAX_RESPONSE_BYTES);
        let v: serde_json::Value = serde_json::from_str(&encoded).expect("valid json");
        assert_eq!(v["truncated"], true);
        let returned = v["returned_count"].as_u64().unwrap() as usize;
        assert!(returned > 50 && returned < items.len());
        assert_eq!(v["next_cursor"], format!("offset:{returned}"));
    }

    #[test]
    fn safe_utf8_preview_respects_multibyte_boundaries() {
        let korean = "가나다라마바사아자차카타파하";
        let preview = safe_utf8_preview(korean, 10);
        assert!(preview.len() <= 10);
        assert!(preview.ends_with("..."));
        assert!(std::str::from_utf8(preview.as_bytes()).is_ok());
    }

    #[test]
    fn cursor_parsers_handle_valid_and_invalid_inputs() {
        assert_eq!(parse_offset_cursor(None).unwrap(), 0);
        assert_eq!(parse_offset_cursor(Some("offset:42")).unwrap(), 42);
        assert_eq!(parse_offset_cursor(Some("42")).unwrap(), 42);
        assert!(parse_offset_cursor(Some("line:3")).is_err());

        assert_eq!(parse_line_cursor(Some("line:15")).unwrap(), 15);
        assert_eq!(parse_line_cursor(Some("15")).unwrap(), 15);
        assert!(parse_line_cursor(Some("offset:3")).is_err());

        assert_eq!(parse_rva_cursor(Some("rva:0x1234")).unwrap(), Some(0x1234));
        assert_eq!(parse_rva_cursor(Some("0x1234")).unwrap(), Some(0x1234));
        assert!(parse_rva_cursor(Some("bad_rva")).is_err());
    }
}
