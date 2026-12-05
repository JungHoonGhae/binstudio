//! Shared headless reverse-engineering operations powering both the 14 MCP tools
//! and the 1:1 `binstudio` CLI subcommands.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::path::Path;

use binstudio_db::{BinDb, CommentKind, DbError, OverlayOp, parse_rva};
use binstudio_decompile::DecompiledFunction;
use binstudio_loader::index::EXTERNAL_TARGET_BIT;
use binstudio_loader::{BinaryIndex, FuncId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::bounds::{CALLGRAPH_DEPTH_MAX, CALLGRAPH_NODES_MAX, EXPORT_C_MAX};
use crate::security;

/// Traversal direction for `compute_callgraph`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallgraphDirection {
    Callees,
    Callers,
    Both,
}

impl CallgraphDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Callees => "callees",
            Self::Callers => "callers",
            Self::Both => "both",
        }
    }
}

pub fn parse_callgraph_direction(raw: Option<&str>) -> Result<CallgraphDirection, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(CallgraphDirection::Both),
        Some(s) if s.eq_ignore_ascii_case("callees") => Ok(CallgraphDirection::Callees),
        Some(s) if s.eq_ignore_ascii_case("callers") => Ok(CallgraphDirection::Callers),
        Some(s) if s.eq_ignore_ascii_case("both") => Ok(CallgraphDirection::Both),
        Some(other) => Err(format!(
            "invalid callgraph direction `{other}`; expected `callees`, `callers`, or `both`"
        )),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallgraphNode {
    pub id: String,
    pub func_id: Option<FuncId>,
    pub rva: Option<String>,
    pub name: String,
    pub external: bool,
    pub depth: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallgraphEdge {
    pub from: String,
    pub to: String,
    pub from_rva: Option<String>,
    pub to_rva: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallgraphResult {
    pub revision: u64,
    pub root: CallgraphNode,
    pub depth: usize,
    pub direction: String,
    pub nodes: Vec<CallgraphNode>,
    pub edges: Vec<CallgraphEdge>,
    pub total_discovered: usize,
    pub truncated_by_max_nodes: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum NodeKey {
    Internal(FuncId),
    External(u32),
}

/// Computes a bounded BFS callgraph around `root_target` with live overlay symbol names.
pub fn compute_callgraph(
    db: &BinDb,
    root_target: &str,
    depth: usize,
    direction: CallgraphDirection,
    max_nodes: usize,
) -> Result<CallgraphResult, String> {
    let root_fid = resolve_func_id(db, root_target)?;
    let max_depth = depth.min(CALLGRAPH_DEPTH_MAX);
    let node_cap = max_nodes.clamp(1, CALLGRAPH_NODES_MAX);
    let base = &db.base;
    let overlay = db.overlay();

    let make_node = |key: NodeKey, node_depth: usize| -> CallgraphNode {
        match key {
            NodeKey::Internal(fid) => {
                let rva = base.functions[fid as usize].start_va;
                let rva_hex = format!("{rva:#x}");
                let name = overlay.func_name(base, fid).into_owned();
                CallgraphNode {
                    id: rva_hex.clone(),
                    func_id: Some(fid),
                    rva: Some(rva_hex),
                    name,
                    external: false,
                    depth: node_depth,
                }
            }
            NodeKey::External(ext_idx) => {
                let raw_name = base
                    .external_names
                    .get(ext_idx as usize)
                    .map(String::as_str)
                    .unwrap_or("external");
                let clean = raw_name.strip_prefix('_').unwrap_or(raw_name).to_string();
                CallgraphNode {
                    id: format!("ext:{ext_idx}:{clean}"),
                    func_id: None,
                    rva: None,
                    name: clean,
                    external: true,
                    depth: node_depth,
                }
            }
        }
    };

    let root_key = NodeKey::Internal(root_fid);
    let root_node = make_node(root_key, 0);

    let mut nodes = vec![root_node.clone()];
    let mut node_indices: HashMap<NodeKey, usize> = HashMap::new();
    node_indices.insert(root_key, 0);

    let mut overflow_nodes: HashSet<NodeKey> = HashSet::new();
    let mut raw_edges: Vec<(NodeKey, NodeKey)> = Vec::new();
    let mut seen_edges: HashSet<(NodeKey, NodeKey)> = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back((root_key, 0usize));

    while let Some((cur_key, cur_depth)) = queue.pop_front() {
        if cur_depth >= max_depth {
            continue;
        }
        let NodeKey::Internal(cur_fid) = cur_key else {
            continue;
        };

        let mut neighbors: Vec<(NodeKey, NodeKey, NodeKey)> = Vec::new();
        if matches!(
            direction,
            CallgraphDirection::Callees | CallgraphDirection::Both
        ) {
            for &raw_target in base.callees_of(cur_fid) {
                let target_key = if (raw_target & EXTERNAL_TARGET_BIT) != 0 {
                    NodeKey::External(raw_target & !EXTERNAL_TARGET_BIT)
                } else {
                    NodeKey::Internal(raw_target)
                };
                neighbors.push((cur_key, target_key, target_key));
            }
        }
        if matches!(
            direction,
            CallgraphDirection::Callers | CallgraphDirection::Both
        ) {
            for &caller_fid in base.callers_of(cur_fid) {
                let caller_key = NodeKey::Internal(caller_fid);
                neighbors.push((caller_key, cur_key, caller_key));
            }
        }

        for (from_key, to_key, next_key) in neighbors {
            if let std::collections::hash_map::Entry::Vacant(entry) = node_indices.entry(next_key) {
                if nodes.len() < node_cap {
                    let idx = nodes.len();
                    nodes.push(make_node(next_key, cur_depth + 1));
                    entry.insert(idx);
                    queue.push_back((next_key, cur_depth + 1));
                } else {
                    overflow_nodes.insert(next_key);
                    continue;
                }
            }
            if node_indices.contains_key(&from_key)
                && node_indices.contains_key(&to_key)
                && seen_edges.insert((from_key, to_key))
            {
                raw_edges.push((from_key, to_key));
            }
        }
    }

    let edges = raw_edges
        .into_iter()
        .filter_map(|(from_key, to_key)| {
            let from_node = &nodes[*node_indices.get(&from_key)?];
            let to_node = &nodes[*node_indices.get(&to_key)?];
            Some(CallgraphEdge {
                from: from_node.id.clone(),
                to: to_node.id.clone(),
                from_rva: from_node.rva.clone(),
                to_rva: to_node.rva.clone(),
            })
        })
        .collect();

    let total_discovered = nodes.len() + overflow_nodes.len();
    let truncated_by_max_nodes = !overflow_nodes.is_empty();

    Ok(CallgraphResult {
        revision: overlay.revision,
        root: root_node,
        depth: max_depth,
        direction: direction.as_str().to_string(),
        nodes,
        edges,
        total_discovered,
        truncated_by_max_nodes,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExportCProjectResult {
    pub out_dir: String,
    pub revision: u64,
    pub header_file: String,
    pub manifest_file: String,
    pub exported_count: usize,
    pub failed_count: usize,
    pub files: Vec<String>,
    pub warnings: Vec<String>,
}

/// Decompiles selected or bounded functions into standalone `.c`, `binstudio_types.h`, and
/// `manifest.json` artifacts inside `raw_out_dir`, validating `--workspace-root` containment.
pub fn export_c_project(
    db: &BinDb,
    raw_out_dir: &str,
    workspace_root: Option<&Path>,
    filter_targets: Option<&[String]>,
    max_functions: usize,
) -> Result<ExportCProjectResult, String> {
    let out_dir = security::validate_write_path(raw_out_dir, workspace_root)?;
    let cap = max_functions.clamp(1, EXPORT_C_MAX);

    let mut selected_ids: Vec<FuncId> = Vec::new();
    let mut seen_ids: HashSet<FuncId> = HashSet::new();

    match filter_targets {
        Some(targets) if !targets.is_empty() => {
            for target in targets {
                let fid = resolve_func_id(db, target)?;
                if seen_ids.insert(fid) {
                    selected_ids.push(fid);
                    if selected_ids.len() >= cap {
                        break;
                    }
                }
            }
        }
        _ => {
            let total = db.base.functions.len().min(cap);
            for idx in 0..total {
                selected_ids.push(idx as FuncId);
            }
        }
    }

    std::fs::create_dir_all(&out_dir).map_err(|e| {
        format!(
            "failed to create export directory `{}`: {e}",
            out_dir.display()
        )
    })?;

    let revision = db.overlay().revision;
    let mut decompiled: Vec<DecompiledFunction> = Vec::with_capacity(selected_ids.len());
    let mut warnings: Vec<String> = Vec::new();
    let mut failed_count = 0usize;

    for fid in selected_ids {
        match db.decompile_function(fid) {
            Ok(func) => decompiled.push((*func).clone()),
            Err(err) => {
                failed_count += 1;
                let rva = db.base.function_by_id(fid).map(|f| f.start_va).unwrap_or(0);
                warnings.push(format!("func_id {fid} ({rva:#x}): {err}"));
            }
        }
    }

    let mut header_src = String::from(
        "#pragma once\n\
         #include <stdint.h>\n\
         #include <stddef.h>\n\
         #include <stdbool.h>\n\n\
         /* Generated by binstudio export_c_project */\n\n\
         /* Marks an indirect jump the decompiler could not resolve (see each function's warnings). */\n\
         void __unresolved_jump();\n",
    );

    let mut files: Vec<String> = Vec::new();
    let mut manifest_entries = Vec::with_capacity(decompiled.len());

    // Every function numbers the structs it recovers from `struct_0`, but one header declares all
    // the prototypes, so each struct gets a name unique across the export (#59).
    for func in &mut decompiled {
        func.signature = export_struct_names(&func.signature, func.rva);
        func.c_code = export_struct_names(&func.c_code, func.rva);
    }

    let header_path = out_dir.join("binstudio_types.h");
    for func in &decompiled {
        let sig = func.signature.trim();
        if !sig.is_empty() {
            // A struct first named in a prototype would be visible only in that prototype.
            for tag in struct_tags(sig) {
                let _ = writeln!(header_src, "struct {tag};");
            }
            let _ = writeln!(header_src, "{sig};");
        }
    }
    std::fs::write(&header_path, header_src)
        .map_err(|e| format!("failed to write `{}`: {e}", header_path.display()))?;
    let header_str = header_path.to_string_lossy().into_owned();
    files.push(header_str.clone());

    for func in &decompiled {
        let stem = sanitize_c_filename_stem(&func.name);
        let file_name = format!("{stem}_{:x}.c", func.rva);
        let file_path = out_dir.join(&file_name);
        let c_body = format!(
            "#include \"binstudio_types.h\"\n\n/* Function: {} @ {:#x} (overlay rev {}) */\n{}\n",
            func.name, func.rva, revision, func.c_code
        );
        std::fs::write(&file_path, c_body)
            .map_err(|e| format!("failed to write `{}`: {e}", file_path.display()))?;
        let path_str = file_path.to_string_lossy().into_owned();
        files.push(path_str);
        manifest_entries.push(json!({
            "func_id": func.func_id,
            "rva": format!("{:#x}", func.rva),
            "name": func.name,
            "file": file_name,
            "signature": func.signature,
            "line_count": func.lines.len(),
            "warning_count": func.warnings.len(),
            "warnings": func.warnings,
        }));
    }

    let manifest_path = out_dir.join("manifest.json");
    let manifest = json!({
        "binary_sha256": db.base.sha256_hex(),
        "arch": db.base.arch_label(),
        "overlay_revision": revision,
        "exported_count": decompiled.len(),
        "failed_count": failed_count,
        "functions": manifest_entries,
        "warnings": warnings,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| format!("failed to serialize manifest.json: {e}"))?;
    std::fs::write(&manifest_path, manifest_bytes)
        .map_err(|e| format!("failed to write `{}`: {e}", manifest_path.display()))?;
    let manifest_str = manifest_path.to_string_lossy().into_owned();
    files.push(manifest_str.clone());

    Ok(ExportCProjectResult {
        out_dir: out_dir.to_string_lossy().into_owned(),
        revision,
        header_file: header_str,
        manifest_file: manifest_str,
        exported_count: decompiled.len(),
        failed_count,
        files,
        warnings,
    })
}

fn sanitize_c_filename_stem(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else if !out.ends_with('_') {
            out.push('_');
        }
        if out.len() >= 64 {
            break;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "fn".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_c_ident_char(ch: char) -> bool {
    ch == '_' || ch.is_ascii_alphanumeric()
}

/// Renames the structs the decompiler recovered for the function at `rva`, `struct struct_<n>`,
/// to `struct struct_<rva>_<n>`.
fn export_struct_names(c: &str, rva: u64) -> String {
    const RECOVERED: &str = "struct struct_";
    let mut out = String::with_capacity(c.len());
    let mut rest = c;
    while let Some(pos) = rest.find(RECOVERED) {
        let (before, tag) = (&rest[..pos], &rest[pos + RECOVERED.len()..]);
        let digits = tag.bytes().take_while(u8::is_ascii_digit).count();
        out.push_str(before);
        out.push_str(RECOVERED);
        if digits > 0
            && !before.ends_with(is_c_ident_char)
            && !tag[digits..].starts_with(is_c_ident_char)
        {
            let _ = write!(out, "{rva:x}_");
        }
        rest = tag;
    }
    out.push_str(rest);
    out
}

/// The struct tags a prototype names, such as `struct_100000348_0` in
/// `int32_t sum_ab(struct struct_100000348_0 * arg0)`.
fn struct_tags(sig: &str) -> BTreeSet<&str> {
    sig.match_indices("struct ")
        .filter(|&(pos, _)| !sig[..pos].ends_with(is_c_ident_char))
        .filter_map(|(pos, kw)| {
            let tag = &sig[pos + kw.len()..];
            let len = tag
                .find(|ch: char| !is_c_ident_char(ch))
                .unwrap_or(tag.len());
            (len > 0).then(|| &tag[..len])
        })
        .collect()
}

/// Resolves a function target (hex/decimal RVA, overlay/raw/demangled name, or numeric `func_id`).
pub fn resolve_func_id(db: &BinDb, target: &str) -> Result<FuncId, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("function target cannot be empty".to_string());
    }
    let base = &db.base;
    let overlay = db.overlay();
    if let Some(id) = overlay.resolve_target(base, trimmed) {
        return Ok(id);
    }
    if !trimmed.starts_with("0x")
        && !trimmed.starts_with("0X")
        && let Ok(id) = trimmed.parse::<FuncId>()
        && base.function_by_id(id).is_some()
    {
        return Ok(id);
    }
    Err(format!("unknown function target `{target}`"))
}

/// Resolves an arbitrary target (hex/decimal RVA inside mapped binary OR function name)
/// to `(va, Option<FuncId>)`.
pub fn resolve_va_and_func(db: &BinDb, target: &str) -> Result<(u64, Option<FuncId>), String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("target cannot be empty".to_string());
    }
    let base = &db.base;
    let overlay = db.overlay();

    if let Ok(va) = parse_rva(trimmed) {
        if let Some((fid, _)) = base.function_by_va(va) {
            return Ok((va, Some(fid)));
        }
        if let Some(fid) = base.find_function(va) {
            return Ok((va, Some(fid)));
        }
        if base.is_valid_va(va)
            || base.import_stubs.contains_key(&va)
            || base.imports_by_got_va.contains_key(&va)
            || base
                .strings
                .iter()
                .any(|s| va >= s.va && va < s.va.saturating_add(s.len() as u64))
        {
            return Ok((va, None));
        }
        return Err(format!(
            "target address `{target}` is outside binary address space"
        ));
    }

    if let Some(fid) = overlay.resolve_target(base, trimmed) {
        let va = base.functions[fid as usize].start_va;
        return Ok((va, Some(fid)));
    }

    Err(format!("unknown target `{target}`"))
}

/// Resolves a function target to its exact `start_va` RVA.
pub fn resolve_func_rva(db: &BinDb, target: &str) -> Result<u64, String> {
    let fid = resolve_func_id(db, target)?;
    Ok(db.base.functions[fid as usize].start_va)
}

/// Returns the section name containing `va`, if any.
pub fn find_section_name(base: &BinaryIndex, va: u64) -> Option<&str> {
    base.sections
        .iter()
        .find(|s| va >= s.va && va < s.va.saturating_add(s.virtual_size.max(s.file_size as u64)))
        .map(|s| s.name.as_str())
}

/// Returns a stable string encoding label from `StringRef::len_and_enc`.
pub fn string_encoding_label(len_and_enc: u32) -> &'static str {
    match len_and_enc >> 28 {
        0 => "ascii",
        1 => "utf8",
        2 => "utf16le",
        3 => "utf16be",
        _ => "unknown",
    }
}

/// Parses `"line"` (default) or `"plate"` comment placement kind.
pub fn parse_comment_kind(kind: Option<&str>) -> Result<CommentKind, String> {
    match kind.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("line") => Ok(CommentKind::Line),
        Some("plate") => Ok(CommentKind::Plate),
        Some(other) => Err(format!(
            "unsupported comment kind `{other}`; expected `line` or `plate`"
        )),
    }
}

/// Validates and normalizes a C variable type string, guarding against syntax injection
/// while returning advisory warnings for unrecognized non-standard type names.
pub fn validate_c_type(raw: &str) -> Result<(String, Vec<String>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("c_type cannot be empty".to_string());
    }
    if trimmed.len() > 128 {
        return Err("c_type exceeds maximum length of 128 bytes".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, ';' | '{' | '}'))
        || trimmed.contains("/*")
        || trimmed.contains("*/")
        || trimmed.contains("//")
    {
        return Err(format!("invalid C type syntax `{trimmed}`"));
    }

    let known = [
        "void",
        "char",
        "short",
        "int",
        "long",
        "float",
        "double",
        "bool",
        "_Bool",
        "size_t",
        "ssize_t",
        "ptrdiff_t",
        "intptr_t",
        "uintptr_t",
        "int8_t",
        "uint8_t",
        "int16_t",
        "uint16_t",
        "int32_t",
        "uint32_t",
        "int64_t",
        "uint64_t",
        "struct",
        "union",
        "enum",
        "const",
        "volatile",
        "unsigned",
        "signed",
    ];
    let has_known = trimmed
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|tok| !tok.is_empty())
        .any(|tok| known.contains(&tok));

    let mut warnings = Vec::new();
    if !has_known {
        warnings.push(format!(
            "unrecognized base type `{trimmed}`; kept as custom typedef"
        ));
    }
    Ok((trimmed.to_string(), warnings))
}

/// Collects sorted `FuncId`s changed strictly after `since_rev`.
pub fn changed_funcs_since(db: &BinDb, since_rev: u64) -> Vec<(FuncId, u64, String, String)> {
    let snap = db.overlay();
    let base = &db.base;
    let mut entries: Vec<(FuncId, u64)> = snap
        .func_revs
        .iter()
        .filter_map(|(&fid, &frev)| (frev > since_rev).then_some((fid, frev)))
        .collect();
    entries.sort_unstable_by_key(|&(fid, _)| fid);
    entries
        .into_iter()
        .filter_map(|(fid, frev)| {
            let rec = base.function_by_id(fid)?;
            let name = snap.func_name(base, fid).into_owned();
            Some((fid, frev, format!("{:#x}", rec.start_va), name))
        })
        .collect()
}

/// Single operation entry accepted by `apply_patch_plan` and `binstudio overlay apply`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PatchOperationInput {
    RenameFunction {
        rva: String,
        #[serde(alias = "name")]
        new_name: String,
    },
    ResetFunctionName {
        rva: String,
    },
    RenameVariable {
        func_rva: String,
        var_id: String,
        new_name: String,
    },
    ResetVariableName {
        func_rva: String,
        var_id: String,
    },
    SetVariableType {
        func_rva: String,
        var_id: String,
        c_type: String,
    },
    ResetVariableType {
        func_rva: String,
        var_id: String,
    },
    SetComment {
        rva: String,
        #[serde(default, alias = "text")]
        comment: Option<String>,
        #[serde(default)]
        kind: Option<String>,
    },
    SetBookmark {
        rva: String,
        #[serde(default)]
        label: Option<String>,
    },
}

/// Converts raw `PatchOperationInput` items into validated `OverlayOp` items before
/// submitting an atomic batch to `BinDb`.
pub fn convert_patch_ops(
    db: &BinDb,
    inputs: Vec<PatchOperationInput>,
) -> Result<Vec<OverlayOp>, String> {
    let mut pending_names: HashMap<String, u64> = HashMap::new();
    let resolve_batch_func = |raw: &str, pending: &HashMap<String, u64>| -> Result<u64, String> {
        let trimmed = raw.trim();
        if let Some(&va) = pending.get(trimmed) {
            return Ok(va);
        }
        resolve_func_rva(db, raw)
    };
    let resolve_batch_va = |raw: &str, pending: &HashMap<String, u64>| -> Result<u64, String> {
        let trimmed = raw.trim();
        if let Some(&va) = pending.get(trimmed) {
            return Ok(va);
        }
        resolve_va_and_func(db, raw).map(|(va, _)| va)
    };

    let mut ops = Vec::with_capacity(inputs.len());
    for raw in inputs {
        let op = match raw {
            PatchOperationInput::RenameFunction { rva, new_name } => {
                let target_rva = resolve_batch_func(&rva, &pending_names)?;
                if !new_name.trim().is_empty() {
                    pending_names.insert(new_name.clone(), target_rva);
                }
                OverlayOp::RenameFunction {
                    rva: target_rva,
                    name: new_name,
                }
            }
            PatchOperationInput::ResetFunctionName { rva } => OverlayOp::ResetFunctionName {
                rva: resolve_batch_func(&rva, &pending_names)?,
            },
            PatchOperationInput::RenameVariable {
                func_rva,
                var_id,
                new_name,
            } => OverlayOp::RenameVariable {
                func_rva: resolve_batch_func(&func_rva, &pending_names)?,
                var_id,
                new_name,
            },
            PatchOperationInput::ResetVariableName { func_rva, var_id } => {
                OverlayOp::ResetVariableName {
                    func_rva: resolve_batch_func(&func_rva, &pending_names)?,
                    var_id,
                }
            }
            PatchOperationInput::SetVariableType {
                func_rva,
                var_id,
                c_type,
            } => {
                let (normalized, _) = validate_c_type(&c_type)?;
                OverlayOp::SetVariableType {
                    func_rva: resolve_batch_func(&func_rva, &pending_names)?,
                    var_id,
                    c_type: normalized,
                }
            }
            PatchOperationInput::ResetVariableType { func_rva, var_id } => {
                OverlayOp::ResetVariableType {
                    func_rva: resolve_batch_func(&func_rva, &pending_names)?,
                    var_id,
                }
            }
            PatchOperationInput::SetComment { rva, comment, kind } => {
                let va = resolve_batch_va(&rva, &pending_names)?;
                let text = comment.and_then(|s| (!s.is_empty()).then_some(s));
                OverlayOp::SetComment {
                    rva: va,
                    text,
                    kind: parse_comment_kind(kind.as_deref())?,
                }
            }
            PatchOperationInput::SetBookmark { rva, label } => {
                let va = resolve_batch_va(&rva, &pending_names)?;
                let cleaned = label.and_then(|s| (!s.is_empty()).then_some(s));
                OverlayOp::SetBookmark {
                    rva: va,
                    label: cleaned,
                }
            }
        };
        ops.push(op);
    }
    Ok(ops)
}

/// Maps `DbError` into user-friendly strings (preserving `BatchTooLarge` details).
pub fn format_db_error(err: DbError) -> String {
    err.to_string()
}

/// Ensures `BTreeSet` import stays clean for sorted unique targets if needed by callers.
#[allow(dead_code)]
fn _assert_btreeset_available() {
    let _: BTreeSet<u64> = BTreeSet::new();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_c_type_rejects_injection_and_accepts_pointers() {
        let (ty, warns) = validate_c_type("  const uint32_t * ").unwrap();
        assert_eq!(ty, "const uint32_t *");
        assert!(warns.is_empty());

        let (custom, custom_warns) = validate_c_type("MyOpaqueCtx *").unwrap();
        assert_eq!(custom, "MyOpaqueCtx *");
        assert_eq!(custom_warns.len(), 1);

        assert!(validate_c_type("").is_err());
        assert!(validate_c_type("int; system(\"id\")").is_err());
        assert!(validate_c_type("int\nvoid").is_err());
    }

    #[test]
    fn sanitize_c_filename_stem_strips_traversal_characters() {
        assert_eq!(sanitize_c_filename_stem("../../etc/passwd"), "etc_passwd");
        assert_eq!(sanitize_c_filename_stem(".."), "fn");
        assert_eq!(
            sanitize_c_filename_stem("aes_gcm_decrypt"),
            "aes_gcm_decrypt"
        );
    }

    #[test]
    fn export_struct_names_renames_only_recovered_struct_tags() {
        assert_eq!(
            export_struct_names(
                "struct struct_0 {\n};\nint32_t f(struct struct_12 * a, struct struct_x * b, mystruct struct_1 c, struct struct_2b d)",
                0x1000
            ),
            "struct struct_1000_0 {\n};\nint32_t f(struct struct_1000_12 * a, struct struct_x * b, mystruct struct_1 c, struct struct_2b d)"
        );
        assert_eq!(
            struct_tags("int32_t f(struct struct_1000_0 * a, mystruct b, struct tm *c)")
                .into_iter()
                .collect::<Vec<_>>(),
            ["struct_1000_0", "tm"]
        );
    }
}
