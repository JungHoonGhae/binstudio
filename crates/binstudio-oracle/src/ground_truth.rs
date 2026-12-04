//! Independent ground-truth extractor from Clang JSON AST, DWARF (`gimli`),
//! Windows PDB (`pdb2`), and direct machine-code CFG/branch/callgraph decoding.

use std::fs::File;
use std::path::Path;
use std::process::Command;

use exarmo_aarch64::{
    BranchKind, Cond, Mnemonic as ArmMnemonic, ModifierKind, Offset, Operand as ArmOperand, Reg,
    decode_word,
};
use gimli::{AttributeValue, Dwarf, EndianSlice, LittleEndian as GimliLE, RunTimeEndian, Unit};
use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Mnemonic as X64Mnemonic, OpKind, Register,
};
use object::{Object, ObjectSection, ObjectSymbol, SectionKind, SymbolKind};
use pdb2::{FallibleIterator, SymbolData, TypeData};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{OptLevel, OracleError};

/// Supported corpus compilation target triples/formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusTarget {
    Arm64MachO,
    X86_64Elf,
    X86_64Pe,
}

impl CorpusTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Arm64MachO => "arm64-macho",
            Self::X86_64Elf => "x86_64-elf",
            Self::X86_64Pe => "x86_64-pe",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "arm64-macho" | "macho" | "arm64" => Some(Self::Arm64MachO),
            "x86_64-elf" | "elf" | "linux-x64" => Some(Self::X86_64Elf),
            "x86_64-pe" | "pe" | "win64" => Some(Self::X86_64Pe),
            _ => None,
        }
    }
}

/// Hardware branch signedness classification for `branch_cond_accuracy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchSignKind {
    Signed,
    Unsigned,
    Equality,
}

/// Ground truth for one conditional branch inside a corpus function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefBranchTruth {
    pub branch_va: u64,
    pub kind: BranchSignKind,
    pub width_bits: u32,
}

/// Ground truth for one direct call or tail-call site inside a corpus function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefCallTruth {
    pub site_va: u64,
    pub callee_va: u64,
    pub callee_name: String,
    pub is_tail: bool,
}

/// Complete ground truth for a single compiled corpus function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuncGroundTruth {
    pub name: String,
    pub start_va: u64,
    pub end_va: u64,
    pub param_count: usize,
    pub returns_void: bool,
    pub source_gotos: usize,
    pub source_cyclomatic: usize,
    pub is_noreturn: bool,
    pub ref_block_vas: Vec<u64>,
    pub ref_edges: Vec<(u64, u64)>,
    pub ref_branches: Vec<RefBranchTruth>,
    pub ref_calls: Vec<RefCallTruth>,
}

/// Complete ground truth for one compiled corpus binary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryGroundTruth {
    pub id: String,
    pub source_name: String,
    pub target: CorpusTarget,
    pub opt_level: OptLevel,
    pub unstripped_path: String,
    pub stripped_path: String,
    pub debug_path: Option<String>,
    pub stripped_sha256: String,
    #[serde(default)]
    pub non_corpus_sym_vas: Vec<u64>,
    pub functions: Vec<FuncGroundTruth>,
}

/// Manifest summarizing all built binaries in an oracle corpus output directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusManifest {
    pub corpus_dir: String,
    pub entries: Vec<CorpusManifestEntry>,
}

/// Single entry inside [`CorpusManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusManifestEntry {
    pub id: String,
    pub source_name: String,
    pub target: CorpusTarget,
    pub opt_level: OptLevel,
    pub stripped_path: String,
    pub ground_truth_path: String,
    pub function_count: usize,
}

/// Source-level function properties parsed from `clang -Xclang -ast-dump=json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AstFuncInfo {
    pub name: String,
    pub param_count: usize,
    pub returns_void: bool,
    pub source_gotos: usize,
    pub source_cyclomatic: usize,
    pub is_noreturn: bool,
}

#[derive(Clone, Debug)]
struct DebugFuncRecord {
    name: String,
    start_va: u64,
    end_va: u64,
    param_count: usize,
    returns_void: bool,
    is_noreturn: bool,
}

/// Parses `clang -Xclang -ast-dump=json -fsyntax-only` for a corpus C source file.
pub fn extract_clang_ast_truth(
    source_path: &Path,
    target: CorpusTarget,
) -> Result<Vec<AstFuncInfo>, OracleError> {
    let clang = find_clang_binary();
    let mut cmd = Command::new(&clang);
    cmd.args(["-Xclang", "-ast-dump=json", "-fsyntax-only"]);
    if target == CorpusTarget::X86_64Pe {
        cmd.args([
            "-target",
            "x86_64-pc-windows-msvc",
            "-DORACLE_FREESTANDING",
            "-ffreestanding",
        ]);
    }
    cmd.arg(source_path);
    let out = cmd
        .output()
        .map_err(|e| OracleError::CompilerUnavailable(clang.clone(), e))?;
    if !out.status.success() {
        return Err(OracleError::BuildFailed(format!(
            "clang AST dump failed on {}: {}",
            source_path.display(),
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    parse_clang_ast_json(&out.stdout, source_path)
}

/// Parses raw `clang -Xclang -ast-dump=json` bytes for functions defined in `source_path`.
pub fn parse_clang_ast_json(
    json_bytes: &[u8],
    source_path: &Path,
) -> Result<Vec<AstFuncInfo>, OracleError> {
    let root: Value = serde_json::from_slice(json_bytes)
        .map_err(|e| OracleError::BuildFailed(format!("invalid clang AST JSON: {e}")))?;
    let source_base = source_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    let mut cur_file: Option<String> = None;
    let mut funcs = Vec::new();
    let Some(inner) = root.get("inner").and_then(Value::as_array) else {
        return Ok(funcs);
    };

    for node in inner {
        let loc = node.get("loc");
        let included_from = loc.and_then(|l| l.get("includedFrom")).is_some();
        if let Some(file_str) = loc.and_then(|l| l.get("file")).and_then(Value::as_str) {
            cur_file = Some(file_str.to_string());
        }
        if included_from {
            continue;
        }
        let in_target_file = cur_file.as_deref().is_some_and(|f| {
            !f.is_empty()
                && !f.starts_with("/usr/")
                && !f.starts_with("/Library/")
                && !f.starts_with('<')
                && (source_base.is_empty() || f.ends_with(source_base))
        });
        if !in_target_file {
            continue;
        }
        if node.get("kind").and_then(Value::as_str) != Some("FunctionDecl") {
            continue;
        }
        if node.get("isImplicit").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(name) = node.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(fn_inner) = node.get("inner").and_then(Value::as_array) else {
            continue;
        };
        let Some(body) = fn_inner
            .iter()
            .find(|c| c.get("kind").and_then(Value::as_str) == Some("CompoundStmt"))
        else {
            continue;
        };
        let param_count = fn_inner
            .iter()
            .filter(|c| c.get("kind").and_then(Value::as_str) == Some("ParmVarDecl"))
            .count();
        let qual = node
            .get("type")
            .and_then(|t| t.get("qualType"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let returns_void = qual.trim_start().starts_with("void ");
        let is_noreturn = qual.contains("noreturn")
            || fn_inner.iter().any(|c| {
                c.get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| k == "NoReturnAttr" || k == "CXX11NoReturnAttr")
            });

        let (source_gotos, decisions) = count_ast_gotos_and_decisions(body);
        funcs.push(AstFuncInfo {
            name: name.to_string(),
            param_count,
            returns_void,
            source_gotos,
            source_cyclomatic: 1 + decisions,
            is_noreturn,
        });
    }

    Ok(funcs)
}

pub(crate) fn count_ast_gotos_and_decisions(node: &Value) -> (usize, usize) {
    let mut gotos = 0usize;
    let mut decisions = 0usize;
    fn walk(v: &Value, gotos: &mut usize, decisions: &mut usize) {
        let Some(obj) = v.as_object() else {
            return;
        };
        if let Some(kind) = obj.get("kind").and_then(Value::as_str) {
            match kind {
                "GotoStmt" => *gotos += 1,
                "IfStmt"
                | "WhileStmt"
                | "DoStmt"
                | "ForStmt"
                | "CaseStmt"
                | "ConditionalOperator" => *decisions += 1,
                "BinaryOperator" => {
                    if matches!(obj.get("opcode").and_then(Value::as_str), Some("&&" | "||")) {
                        *decisions += 1;
                    }
                }
                _ => {}
            }
        }
        if let Some(arr) = obj.get("inner").and_then(Value::as_array) {
            for child in arr {
                walk(child, gotos, decisions);
            }
        }
    }
    walk(node, &mut gotos, &mut decisions);
    (gotos, decisions)
}

/// Extracts complete binary ground truth by combining Clang AST, DWARF/PDB debug info,
/// and independent instruction-level reference CFG + callgraph recovery.
#[allow(clippy::too_many_arguments)]
pub fn build_binary_ground_truth(
    id: &str,
    source_path: &Path,
    target: CorpusTarget,
    opt_level: OptLevel,
    unstripped_path: &Path,
    stripped_path: &Path,
    debug_path: Option<&Path>,
    stripped_sha256: String,
) -> Result<BinaryGroundTruth, OracleError> {
    let ast_funcs = extract_clang_ast_truth(source_path, target)?;
    let mut ast_by_name: FxHashMap<String, AstFuncInfo> = FxHashMap::default();
    for af in ast_funcs {
        ast_by_name.insert(af.name.clone(), af);
    }

    let unstripped_bytes = std::fs::read(unstripped_path)
        .map_err(|e| OracleError::Io(unstripped_path.to_path_buf(), e))?;
    let obj = object::File::parse(unstripped_bytes.as_slice()).map_err(|e| {
        OracleError::BuildFailed(format!("object parse {}: {e}", unstripped_path.display()))
    })?;

    let mut sym_va_by_name: FxHashMap<String, u64> = FxHashMap::default();
    let mut non_corpus_sym_vas_set: FxHashSet<u64> = FxHashSet::default();
    for sym in obj.symbols().chain(obj.dynamic_symbols()) {
        let addr = sym.address();
        if addr != 0
            && matches!(sym.kind(), SymbolKind::Text)
            && let Ok(raw) = sym.name()
            && !raw.is_empty()
        {
            let clean = normalize_sym_name(raw, target);
            sym_va_by_name.entry(clean.clone()).or_insert(addr);
            if !ast_by_name.contains_key(&clean) && is_non_corpus_runtime_sym(&clean) {
                non_corpus_sym_vas_set.insert(addr);
            }
        }
    }

    let dbg_records = match target {
        CorpusTarget::Arm64MachO => {
            let dsym_bin = debug_path.unwrap_or(unstripped_path);
            let dsym_bytes =
                std::fs::read(dsym_bin).map_err(|e| OracleError::Io(dsym_bin.to_path_buf(), e))?;
            extract_dwarf_functions(&dsym_bytes, target, &sym_va_by_name)?
        }
        CorpusTarget::X86_64Elf => {
            extract_dwarf_functions(&unstripped_bytes, target, &sym_va_by_name)?
        }
        CorpusTarget::X86_64Pe => {
            let pdb = debug_path.ok_or_else(|| {
                OracleError::BuildFailed("missing PDB path for PE target".to_string())
            })?;
            extract_pdb_functions(pdb, &obj)?
        }
    };

    let mut matched_dbg: Vec<(DebugFuncRecord, AstFuncInfo)> = Vec::new();
    let mut seen_names = FxHashSet::default();
    for rec in dbg_records {
        let clean = normalize_sym_name(&rec.name, target);
        if let Some(ast) = ast_by_name.get(&clean)
            && seen_names.insert(clean.clone())
        {
            let mut norm_rec = rec;
            norm_rec.name = clean;
            matched_dbg.push((norm_rec, ast.clone()));
        }
    }
    matched_dbg.sort_by_key(|(r, _)| r.start_va);

    let mut va_to_name: FxHashMap<u64, String> = FxHashMap::default();
    let mut noreturn_vas: FxHashSet<u64> = FxHashSet::default();
    for sym in obj.symbols().chain(obj.dynamic_symbols()) {
        let addr = sym.address();
        if addr != 0
            && let Ok(raw) = sym.name()
            && !raw.is_empty()
        {
            let clean = normalize_sym_name(raw, target);
            va_to_name.entry(addr).or_insert_with(|| clean.clone());
            if is_known_noreturn_name(&clean) {
                noreturn_vas.insert(addr);
            }
        }
    }
    for (rec, ast) in &matched_dbg {
        va_to_name.insert(rec.start_va, rec.name.clone());
        if ast.is_noreturn || rec.is_noreturn {
            noreturn_vas.insert(rec.start_va);
        }
    }

    // Read import stubs from binstudio-loader just for stub VA->name labels (never for function boundaries!).
    let stub_loader = binstudio_loader::BinaryIndex::open(
        unstripped_path,
        &binstudio_loader::LoadOptions {
            no_mmap: true,
            pdb_path: debug_path
                .filter(|_| target == CorpusTarget::X86_64Pe)
                .map(Path::to_path_buf),
        },
    )?;
    for (&stub_va, stub) in &stub_loader.import_stubs {
        let clean = normalize_sym_name(&stub.symbol_name, target);
        if is_known_noreturn_name(&clean) {
            noreturn_vas.insert(stub_va);
        }
        va_to_name.entry(stub_va).or_insert(clean);
    }

    let sections = collect_section_slices(&obj);
    let mut functions = Vec::with_capacity(matched_dbg.len());

    for (rec, ast) in matched_dbg {
        let (ref_block_vas, ref_edges, ref_branches, ref_calls) = build_reference_cfg(
            target,
            &sections,
            rec.start_va,
            rec.end_va,
            &va_to_name,
            &noreturn_vas,
        );
        let param_count = ast.param_count;
        let returns_void = ast.returns_void;
        let _ = (rec.param_count, rec.returns_void);
        functions.push(FuncGroundTruth {
            name: rec.name,
            start_va: rec.start_va,
            end_va: rec.end_va,
            param_count,
            returns_void,
            source_gotos: ast.source_gotos,
            source_cyclomatic: ast.source_cyclomatic,
            is_noreturn: ast.is_noreturn || rec.is_noreturn,
            ref_block_vas,
            ref_edges,
            ref_branches,
            ref_calls,
        });
    }

    let mut non_corpus_sym_vas: Vec<u64> = non_corpus_sym_vas_set
        .into_iter()
        .filter(|va| !functions.iter().any(|f| f.start_va == *va))
        .collect();
    non_corpus_sym_vas.sort_unstable();

    Ok(BinaryGroundTruth {
        id: id.to_string(),
        source_name: source_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string(),
        target,
        opt_level,
        unstripped_path: unstripped_path.display().to_string(),
        stripped_path: stripped_path.display().to_string(),
        debug_path: debug_path.map(|p| p.display().to_string()),
        stripped_sha256,
        non_corpus_sym_vas,
        functions,
    })
}

fn extract_dwarf_functions(
    dwarf_container_bytes: &[u8],
    target: CorpusTarget,
    sym_va_by_name: &FxHashMap<String, u64>,
) -> Result<Vec<DebugFuncRecord>, OracleError> {
    let obj = object::File::parse(dwarf_container_bytes)
        .map_err(|e| OracleError::BuildFailed(format!("DWARF object parse: {e}")))?;

    let load_sec = |id: gimli::SectionId| -> Result<EndianSlice<'_, GimliLE>, gimli::Error> {
        let alt_name = id.name().replacen(".debug_", "__debug_", 1);
        for name in [id.name(), alt_name.as_str()] {
            if let Some(sec) = obj.section_by_name(name)
                && let Ok(data) = sec.data()
            {
                return Ok(EndianSlice::new(data, GimliLE));
            }
        }
        Ok(EndianSlice::new(&[], GimliLE))
    };

    let dwarf = Dwarf::load(load_sec)
        .map_err(|e| OracleError::BuildFailed(format!("gimli Dwarf::load: {e}")))?;

    let mut out = Vec::new();
    let mut headers = dwarf.units();
    while let Some(header) = headers
        .next()
        .map_err(|e| OracleError::BuildFailed(format!("gimli unit header: {e}")))?
    {
        let unit: Unit<EndianSlice<'_, GimliLE>, usize> = dwarf
            .unit(header)
            .map_err(|e| OracleError::BuildFailed(format!("gimli unit: {e}")))?;
        let mut tree = unit
            .entries_tree(None)
            .map_err(|e| OracleError::BuildFailed(format!("gimli entries_tree: {e}")))?;
        let root = tree
            .root()
            .map_err(|e| OracleError::BuildFailed(format!("gimli root: {e}")))?;
        collect_dwarf_subprograms(&dwarf, &unit, root, target, sym_va_by_name, &mut out)?;
    }

    let _ = RunTimeEndian::Little;
    Ok(out)
}

fn collect_dwarf_subprograms<'a>(
    dwarf: &Dwarf<EndianSlice<'a, GimliLE>>,
    unit: &Unit<EndianSlice<'a, GimliLE>, usize>,
    node: gimli::EntriesTreeNode<'_, '_, EndianSlice<'a, GimliLE>>,
    target: CorpusTarget,
    sym_va_by_name: &FxHashMap<String, u64>,
    out: &mut Vec<DebugFuncRecord>,
) -> Result<(), OracleError> {
    let entry = node.entry().clone();
    if entry.tag() == gimli::DW_TAG_subprogram {
        let is_decl = entry
            .attr_value(gimli::DW_AT_declaration)
            .is_some_and(|v| matches!(v, AttributeValue::Flag(true)));
        if !is_decl {
            let name = entry
                .attr_value(gimli::DW_AT_name)
                .or_else(|| entry.attr_value(gimli::DW_AT_linkage_name))
                .and_then(|val| dwarf.attr_string(unit, val).ok())
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let norm_name = normalize_sym_name(&name, target);
            let mut low_pc = entry
                .attr_value(gimli::DW_AT_low_pc)
                .and_then(|val| dwarf.attr_address(unit, val).ok().flatten())
                .unwrap_or(0);
            let mut high_pc = match entry.attr_value(gimli::DW_AT_high_pc) {
                Some(AttributeValue::Addr(a)) => a,
                Some(AttributeValue::Udata(off)) => low_pc.saturating_add(off),
                Some(AttributeValue::Sdata(off)) if off >= 0 => low_pc.saturating_add(off as u64),
                Some(val) => dwarf.attr_address(unit, val).ok().flatten().unwrap_or(0),
                None => 0,
            };
            if (low_pc == 0 || high_pc <= low_pc)
                && let Ok(mut ranges) = dwarf.die_ranges(unit, &entry)
            {
                let pref_va = sym_va_by_name.get(&norm_name).copied();
                let mut first_range: Option<(u64, u64)> = None;
                let mut matched_range: Option<(u64, u64)> = None;
                while let Ok(Some(r)) = ranges.next() {
                    if r.begin != 0 && r.end > r.begin {
                        if first_range.is_none() {
                            first_range = Some((r.begin, r.end));
                        }
                        if pref_va.is_some_and(|sva| sva >= r.begin && sva < r.end) {
                            matched_range = Some((r.begin, r.end));
                            break;
                        }
                    }
                }
                if let Some((b, e)) = matched_range.or(first_range) {
                    low_pc = b;
                    high_pc = e;
                }
            }
            let returns_void = entry.attr_value(gimli::DW_AT_type).is_none();
            let is_noreturn = entry
                .attr_value(gimli::DW_AT_noreturn)
                .is_some_and(|v| matches!(v, AttributeValue::Flag(true)));
            let mut params = 0usize;
            let mut children = node.children();
            while let Some(child) = children
                .next()
                .map_err(|e| OracleError::BuildFailed(format!("gimli child: {e}")))?
            {
                if child.entry().tag() == gimli::DW_TAG_formal_parameter {
                    params += 1;
                }
            }
            if !name.is_empty() && low_pc != 0 && high_pc > low_pc {
                out.push(DebugFuncRecord {
                    name: norm_name,
                    start_va: low_pc,
                    end_va: high_pc,
                    param_count: params,
                    returns_void,
                    is_noreturn,
                });
            }
            return Ok(());
        }
    }

    let mut children = node.children();
    while let Some(child) = children
        .next()
        .map_err(|e| OracleError::BuildFailed(format!("gimli child: {e}")))?
    {
        collect_dwarf_subprograms(dwarf, unit, child, target, sym_va_by_name, out)?;
    }
    Ok(())
}

fn extract_pdb_functions(
    pdb_path: &Path,
    obj: &object::File<'_>,
) -> Result<Vec<DebugFuncRecord>, OracleError> {
    let image_base = obj.relative_address_base();
    let file = File::open(pdb_path).map_err(|e| OracleError::Io(pdb_path.to_path_buf(), e))?;
    let mut pdb =
        pdb2::PDB::open(file).map_err(|e| OracleError::BuildFailed(format!("pdb2 open: {e}")))?;

    let address_map = pdb
        .address_map()
        .map_err(|e| OracleError::BuildFailed(format!("pdb2 address_map: {e}")))?;
    let type_info = pdb
        .type_information()
        .map_err(|e| OracleError::BuildFailed(format!("pdb2 type_info: {e}")))?;
    let mut type_finder = type_info.finder();
    let mut type_iter = type_info.iter();
    while type_iter
        .next()
        .map_err(|e| OracleError::BuildFailed(format!("pdb2 type iter: {e}")))?
        .is_some()
    {
        type_finder.update(&type_iter);
    }

    let proc_sig_info = |type_idx: pdb2::TypeIndex| -> (usize, bool) {
        if let Ok(item) = type_finder.find(type_idx)
            && let Ok(TypeData::Procedure(pt)) = item.parse()
        {
            let returns_void = pt.return_type.is_none_or(|rt| rt.0 == 0x0003);
            return (pt.parameter_count as usize, returns_void);
        }
        (0, false)
    };

    let mut out = Vec::new();
    let mut seen = FxHashSet::default();

    let mut record_proc = |name: String,
                           offset: pdb2::PdbInternalSectionOffset,
                           len: u32,
                           type_idx: pdb2::TypeIndex| {
        if name.is_empty() || len == 0 {
            return;
        }
        if let Some(rva) = offset.to_rva(&address_map) {
            let start_va = image_base.wrapping_add(u64::from(rva.0));
            let end_va = start_va.saturating_add(u64::from(len));
            if seen.insert(start_va) {
                let (param_count, returns_void) = proc_sig_info(type_idx);
                out.push(DebugFuncRecord {
                    name,
                    start_va,
                    end_va,
                    param_count,
                    returns_void,
                    is_noreturn: false,
                });
            }
        }
    };

    if let Ok(global) = pdb.global_symbols() {
        let mut iter = global.iter();
        while let Ok(Some(sym)) = iter.next() {
            if let Ok(SymbolData::Procedure(p)) = sym.parse() {
                record_proc(
                    p.name.to_string().into_owned(),
                    p.offset,
                    p.len,
                    p.type_index,
                );
            }
        }
    }

    if let Ok(dbi) = pdb.debug_information()
        && let Ok(mut mods) = dbi.modules()
    {
        while let Ok(Some(module)) = mods.next() {
            if let Ok(Some(mod_info)) = pdb.module_info(&module)
                && let Ok(mut syms) = mod_info.symbols()
            {
                while let Ok(Some(sym)) = syms.next() {
                    if let Ok(SymbolData::Procedure(p)) = sym.parse() {
                        record_proc(
                            p.name.to_string().into_owned(),
                            p.offset,
                            p.len,
                            p.type_index,
                        );
                    }
                }
            }
        }
    }

    Ok(out)
}

#[derive(Clone)]
struct MemSection<'a> {
    va: u64,
    bytes: &'a [u8],
    executable: bool,
}

fn collect_section_slices<'a>(obj: &'a object::File<'a>) -> Vec<MemSection<'a>> {
    let mut out = Vec::new();
    for sec in obj.sections() {
        let va = sec.address();
        if va == 0 {
            continue;
        }
        if let Ok(bytes) = sec.data()
            && !bytes.is_empty()
        {
            let name = sec.name().unwrap_or("");
            let executable = sec.kind() == SectionKind::Text
                && name != "__stubs"
                && name != "__auth_stubs"
                && !name.starts_with(".plt");
            out.push(MemSection {
                va,
                bytes,
                executable,
            });
        }
    }
    out
}

fn read_sec_bytes<'a>(sections: &[MemSection<'a>], va: u64, len: usize) -> Option<&'a [u8]> {
    for sec in sections {
        let end = sec.va.saturating_add(sec.bytes.len() as u64);
        if va >= sec.va && va < end {
            let off = (va - sec.va) as usize;
            let avail = sec.bytes.len() - off;
            return Some(&sec.bytes[off..off + len.min(avail)]);
        }
    }
    None
}

fn is_exec(sections: &[MemSection<'_>], va: u64) -> bool {
    sections
        .iter()
        .any(|s| s.executable && va >= s.va && va < s.va.saturating_add(s.bytes.len() as u64))
}

#[allow(clippy::type_complexity)]
fn build_reference_cfg(
    target: CorpusTarget,
    sections: &[MemSection<'_>],
    start_va: u64,
    end_va: u64,
    va_to_name: &FxHashMap<u64, String>,
    noreturn_vas: &FxHashSet<u64>,
) -> (
    Vec<u64>,
    Vec<(u64, u64)>,
    Vec<RefBranchTruth>,
    Vec<RefCallTruth>,
) {
    let len = end_va.saturating_sub(start_va) as usize;
    let Some(bytes) = read_sec_bytes(sections, start_va, len) else {
        return (vec![start_va], Vec::new(), Vec::new(), Vec::new());
    };

    match target {
        CorpusTarget::Arm64MachO => {
            build_arm64_ref_cfg(sections, start_va, end_va, bytes, va_to_name, noreturn_vas)
        }
        CorpusTarget::X86_64Elf | CorpusTarget::X86_64Pe => {
            build_x64_ref_cfg(sections, start_va, end_va, bytes, va_to_name, noreturn_vas)
        }
    }
}

#[derive(Clone, Debug)]
enum RefTerm {
    Jump(u64),
    Cond {
        target: u64,
        fallthrough: u64,
        sign_kind: BranchSignKind,
        width_bits: u32,
        is_float: bool,
    },
    Switch(Vec<u64>),
    Ret,
    Trap,
    TailCall(u64),
}

#[derive(Clone, Debug)]
struct RefInsn {
    va: u64,
    next_va: u64,
    term: Option<RefTerm>,
    call_target: Option<u64>,
}

#[allow(clippy::type_complexity)]
fn build_arm64_ref_cfg(
    sections: &[MemSection<'_>],
    start_va: u64,
    end_va: u64,
    bytes: &[u8],
    va_to_name: &FxHashMap<u64, String>,
    noreturn_vas: &FxHashSet<u64>,
) -> (
    Vec<u64>,
    Vec<(u64, u64)>,
    Vec<RefBranchTruth>,
    Vec<RefCallTruth>,
) {
    let mut insns = Vec::with_capacity(bytes.len() / 4);
    let mut pages = [None::<u64>; 32];
    let mut mem_sources: [Option<(u64, u32, u8)>; 32] = [None; 32];
    let mut anchors: [Option<u64>; 32] = [None; 32];
    let mut last_cmp_width: u32 = 32;
    let mut last_cmp_float = false;
    let mut last_cmp_limit: [Option<u64>; 32] = [None; 32];

    for (idx, w) in bytes.chunks_exact(4).enumerate() {
        let va = start_va + (idx * 4) as u64;
        let next_va = va + 4;
        let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        let Ok(insn) = decode_word(word) else {
            insns.push(RefInsn {
                va,
                next_va,
                term: Some(RefTerm::Trap),
                call_target: None,
            });
            continue;
        };

        let mn = insn.mnemonic();
        let ops = insn.operands();
        let br = insn.at(va).branch();

        // Track simple page/anchor/jump-table state for reference switch discovery.
        match mn {
            ArmMnemonic::Adrp => {
                if let (Some(ArmOperand::Reg(rd)), Some(ArmOperand::Label { offset, pc })) =
                    (ops.first(), ops.get(1))
                {
                    let r = rd.reg.num() as usize;
                    if r < 31 {
                        pages[r] = Some(pc.target(va, *offset, 64));
                    }
                }
            }
            ArmMnemonic::Adr => {
                if let (Some(ArmOperand::Reg(rd)), Some(ArmOperand::Label { offset, pc })) =
                    (ops.first(), ops.get(1))
                {
                    let r = rd.reg.num() as usize;
                    if r < 31 {
                        let t = pc.target(va, *offset, 64);
                        anchors[r] = Some(t);
                        pages[r] = Some(t);
                    }
                }
            }
            ArmMnemonic::Add => {
                if let (
                    Some(ArmOperand::Reg(rd)),
                    Some(ArmOperand::Reg(rn)),
                    Some(ArmOperand::Imm { value, .. }),
                ) = (ops.first(), ops.get(1), ops.get(2))
                {
                    let d = rd.reg.num() as usize;
                    let n = rn.reg.num() as usize;
                    if d < 31
                        && n < 31
                        && let Some(base) = pages[n]
                    {
                        pages[d] = Some(base.wrapping_add_signed(*value));
                    }
                }
            }
            ArmMnemonic::Ldrb | ArmMnemonic::Ldrh | ArmMnemonic::Ldrsw | ArmMnemonic::Ldr => {
                if let (Some(ArmOperand::Reg(rd)), Some(ArmOperand::Mem(m))) =
                    (ops.first(), ops.get(1))
                {
                    let d = rd.reg.num() as usize;
                    let b = m.base.num() as usize;
                    if d < 31
                        && b < 31
                        && let Some(tbase) = pages[b]
                    {
                        let width = match mn {
                            ArmMnemonic::Ldrb => 1u32,
                            ArmMnemonic::Ldrh => 2,
                            ArmMnemonic::Ldrsw => 4,
                            _ => 8,
                        };
                        let idx_reg = match m.offset {
                            Offset::Reg { reg, .. } => reg.num(),
                            _ => 255,
                        };
                        mem_sources[d] = Some((tbase, width, idx_reg));
                    }
                }
            }
            ArmMnemonic::Mov => {
                if let (Some(ArmOperand::Reg(rd)), Some(ArmOperand::Reg(rn))) =
                    (ops.first(), ops.get(1))
                {
                    let d = rd.reg.num() as usize;
                    let n = rn.reg.num() as usize;
                    if d < 31 && n < 31 && last_cmp_limit[n].is_some() {
                        last_cmp_limit[d] = last_cmp_limit[n];
                    }
                }
            }
            ArmMnemonic::Cmp
            | ArmMnemonic::Cmn
            | ArmMnemonic::Subs
            | ArmMnemonic::Adds
            | ArmMnemonic::Tst => {
                last_cmp_float = false;
                if let Some(ArmOperand::Reg(r0)) = ops.first() {
                    last_cmp_width = if reg_is_64(r0.reg) { 64 } else { 32 };
                    if matches!(mn, ArmMnemonic::Cmp | ArmMnemonic::Subs)
                        && let Some(ArmOperand::Imm { value, .. }) = ops.get(1)
                        && *value >= 0
                    {
                        let r = r0.reg.num() as usize;
                        if r < 31 {
                            last_cmp_limit[r] = Some(*value as u64);
                        }
                    }
                }
            }
            ArmMnemonic::Fcmp | ArmMnemonic::Fcmpe => {
                last_cmp_float = true;
                if let Some(ArmOperand::Reg(r0)) = ops.first() {
                    last_cmp_width = if reg_is_64(r0.reg) { 64 } else { 32 };
                }
            }
            _ => {}
        }

        let mut call_target = None;
        let mut is_noreturn_call = false;
        let term = match br.kind {
            BranchKind::DirectCall => {
                if let Some(t) = br.target {
                    call_target = Some(t);
                    is_noreturn_call = noreturn_vas.contains(&t);
                }
                if is_noreturn_call {
                    Some(RefTerm::Trap)
                } else {
                    None
                }
            }
            BranchKind::Return => Some(RefTerm::Ret),
            BranchKind::Direct => {
                if let Some(t) = br.target {
                    if br.conditional {
                        let (sign_kind, width_bits) = match mn {
                            ArmMnemonic::Cbz | ArmMnemonic::Cbnz => {
                                let w = ops
                                    .first()
                                    .and_then(|o| match o {
                                        ArmOperand::Reg(r) => {
                                            Some(if reg_is_64(r.reg) { 64 } else { 32 })
                                        }
                                        _ => None,
                                    })
                                    .unwrap_or(32);
                                (BranchSignKind::Equality, w)
                            }
                            ArmMnemonic::Tbz | ArmMnemonic::Tbnz => {
                                let w = ops
                                    .first()
                                    .and_then(|o| match o {
                                        ArmOperand::Reg(r) => {
                                            Some(if reg_is_64(r.reg) { 64 } else { 32 })
                                        }
                                        _ => None,
                                    })
                                    .unwrap_or(32);
                                let bit = ops.get(1).and_then(|o| match o {
                                    ArmOperand::Imm { value, .. } => Some(*value),
                                    _ => None,
                                });
                                if (w == 32 && bit == Some(31)) || (w == 64 && bit == Some(63)) {
                                    (BranchSignKind::Signed, w)
                                } else {
                                    (BranchSignKind::Equality, w)
                                }
                            }
                            _ => {
                                let cond = ops.iter().find_map(|o| match o {
                                    ArmOperand::Cond(c) => Some(*c),
                                    _ => None,
                                });
                                let sk = match cond {
                                    Some(
                                        Cond::Lt
                                        | Cond::Le
                                        | Cond::Gt
                                        | Cond::Ge
                                        | Cond::Mi
                                        | Cond::Pl,
                                    ) => BranchSignKind::Signed,
                                    Some(Cond::Cc | Cond::Cs | Cond::Ls | Cond::Hi) => {
                                        BranchSignKind::Unsigned
                                    }
                                    _ => BranchSignKind::Equality,
                                };
                                (sk, last_cmp_width)
                            }
                        };
                        Some(RefTerm::Cond {
                            target: t,
                            fallthrough: next_va,
                            sign_kind,
                            width_bits,
                            is_float: last_cmp_float,
                        })
                    } else if t < start_va || t >= end_va || noreturn_vas.contains(&t) {
                        Some(RefTerm::TailCall(t))
                    } else {
                        Some(RefTerm::Jump(t))
                    }
                } else {
                    None
                }
            }
            BranchKind::Indirect => {
                // Attempt Mach-O jump table recovery from anchors + mem_sources.
                let targets = solve_arm64_ref_jt(
                    sections,
                    start_va,
                    end_va,
                    bytes,
                    idx,
                    &pages,
                    &anchors,
                    &mem_sources,
                    &last_cmp_limit,
                );
                if targets.is_empty() {
                    Some(RefTerm::Trap)
                } else {
                    Some(RefTerm::Switch(targets))
                }
            }
            _ => {
                if matches!(mn, ArmMnemonic::Brk | ArmMnemonic::Udf | ArmMnemonic::Hlt) {
                    Some(RefTerm::Trap)
                } else {
                    None
                }
            }
        };

        if matches!(
            br.kind,
            BranchKind::DirectCall | BranchKind::Direct | BranchKind::Indirect | BranchKind::Return
        ) && !br.conditional
        {
            pages = [None; 32];
            anchors = [None; 32];
        }

        insns.push(RefInsn {
            va,
            next_va,
            term,
            call_target,
        });
    }

    finalize_ref_cfg(start_va, end_va, &insns, va_to_name)
}

#[allow(clippy::too_many_arguments)]
fn solve_arm64_ref_jt(
    sections: &[MemSection<'_>],
    start_va: u64,
    end_va: u64,
    bytes: &[u8],
    br_idx: usize,
    _pages: &[Option<u64>; 32],
    _anchors: &[Option<u64>; 32],
    _mem_sources: &[Option<(u64, u32, u8)>; 32],
    _cmp_limits: &[Option<u64>; 32],
) -> Vec<u64> {
    // Scan backwards up to 12 instructions inside the function for `adr`/`adrp+add`/`ldrb|ldrh|ldrsw` + `cmp` bound.
    let mut table_va = None;
    let mut anchor_va = None;
    let mut entry_size = 0usize;
    let mut signed_entry = false;
    let mut shift = 0u32;
    let mut limit_count = None;

    let mut reg_pages = [None::<u64>; 32];
    let lo = br_idx.saturating_sub(24);
    for idx in lo..=br_idx {
        let va = start_va + (idx * 4) as u64;
        let w = &bytes[idx * 4..idx * 4 + 4];
        let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        let Ok(insn) = decode_word(word) else {
            continue;
        };
        let ops = insn.operands();
        match insn.mnemonic() {
            ArmMnemonic::Adrp => {
                if let (Some(ArmOperand::Reg(rd)), Some(ArmOperand::Label { offset, pc })) =
                    (ops.first(), ops.get(1))
                {
                    let r = rd.reg.num() as usize;
                    if r < 31 {
                        reg_pages[r] = Some(pc.target(va, *offset, 64));
                    }
                }
            }
            ArmMnemonic::Adr => {
                if let (Some(ArmOperand::Reg(rd)), Some(ArmOperand::Label { offset, pc })) =
                    (ops.first(), ops.get(1))
                {
                    let t = pc.target(va, *offset, 64);
                    let r = rd.reg.num() as usize;
                    if r < 31 {
                        reg_pages[r] = Some(t);
                    }
                    if t >= start_va && t < end_va {
                        anchor_va = Some(t);
                    } else {
                        table_va = Some(t);
                    }
                }
            }
            ArmMnemonic::Add => {
                if let (
                    Some(ArmOperand::Reg(_)),
                    Some(ArmOperand::Reg(rn)),
                    Some(ArmOperand::Imm { value, .. }),
                ) = (ops.first(), ops.get(1), ops.get(2))
                {
                    let n = rn.reg.num() as usize;
                    if n < 31
                        && let Some(base) = reg_pages[n]
                    {
                        let resolved = base.wrapping_add_signed(*value);
                        if !is_exec(sections, resolved) {
                            table_va = Some(resolved);
                        }
                    }
                } else if ops.len() >= 3 {
                    // `add x10, x10, x11, lsl #2`
                    if let Some(ArmOperand::Reg(rm)) = ops.get(2)
                        && let Some(m) = rm.modifier
                        && m.kind == ModifierKind::Lsl
                    {
                        shift = m.amount.unwrap_or(0);
                    }
                }
            }
            ArmMnemonic::Ldrb | ArmMnemonic::Ldrh | ArmMnemonic::Ldrsw => {
                if let Some(ArmOperand::Mem(m)) = ops.get(1) {
                    let b = m.base.num() as usize;
                    if b < 31
                        && let Some(tv) = reg_pages[b]
                    {
                        table_va = Some(tv);
                    }
                    match insn.mnemonic() {
                        ArmMnemonic::Ldrb => {
                            entry_size = 1;
                            signed_entry = false;
                        }
                        ArmMnemonic::Ldrh => {
                            entry_size = 2;
                            signed_entry = false;
                        }
                        ArmMnemonic::Ldrsw => {
                            entry_size = 4;
                            signed_entry = true;
                        }
                        _ => {}
                    }
                }
            }
            ArmMnemonic::Cmp | ArmMnemonic::Subs => {
                if let Some(ArmOperand::Imm { value, .. }) = ops.get(1)
                    && *value >= 1
                    && *value <= 512
                {
                    limit_count = Some((*value as usize) + 1);
                }
            }
            _ => {}
        }
    }

    let (Some(tva), Some(ava)) = (table_va, anchor_va.or(table_va)) else {
        return Vec::new();
    };
    if entry_size == 0 {
        return Vec::new();
    }
    let count = limit_count.unwrap_or(64).min(512);
    let Some(tbytes) = read_sec_bytes(sections, tva, count * entry_size) else {
        return Vec::new();
    };
    let mut targets = Vec::new();
    for i in 0..(tbytes.len() / entry_size).min(count) {
        let off = i * entry_size;
        let val: i64 = match (entry_size, signed_entry) {
            (1, false) => tbytes[off] as i64,
            (2, false) => u16::from_le_bytes([tbytes[off], tbytes[off + 1]]) as i64,
            (4, true) => i32::from_le_bytes([
                tbytes[off],
                tbytes[off + 1],
                tbytes[off + 2],
                tbytes[off + 3],
            ]) as i64,
            _ => break,
        };
        let target = ava.wrapping_add_signed(val.wrapping_shl(shift));
        if target >= start_va && target < end_va && (target & 3) == 0 {
            targets.push(target);
        } else if limit_count.is_none() {
            break;
        }
    }
    targets
}

#[allow(clippy::type_complexity)]
fn build_x64_ref_cfg(
    sections: &[MemSection<'_>],
    start_va: u64,
    end_va: u64,
    bytes: &[u8],
    va_to_name: &FxHashMap<u64, String>,
    noreturn_vas: &FxHashSet<u64>,
) -> (
    Vec<u64>,
    Vec<(u64, u64)>,
    Vec<RefBranchTruth>,
    Vec<RefCallTruth>,
) {
    let mut dec = Decoder::with_ip(64, bytes, start_va, DecoderOptions::NONE);
    let mut raw_insns = Vec::new();
    while dec.can_decode() {
        let insn = dec.decode();
        if insn.is_invalid() {
            break;
        }
        raw_insns.push(insn);
    }

    let mut insns = Vec::with_capacity(raw_insns.len());
    let mut last_cmp_width = 32u32;
    let mut last_cmp_float = false;

    for (idx, insn) in raw_insns.iter().enumerate() {
        let va = insn.ip();
        let next_va = insn.next_ip();
        let mn = insn.mnemonic();

        if matches!(
            mn,
            X64Mnemonic::Cmp
                | X64Mnemonic::Test
                | X64Mnemonic::Sub
                | X64Mnemonic::Add
                | X64Mnemonic::And
        ) {
            last_cmp_float = false;
            last_cmp_width = x64_insn_width(insn);
        } else if matches!(
            mn,
            X64Mnemonic::Ucomiss
                | X64Mnemonic::Ucomisd
                | X64Mnemonic::Comiss
                | X64Mnemonic::Comisd
                | X64Mnemonic::Vucomiss
                | X64Mnemonic::Vucomisd
                | X64Mnemonic::Vcomiss
                | X64Mnemonic::Vcomisd
        ) {
            last_cmp_float = true;
            last_cmp_width = if matches!(
                mn,
                X64Mnemonic::Ucomisd
                    | X64Mnemonic::Comisd
                    | X64Mnemonic::Vucomisd
                    | X64Mnemonic::Vcomisd
            ) {
                64
            } else {
                32
            };
        }

        let mut call_target = None;
        let mut is_noreturn_call = false;
        let term = match insn.flow_control() {
            FlowControl::Call => {
                let t = insn.near_branch_target();
                if t != 0 {
                    call_target = Some(t);
                    is_noreturn_call = noreturn_vas.contains(&t);
                }
                if is_noreturn_call {
                    Some(RefTerm::Trap)
                } else {
                    None
                }
            }
            FlowControl::Return => Some(RefTerm::Ret),
            FlowControl::UnconditionalBranch => {
                let t = insn.near_branch_target();
                if t != 0 {
                    if t < start_va || t >= end_va || noreturn_vas.contains(&t) {
                        Some(RefTerm::TailCall(t))
                    } else {
                        Some(RefTerm::Jump(t))
                    }
                } else {
                    Some(RefTerm::Trap)
                }
            }
            FlowControl::ConditionalBranch => {
                let t = insn.near_branch_target();
                let sign_kind = match insn.condition_code() {
                    ConditionCode::l
                    | ConditionCode::le
                    | ConditionCode::g
                    | ConditionCode::ge
                    | ConditionCode::s
                    | ConditionCode::ns => BranchSignKind::Signed,
                    ConditionCode::b | ConditionCode::be | ConditionCode::a | ConditionCode::ae => {
                        BranchSignKind::Unsigned
                    }
                    _ => BranchSignKind::Equality,
                };
                Some(RefTerm::Cond {
                    target: t,
                    fallthrough: next_va,
                    sign_kind,
                    width_bits: last_cmp_width,
                    is_float: last_cmp_float,
                })
            }
            FlowControl::IndirectBranch => {
                let targets = solve_x64_ref_jt(sections, start_va, end_va, &raw_insns, idx);
                if targets.is_empty() {
                    Some(RefTerm::Trap)
                } else {
                    Some(RefTerm::Switch(targets))
                }
            }
            FlowControl::Interrupt | FlowControl::Exception => Some(RefTerm::Trap),
            _ => None,
        };

        insns.push(RefInsn {
            va,
            next_va,
            term,
            call_target,
        });
    }

    finalize_ref_cfg(start_va, end_va, &insns, va_to_name)
}

fn solve_x64_ref_jt(
    sections: &[MemSection<'_>],
    start_va: u64,
    end_va: u64,
    raw_insns: &[iced_x86::Instruction],
    jmp_idx: usize,
) -> Vec<u64> {
    let mut table_va = None;
    let mut limit_count = None;
    let mut abs_ptr_table = false;
    let lo = jmp_idx.saturating_sub(20);
    for insn in &raw_insns[lo..=jmp_idx] {
        if insn.is_ip_rel_memory_operand() {
            let addr = insn.ip_rel_memory_address();
            if !is_exec(sections, addr) {
                table_va = Some(addr);
            }
        }
        if insn.mnemonic() == X64Mnemonic::Jmp
            && insn.op0_kind() == OpKind::Memory
            && !insn.is_ip_rel_memory_operand()
            && insn.memory_displacement64() != 0
        {
            let disp = insn.memory_displacement64();
            if !is_exec(sections, disp) {
                table_va = Some(disp);
                abs_ptr_table = true;
            }
        }
        if insn.mnemonic() == X64Mnemonic::Cmp && insn.op1_kind() == OpKind::Immediate8 {
            let v = u64::from(insn.immediate8());
            if (1..=512).contains(&v) {
                limit_count = Some((v as usize) + 1);
            }
        } else if insn.mnemonic() == X64Mnemonic::Cmp && insn.op1_kind() == OpKind::Immediate32 {
            let v = u64::from(insn.immediate32());
            if (1..=512).contains(&v) {
                limit_count = Some((v as usize) + 1);
            }
        }
    }
    let Some(tva) = table_va else {
        return Vec::new();
    };
    let count = limit_count.unwrap_or(64).min(512);
    let stride = if abs_ptr_table { 8 } else { 4 };
    let Some(tbytes) = read_sec_bytes(sections, tva, count * stride) else {
        return Vec::new();
    };
    let mut targets = Vec::new();
    for i in 0..(tbytes.len() / stride).min(count) {
        let off = i * stride;
        let target = if abs_ptr_table {
            u64::from_le_bytes(tbytes[off..off + 8].try_into().unwrap())
        } else {
            let rel = i32::from_le_bytes(tbytes[off..off + 4].try_into().unwrap()) as i64;
            tva.wrapping_add_signed(rel)
        };
        if target >= start_va && target < end_va {
            targets.push(target);
        } else if limit_count.is_none() {
            break;
        }
    }
    targets
}

fn x64_insn_width(insn: &iced_x86::Instruction) -> u32 {
    match insn.op0_kind() {
        OpKind::Register => {
            let sz = insn.op0_register().size() * 8;
            match sz {
                8 => 8,
                16 => 16,
                64 => 64,
                _ => 32,
            }
        }
        OpKind::Memory => (insn.memory_size().size() * 8).clamp(8, 64) as u32,
        _ => 32,
    }
}

#[allow(clippy::type_complexity)]
fn finalize_ref_cfg(
    start_va: u64,
    end_va: u64,
    insns: &[RefInsn],
    va_to_name: &FxHashMap<u64, String>,
) -> (
    Vec<u64>,
    Vec<(u64, u64)>,
    Vec<RefBranchTruth>,
    Vec<RefCallTruth>,
) {
    if insns.is_empty() {
        return (vec![start_va], Vec::new(), Vec::new(), Vec::new());
    }
    let valid_vas: FxHashSet<u64> = insns.iter().map(|i| i.va).collect();
    let mut leaders = FxHashSet::default();
    leaders.insert(insns[0].va);

    for (idx, insn) in insns.iter().enumerate() {
        let is_term = match &insn.term {
            Some(RefTerm::Jump(t)) => {
                if valid_vas.contains(t) {
                    leaders.insert(*t);
                }
                true
            }
            Some(RefTerm::Cond { target, .. }) => {
                if valid_vas.contains(target) {
                    leaders.insert(*target);
                }
                true
            }
            Some(RefTerm::Switch(ts)) => {
                for &t in ts {
                    if valid_vas.contains(&t) {
                        leaders.insert(t);
                    }
                }
                true
            }
            Some(RefTerm::Ret | RefTerm::Trap | RefTerm::TailCall(_)) => true,
            _ => false,
        };
        if is_term
            && let Some(next) = insns.get(idx + 1)
            && next.va < end_va
        {
            leaders.insert(next.va);
        }
    }

    // Build basic blocks mapped by start VA.
    struct Block<'a> {
        start_va: u64,
        insns: &'a [RefInsn],
        succs: Vec<u64>,
    }

    let mut blocks = Vec::new();
    let mut start_idx = 0usize;
    for i in 1..insns.len() {
        if leaders.contains(&insns[i].va) {
            blocks.push(Block {
                start_va: insns[start_idx].va,
                insns: &insns[start_idx..i],
                succs: Vec::new(),
            });
            start_idx = i;
        }
    }
    blocks.push(Block {
        start_va: insns[start_idx].va,
        insns: &insns[start_idx..],
        succs: Vec::new(),
    });

    let va_to_block: FxHashMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_va, i))
        .collect();

    // Identify compiler stack-canary fail blocks (`__stack_chk_fail`) and rewrite incoming
    // canary-guard branches into unconditional jumps so synthetic canary blocks are excluded
    // consistently with `binstudio-ir::strip_stack_canary`.
    let mut chk_fail_vas: FxHashSet<u64> = FxHashSet::default();
    for b in &blocks {
        let calls_chk_fail = b.insns.iter().any(|insn| {
            insn.call_target.is_some_and(|t| {
                va_to_name
                    .get(&t)
                    .is_some_and(|n| n.contains("stack_chk_fail"))
            })
        });
        if calls_chk_fail {
            chk_fail_vas.insert(b.start_va);
        }
    }
    let mut sanitized_cond_jumps: FxHashMap<u64, u64> = FxHashMap::default();

    for i in 0..blocks.len() {
        let last = blocks[i].insns.last().unwrap();
        let next_b = blocks.get(i + 1).map(|b| b.start_va);
        match &last.term {
            Some(RefTerm::Jump(t)) => {
                if va_to_block.contains_key(t) {
                    blocks[i].succs.push(*t);
                }
            }
            Some(RefTerm::Cond {
                target,
                fallthrough,
                ..
            }) => {
                let t_chk = chk_fail_vas.contains(target);
                let f_chk = chk_fail_vas.contains(fallthrough);
                if t_chk && !f_chk && va_to_block.contains_key(fallthrough) {
                    blocks[i].succs.push(*fallthrough);
                    sanitized_cond_jumps.insert(last.va, *fallthrough);
                } else if f_chk && !t_chk && va_to_block.contains_key(target) {
                    blocks[i].succs.push(*target);
                    sanitized_cond_jumps.insert(last.va, *target);
                } else {
                    if va_to_block.contains_key(target) {
                        blocks[i].succs.push(*target);
                    }
                    if va_to_block.contains_key(fallthrough) && *fallthrough != *target {
                        blocks[i].succs.push(*fallthrough);
                    }
                }
            }
            Some(RefTerm::Switch(ts)) => {
                for &t in ts {
                    if va_to_block.contains_key(&t) && !blocks[i].succs.contains(&t) {
                        blocks[i].succs.push(t);
                    }
                }
            }
            Some(RefTerm::Ret | RefTerm::Trap | RefTerm::TailCall(_)) => {}
            None => {
                if let Some(nb) = next_b
                    && nb == last.next_va
                {
                    blocks[i].succs.push(nb);
                }
            }
        }
    }

    // BFS from entry block 0 so trailing padding / unreachable islands aren't counted.
    let mut visited = FxHashSet::default();
    let mut queue = std::collections::VecDeque::new();
    visited.insert(0usize);
    queue.push_back(0usize);
    while let Some(bi) = queue.pop_front() {
        for &sva in &blocks[bi].succs {
            if let Some(&si) = va_to_block.get(&sva)
                && visited.insert(si)
            {
                queue.push_back(si);
            }
        }
    }

    let mut ref_block_vas = Vec::new();
    let mut ref_edges = Vec::new();
    let mut ref_branches = Vec::new();
    let mut ref_calls = Vec::new();

    for (bi, b) in blocks.iter().enumerate() {
        if !visited.contains(&bi) {
            continue;
        }
        ref_block_vas.push(b.start_va);
        for &sva in &b.succs {
            ref_edges.push((b.start_va, sva));
        }
        for insn in b.insns {
            if let Some(callee_va) = insn.call_target {
                let callee_name = va_to_name
                    .get(&callee_va)
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{callee_va:x}"));
                ref_calls.push(RefCallTruth {
                    site_va: insn.va,
                    callee_va,
                    callee_name,
                    is_tail: false,
                });
            }
            match &insn.term {
                Some(RefTerm::TailCall(t)) => {
                    let callee_name = va_to_name
                        .get(t)
                        .cloned()
                        .unwrap_or_else(|| format!("sub_{t:x}"));
                    ref_calls.push(RefCallTruth {
                        site_va: insn.va,
                        callee_va: *t,
                        callee_name,
                        is_tail: true,
                    });
                }
                Some(RefTerm::Cond {
                    sign_kind,
                    width_bits,
                    is_float: false,
                    ..
                }) if !sanitized_cond_jumps.contains_key(&insn.va) => {
                    ref_branches.push(RefBranchTruth {
                        branch_va: insn.va,
                        kind: *sign_kind,
                        width_bits: *width_bits,
                    });
                }
                _ => {}
            }
        }
    }

    let _ = Register::RAX;
    (ref_block_vas, ref_edges, ref_branches, ref_calls)
}

fn normalize_sym_name(raw: &str, target: CorpusTarget) -> String {
    let stripped = if target == CorpusTarget::Arm64MachO {
        raw.strip_prefix('_').unwrap_or(raw)
    } else {
        raw
    };
    stripped
        .split('!')
        .next_back()
        .unwrap_or(stripped)
        .split('@')
        .next()
        .unwrap_or(stripped)
        .to_string()
}

fn is_non_corpus_runtime_sym(name: &str) -> bool {
    matches!(
        name,
        "_start"
            | "_init"
            | "_fini"
            | "deregister_tm_clones"
            | "register_tm_clones"
            | "__do_global_dtors_aux"
            | "__do_global_ctors_aux"
            | "frame_dummy"
            | "__libc_csu_init"
            | "__libc_csu_fini"
    ) || name.ends_with(".cold")
        || name.contains(".part.")
}

fn is_known_noreturn_name(name: &str) -> bool {
    matches!(
        name,
        "abort"
            | "_exit"
            | "exit"
            | "quick_exit"
            | "__assert_fail"
            | "__assert_rtn"
            | "__stack_chk_fail"
            | "longjmp"
            | "oracle_fatal"
            | "sw_abort_helper"
    )
}

fn reg_is_64(reg: Reg) -> bool {
    match reg {
        Reg::X(_) | Reg::XSp(_) | Reg::D(_) | Reg::Q(_) | Reg::V(_) => true,
        Reg::WX(r) => r.is_64(),
        Reg::WXSp(r) => r.is_64(),
        _ => false,
    }
}

pub fn find_clang_binary() -> String {
    for cand in ["clang", "cc"] {
        if Command::new(cand).arg("--version").output().is_ok() {
            return cand.to_string();
        }
    }
    "clang".to_string()
}
