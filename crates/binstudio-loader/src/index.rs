//! Compact flat CSR `BinaryIndex` and 4-stage parallel indexer.

use std::borrow::Cow;
use std::fs::File;
use std::ops::Range;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;

use exarmo_aarch64::{
    BranchKind, Mnemonic as ArmMnemonic, Offset, Operand as ArmOperand, decode_word,
};
use iced_x86::{
    Decoder as X64Decoder, DecoderOptions as X64Opts, FlowControl, Mnemonic as X64Mnemonic,
};
use memchr::memchr;
use memmap2::Mmap;
use parking_lot::RwLock;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::demangle::{SymbolLang, demangle_symbol, detect_symbol_lang};
use crate::disasm::{DecodedInsn, disassemble_slice};
use crate::format::{
    BinaryArch, BinaryFormat, FatSliceInfo, ImportStub, LoaderMetrics, ParsedBinary, SectionRecord,
    SeedSource, parse_binary,
};
use crate::{LoadOptions, LoaderError};

/// Compact function identifier indexing into `BinaryIndex::functions`.
pub type FuncId = u32;

/// Virtual or relative virtual address.
pub type Rva = u64;

/// Low 8 bits of `FunctionRecord::flags` encode `SeedSource`.
pub const FUNC_FLAG_SOURCE_MASK: u32 = 0x00ff;

/// Bit indicating the function contains at least one string reference.
pub const FUNC_FLAG_HAS_STRINGS: u32 = 1 << 16;

/// External call target marker bit inside `BinaryIndex::func_out_targets`.
pub const EXTERNAL_TARGET_BIT: u32 = 0x8000_0000;

/// Classification of a binary cross-reference edge.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XrefKind {
    Call = 1,
    Jump = 2,
    CondJump = 3,
    DataRead = 4,
    DataWrite = 5,
    AddrOf = 6,
}

impl XrefKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Call),
            2 => Some(Self::Jump),
            3 => Some(Self::CondJump),
            4 => Some(Self::DataRead),
            5 => Some(Self::DataWrite),
            6 => Some(Self::AddrOf),
            _ => None,
        }
    }
}

/// Exactly 16 bytes (4 per 64-byte cache line), zero heap allocations.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Xref {
    /// Lower 56 bits: `from_va`, upper 8 bits: `XrefKind`.
    pub from_packed: u64,
    pub to_va: u64,
}

const _: () = assert!(core::mem::size_of::<Xref>() == 16);

impl Xref {
    #[inline]
    pub fn new(from_va: u64, kind: XrefKind, to_va: u64) -> Self {
        let packed = (from_va & 0x00ff_ffff_ffff_ffff) | ((kind as u64) << 56);
        Self {
            from_packed: packed,
            to_va,
        }
    }

    #[inline]
    pub fn from_va(self) -> u64 {
        self.from_packed & 0x00ff_ffff_ffff_ffff
    }

    #[inline]
    pub fn kind(self) -> Option<XrefKind> {
        XrefKind::from_u8((self.from_packed >> 56) as u8)
    }
}

/// Exactly 32 bytes; raw symbol name lives in `BinaryIndex::string_arena`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FunctionRecord {
    pub start_va: u64,
    pub end_va: u64,
    pub name_off: u32,
    pub name_len: u32,
    pub flags: u32,
    pub block_hint: u32,
}

const _: () = assert!(core::mem::size_of::<FunctionRecord>() == 32);

impl FunctionRecord {
    #[inline]
    pub fn size(self) -> u64 {
        self.end_va.saturating_sub(self.start_va)
    }

    #[inline]
    pub fn has_strings(self) -> bool {
        (self.flags & FUNC_FLAG_HAS_STRINGS) != 0
    }

    #[inline]
    pub fn seed_source(self) -> Option<SeedSource> {
        SeedSource::from_u8((self.flags & FUNC_FLAG_SOURCE_MASK) as u8)
    }
}

/// Exactly 16 bytes; references string bytes directly inside mapped binary.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct StringRef {
    pub va: u64,
    pub file_off: u32,
    pub len_and_enc: u32,
}

const _: () = assert!(core::mem::size_of::<StringRef>() == 16);

impl StringRef {
    #[inline]
    pub fn len(self) -> usize {
        (self.len_and_enc & 0x0fff_ffff) as usize
    }

    #[inline]
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }
}

/// Stage-by-stage cold-load timing measurements in milliseconds.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IndexTimings {
    pub stage0_ms: f64,
    pub stage1_ms: f64,
    pub stage2_ms: f64,
    pub stage3_ms: f64,
    pub total_ms: f64,
}

/// Quantitative counts emitted after parallel binary indexing.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IndexStats {
    pub file_bytes: usize,
    pub code_bytes: usize,
    pub inst_count: usize,
    pub function_count: usize,
    pub discovered_extra_funcs: usize,
    pub string_count: usize,
    pub xref_count: usize,
    pub call_xref_count: usize,
    pub string_xref_count: usize,
    pub adrp_count: usize,
    pub adrp_resolved_count: usize,
}

#[derive(Debug)]
enum BackingData {
    Mmap(Mmap),
    Owned(Vec<u8>),
}

impl BackingData {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            BackingData::Mmap(m) => m,
            BackingData::Owned(v) => v,
        }
    }
}

/// Immutable, thread-safe flat CSR index produced once per loaded binary.
pub struct BinaryIndex {
    pub binary_sha256: [u8; 32],
    pub format: BinaryFormat,
    pub arch: BinaryArch,
    pub is_arm64e: bool,
    pub image_base: u64,
    pub entry_va: u64,
    pub fat_slices: Vec<FatSliceInfo>,
    pub sections: Vec<SectionRecord>,
    pub functions: Vec<FunctionRecord>,
    pub strings: Vec<StringRef>,
    pub xrefs_by_to: Vec<Xref>,
    pub func_out_offsets: Vec<u32>,
    pub func_out_targets: Vec<u32>,
    pub func_in_offsets: Vec<u32>,
    pub func_in_callers: Vec<u32>,
    pub external_names: Vec<String>,
    pub string_arena: Vec<u8>,
    pub import_stubs: FxHashMap<u64, ImportStub>,
    pub imports_by_got_va: FxHashMap<u64, String>,
    /// Mach-O chained rebases: the address of each pointer and the address dyld stores there
    /// (before sliding). In the file, such a pointer holds a chain entry.
    pub rebases_by_va: FxHashMap<u64, u64>,
    pub pdb_path: Option<String>,
    pub metrics: LoaderMetrics,
    pub timings: IndexTimings,
    pub stats: IndexStats,
    backing: BackingData,
    slice_range: Range<usize>,
    demangle_cache: RwLock<FxHashMap<FuncId, String>>,
    noreturn_import_vas: OnceLock<FxHashSet<u64>>,
}

impl std::fmt::Debug for BinaryIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BinaryIndex")
            .field("format", &self.format)
            .field("arch", &self.arch)
            .field("image_base", &self.image_base)
            .field("functions", &self.functions.len())
            .field("strings", &self.strings.len())
            .field("xrefs", &self.xrefs_by_to.len())
            .finish()
    }
}

impl BinaryIndex {
    /// Opens, maps, and parses container headers/sections/symbols without instruction scanning.
    pub fn parse_headers_only(path: &Path, opts: &LoadOptions) -> Result<Self, LoaderError> {
        let total_t0 = Instant::now();
        let t0 = Instant::now();
        let backing = open_backing(path, opts.no_mmap)?;
        let built = {
            let raw = backing.as_slice();
            let parsed = parse_binary(raw, opts.pdb_path.as_deref())?;
            let stage0_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let t1 = Instant::now();
            let (functions, string_arena, _) = build_initial_functions(&parsed);
            let stage1_ms = t1.elapsed().as_secs_f64() * 1000.0;
            let code_bytes: usize = parsed.exec_sections.iter().map(|s| s.bytes.len()).sum();
            let total_ms = total_t0.elapsed().as_secs_f64() * 1000.0;
            let stats = IndexStats {
                file_bytes: raw.len(),
                code_bytes,
                function_count: functions.len(),
                ..IndexStats::default()
            };
            let timings = IndexTimings {
                stage0_ms,
                stage1_ms,
                stage2_ms: 0.0,
                stage3_ms: 0.0,
                total_ms,
            };
            let ParsedBinary {
                format,
                arch,
                is_arm64e,
                image_base,
                entry_va,
                fat_slices,
                slice_range,
                sections,
                import_stubs,
                imports_by_got_va,
                rebases_by_va,
                pdb_path,
                metrics,
                ..
            } = parsed;
            let n_funcs = functions.len();
            BuiltIndexParts {
                binary_sha256: [0u8; 32],
                format,
                arch,
                is_arm64e,
                image_base,
                entry_va,
                fat_slices,
                sections,
                functions,
                strings: Vec::new(),
                xrefs_by_to: Vec::new(),
                func_out_offsets: vec![0u32; n_funcs + 1],
                func_out_targets: Vec::new(),
                func_in_offsets: vec![0u32; n_funcs + 1],
                func_in_callers: Vec::new(),
                external_names: Vec::new(),
                string_arena,
                import_stubs,
                imports_by_got_va,
                rebases_by_va,
                pdb_path,
                metrics,
                timings,
                stats,
                slice_range,
            }
        };
        Ok(built.into_index(backing))
    }

    /// Opens, maps, parses, and parallel-indexes a binary from disk.
    pub fn open(path: &Path, opts: &LoadOptions) -> Result<Self, LoaderError> {
        let total_t0 = Instant::now();
        let t0 = Instant::now();
        let backing = open_backing(path, opts.no_mmap)?;
        let built = {
            let raw = backing.as_slice();
            let parsed = parse_binary(raw, opts.pdb_path.as_deref())?;
            let stage0_ms = t0.elapsed().as_secs_f64() * 1000.0;
            build_index_parts(raw, parsed, raw.len(), stage0_ms, total_t0)
        };
        Ok(built.into_index(backing))
    }

    /// Parses and parallel-indexes an owned binary buffer in memory.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, LoaderError> {
        let total_t0 = Instant::now();
        let t0 = Instant::now();
        let backing = BackingData::Owned(bytes);
        let built = {
            let raw = backing.as_slice();
            let parsed = parse_binary(raw, None)?;
            let stage0_ms = t0.elapsed().as_secs_f64() * 1000.0;
            build_index_parts(raw, parsed, raw.len(), stage0_ms, total_t0)
        };
        Ok(built.into_index(backing))
    }

    /// Lowercase hex SHA-256 of the entire backing file.
    pub fn sha256_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for b in self.binary_sha256 {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    /// Canonical `arch-format` display label (e.g. `"arm64-macho"`).
    pub fn arch_label(&self) -> String {
        let a = match self.arch {
            BinaryArch::Arm64 if self.is_arm64e => "arm64e",
            BinaryArch::Arm64 => "arm64",
            BinaryArch::X86_64 => "x86_64",
        };
        let f = match self.format {
            BinaryFormat::MachO => "macho",
            BinaryFormat::Elf => "elf",
            BinaryFormat::Pe => "pe",
        };
        format!("{a}-{f}")
    }

    /// Bytes of the active architecture slice (handles FAT Mach-O transparently).
    #[inline]
    pub fn slice_bytes(&self) -> &[u8] {
        let raw = self.backing.as_slice();
        raw.get(self.slice_range.clone()).unwrap_or(raw)
    }

    /// The import stubs and GOT slots whose symbol `is_noreturn` accepts. The set depends only on
    /// the binary, so it is computed on the first call and kept; every call must pass the same
    /// predicate. Decompiling a function asks for it, and scanning every import each time made
    /// the decompile time grow with the number of imports (#76).
    pub fn noreturn_import_vas(&self, is_noreturn: fn(&str) -> bool) -> &FxHashSet<u64> {
        self.noreturn_import_vas.get_or_init(|| {
            let stubs = self
                .import_stubs
                .iter()
                .filter(|(_, stub)| is_noreturn(&stub.symbol_name))
                .map(|(&va, _)| va);
            let got = self
                .imports_by_got_va
                .iter()
                .filter(|(_, sym)| is_noreturn(sym))
                .map(|(&va, _)| va);
            stubs.chain(got).collect()
        })
    }

    /// Raw (undemangled) symbol name stored in `string_arena`.
    #[inline]
    pub fn raw_function_name(&self, id: FuncId) -> &str {
        let Some(f) = self.functions.get(id as usize) else {
            return "";
        };
        let start = f.name_off as usize;
        let end = start.saturating_add(f.name_len as usize);
        self.string_arena
            .get(start..end)
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("")
    }

    /// Lazy demangled symbol name for `id` (zero-allocation for plain C names; cached once per mangled symbol).
    pub fn display_function_name(&self, id: FuncId) -> Cow<'_, str> {
        let raw = self.raw_function_name(id);
        if raw.is_empty() || detect_symbol_lang(raw) == SymbolLang::Plain {
            return Cow::Borrowed(raw);
        }
        if let Some(cached) = self.demangle_cache.read().get(&id).cloned() {
            return Cow::Owned(cached);
        }
        let demangled = demangle_symbol(raw);
        self.demangle_cache.write().insert(id, demangled.clone());
        Cow::Owned(demangled)
    }

    /// Returns function record by `FuncId`.
    #[inline]
    pub fn function_by_id(&self, id: FuncId) -> Option<&FunctionRecord> {
        self.functions.get(id as usize)
    }

    /// Binary search for function starting exactly at `va`.
    pub fn function_by_va(&self, va: u64) -> Option<(FuncId, &FunctionRecord)> {
        let idx = self.functions.partition_point(|f| f.start_va < va);
        let f = self.functions.get(idx)?;
        (f.start_va == va).then_some((idx as FuncId, f))
    }

    /// Binary search for function whose range `[start_va, end_va)` contains `va`.
    pub fn find_function(&self, va: u64) -> Option<FuncId> {
        let idx = self.functions.partition_point(|f| f.start_va <= va);
        if idx == 0 {
            return None;
        }
        let f = &self.functions[idx - 1];
        if va < f.end_va {
            Some((idx - 1) as FuncId)
        } else {
            None
        }
    }

    /// Returns direct callee targets (`FuncId` if bit 31 clear, else `EXTERNAL_TARGET_BIT | ext_idx`).
    pub fn callees_of(&self, id: FuncId) -> &[u32] {
        let i = id as usize;
        if i + 1 >= self.func_out_offsets.len() {
            return &[];
        }
        let start = self.func_out_offsets[i] as usize;
        let end = self.func_out_offsets[i + 1] as usize;
        &self.func_out_targets[start..end]
    }

    /// Returns caller `FuncId`s referencing `id`.
    pub fn callers_of(&self, id: FuncId) -> &[FuncId] {
        let i = id as usize;
        if i + 1 >= self.func_in_offsets.len() {
            return &[];
        }
        let start = self.func_in_offsets[i] as usize;
        let end = self.func_in_offsets[i + 1] as usize;
        &self.func_in_callers[start..end]
    }

    /// O(log N) range slice of incoming xrefs targeting `target_va`.
    pub fn xrefs_to(&self, target_va: u64) -> &[Xref] {
        let lo = self.xrefs_by_to.partition_point(|x| x.to_va < target_va);
        let hi = self.xrefs_by_to.partition_point(|x| x.to_va <= target_va);
        &self.xrefs_by_to[lo..hi]
    }

    /// Computes outgoing xrefs emitted from a single function on demand.
    pub fn scan_function_xrefs(&self, func_id: FuncId) -> Vec<Xref> {
        let Some(rec) = self.function_by_id(func_id) else {
            return Vec::new();
        };
        let len = rec.size() as usize;
        let Some(bytes) = self.read_bytes_at_va(rec.start_va, len) else {
            return Vec::new();
        };
        let mut xrefs = Vec::new();
        let mut calls = Vec::new();
        let mut insts = 0usize;
        let mut adrp_count = 0usize;
        let mut adrp_resolved = 0usize;
        match self.arch {
            BinaryArch::Arm64 => scan_arm64_func(
                &self.import_stubs,
                rec.start_va,
                rec.end_va,
                bytes,
                &mut xrefs,
                &mut calls,
                &mut insts,
                &mut adrp_count,
                &mut adrp_resolved,
            ),
            BinaryArch::X86_64 => scan_x86_64_func(
                &self.import_stubs,
                rec.start_va,
                rec.end_va,
                bytes,
                &mut xrefs,
                &mut calls,
                &mut insts,
            ),
        }
        xrefs
    }

    /// Reads the UTF-8/ASCII text of a `StringRef` directly from the backing slice.
    pub fn string_value(&self, s: &StringRef) -> Option<&str> {
        let slice = self.slice_bytes();
        let start = s.file_off as usize;
        let end = start.saturating_add(s.len());
        let bytes = slice.get(start..end)?;
        std::str::from_utf8(bytes).ok()
    }

    /// Reads up to `max_len` mapped bytes starting at virtual address `va`.
    pub fn read_bytes_at_va(&self, va: u64, max_len: usize) -> Option<&[u8]> {
        let slice = self.slice_bytes();
        for sec in &self.sections {
            if va >= sec.va && va < sec.va.saturating_add(sec.file_size as u64) {
                let rel = (va - sec.va) as usize;
                let file_start = sec.file_off.saturating_add(rel);
                let avail = sec.file_size.saturating_sub(rel);
                let take = max_len.min(avail);
                let file_end = file_start.saturating_add(take);
                if file_end <= slice.len() {
                    return Some(&slice[file_start..file_end]);
                }
            }
        }
        None
    }

    /// Reads a printable NUL-terminated C string at `va`.
    pub fn read_cstring_at_va(&self, va: u64) -> Option<String> {
        let bytes = self.read_bytes_at_va(va, 512)?;
        let nul = memchr(0, bytes)?;
        if nul == 0 {
            return None;
        }
        let s = std::str::from_utf8(&bytes[..nul]).ok()?;
        if s.bytes()
            .all(|b| (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\t' || b == b'\r')
        {
            Some(s.to_string())
        } else {
            None
        }
    }

    /// Resolves an import stub, function name, or GOT entry at `va`.
    pub fn resolve_symbol(&self, va: u64) -> Option<Cow<'_, str>> {
        if let Some(stub) = self.import_stubs.get(&va) {
            return Some(Cow::Borrowed(&stub.symbol_name));
        }
        if let Some((id, _)) = self.function_by_va(va) {
            return Some(Cow::Borrowed(self.raw_function_name(id)));
        }
        if let Some(got_name) = self.imports_by_got_va.get(&va) {
            return Some(Cow::Borrowed(got_name));
        }
        None
    }

    /// Returns true if `va` falls inside any executable section.
    pub fn is_exec_va(&self, va: u64) -> bool {
        self.sections
            .iter()
            .any(|s| s.executable && va >= s.va && va < s.va.saturating_add(s.virtual_size))
    }

    /// Returns true if `va` falls inside any mapped section.
    pub fn is_valid_va(&self, va: u64) -> bool {
        self.sections
            .iter()
            .any(|s| va >= s.va && va < s.va.saturating_add(s.virtual_size.max(s.file_size as u64)))
    }

    /// Disassembles `[start_va, end_va)` up to `max_insns` instructions.
    pub fn disassemble_range(
        &self,
        start_va: u64,
        end_va: u64,
        max_insns: usize,
    ) -> Vec<DecodedInsn> {
        let len = end_va.saturating_sub(start_va) as usize;
        if len == 0 {
            return Vec::new();
        }
        let Some(bytes) = self.read_bytes_at_va(start_va, len) else {
            return Vec::new();
        };
        disassemble_slice(self.arch, start_va, bytes, max_insns)
    }

    /// Disassembles function `id` up to `max_insns` instructions.
    pub fn disassemble_function(&self, id: FuncId, max_insns: usize) -> Vec<DecodedInsn> {
        let Some(rec) = self.function_by_id(id) else {
            return Vec::new();
        };
        self.disassemble_range(rec.start_va, rec.end_va, max_insns)
    }
}

fn open_backing(path: &Path, no_mmap: bool) -> Result<BackingData, LoaderError> {
    let meta = std::fs::metadata(path).map_err(|source| LoaderError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if no_mmap || meta.len() < 16 * 1024 * 1024 {
        let bytes = std::fs::read(path).map_err(|source| LoaderError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(BackingData::Owned(bytes))
    } else {
        let file = File::open(path).map_err(|source| LoaderError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mmap = unsafe { Mmap::map(&file) }.map_err(|source| LoaderError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        #[cfg(unix)]
        let _ = mmap.advise(memmap2::Advice::WillNeed);
        Ok(BackingData::Mmap(mmap))
    }
}

struct BuiltIndexParts {
    binary_sha256: [u8; 32],
    format: BinaryFormat,
    arch: BinaryArch,
    is_arm64e: bool,
    image_base: u64,
    entry_va: u64,
    fat_slices: Vec<FatSliceInfo>,
    sections: Vec<SectionRecord>,
    functions: Vec<FunctionRecord>,
    strings: Vec<StringRef>,
    xrefs_by_to: Vec<Xref>,
    func_out_offsets: Vec<u32>,
    func_out_targets: Vec<u32>,
    func_in_offsets: Vec<u32>,
    func_in_callers: Vec<u32>,
    external_names: Vec<String>,
    string_arena: Vec<u8>,
    import_stubs: FxHashMap<u64, ImportStub>,
    imports_by_got_va: FxHashMap<u64, String>,
    rebases_by_va: FxHashMap<u64, u64>,
    pdb_path: Option<String>,
    metrics: LoaderMetrics,
    timings: IndexTimings,
    stats: IndexStats,
    slice_range: Range<usize>,
}

impl BuiltIndexParts {
    fn into_index(self, backing: BackingData) -> BinaryIndex {
        BinaryIndex {
            binary_sha256: self.binary_sha256,
            format: self.format,
            arch: self.arch,
            is_arm64e: self.is_arm64e,
            image_base: self.image_base,
            entry_va: self.entry_va,
            fat_slices: self.fat_slices,
            sections: self.sections,
            functions: self.functions,
            strings: self.strings,
            xrefs_by_to: self.xrefs_by_to,
            func_out_offsets: self.func_out_offsets,
            func_out_targets: self.func_out_targets,
            func_in_offsets: self.func_in_offsets,
            func_in_callers: self.func_in_callers,
            external_names: self.external_names,
            string_arena: self.string_arena,
            import_stubs: self.import_stubs,
            imports_by_got_va: self.imports_by_got_va,
            rebases_by_va: self.rebases_by_va,
            pdb_path: self.pdb_path,
            metrics: self.metrics,
            timings: self.timings,
            stats: self.stats,
            backing,
            slice_range: self.slice_range,
            demangle_cache: RwLock::new(FxHashMap::default()),
            noreturn_import_vas: OnceLock::new(),
        }
    }
}

fn build_index_parts(
    raw: &[u8],
    parsed: ParsedBinary<'_>,
    file_bytes: usize,
    stage0_ms: f64,
    total_t0: Instant,
) -> BuiltIndexParts {
    // Stage 1: build sorted FunctionRecord table (lazy demangling: raw names only!),
    // scan strings via memchr, and compute SHA-256 concurrently.
    let t1 = Instant::now();
    let (sha_digest, ((mut functions, mut string_arena, existing_starts), strings)) = rayon::join(
        || -> [u8; 32] { Sha256::digest(raw).into() },
        || {
            rayon::join(
                || build_initial_functions(&parsed),
                || extract_strings(&parsed),
            )
        },
    );
    let stage1_ms = t1.elapsed().as_secs_f64() * 1000.0;

    // Stage 2 & 3: parallel decode + transitive call-target discovery fixpoint (up to 8 passes).
    let t2 = Instant::now();
    let (mut batch_xrefs, mut batch_calls, mut inst_count, mut adrp_count, mut adrp_resolved_count) =
        scan_functions_parallel(&parsed, &functions);
    let stage2_ms = t2.elapsed().as_secs_f64() * 1000.0;

    let t3 = Instant::now();
    let mut existing_starts = existing_starts;
    let mut discovered_extra_funcs = 0usize;
    for _pass in 0..8 {
        let mut new_targets = Vec::new();
        for targets in &batch_calls {
            for &target in targets {
                if !existing_starts.contains(&target)
                    && !parsed.import_stubs.contains_key(&target)
                    && parsed.is_exec_va(target)
                    && existing_starts.insert(target)
                {
                    new_targets.push(target);
                }
            }
        }
        if new_targets.is_empty() {
            break;
        }
        discovered_extra_funcs += new_targets.len();
        for target in new_targets {
            let name = format!("sub_{target:x}");
            let name_off = string_arena.len() as u32;
            let name_len = name.len() as u32;
            string_arena.extend_from_slice(name.as_bytes());
            functions.push(FunctionRecord {
                start_va: target,
                end_va: 0,
                name_off,
                name_len,
                flags: SeedSource::CallTarget as u32,
                block_hint: 0,
            });
        }
        functions.par_sort_unstable_by_key(|f| f.start_va);
        fill_function_ends(&parsed, &mut functions);
        let res = scan_functions_parallel(&parsed, &functions);
        batch_xrefs = res.0;
        batch_calls = res.1;
        inst_count = res.2;
        adrp_count = res.3;
        adrp_resolved_count = res.4;
    }

    let total_xrefs: usize = batch_xrefs.iter().map(Vec::len).sum();
    let mut xrefs_by_to = Vec::with_capacity(total_xrefs);
    for v in batch_xrefs {
        xrefs_by_to.extend(v);
    }
    xrefs_by_to.par_sort_unstable_by_key(|x| x.to_va);

    let (
        func_out_offsets,
        func_out_targets,
        func_in_offsets,
        func_in_callers,
        external_names,
        call_xref_count,
        string_xref_count,
    ) = finalize_csr_and_counts(&parsed, &mut functions, &strings, &xrefs_by_to);

    let stage3_ms = t3.elapsed().as_secs_f64() * 1000.0;
    let total_ms = total_t0.elapsed().as_secs_f64() * 1000.0;

    let code_bytes: usize = parsed.exec_sections.iter().map(|s| s.bytes.len()).sum();

    let stats = IndexStats {
        file_bytes,
        code_bytes,
        inst_count,
        function_count: functions.len(),
        discovered_extra_funcs,
        string_count: strings.len(),
        xref_count: xrefs_by_to.len(),
        call_xref_count,
        string_xref_count,
        adrp_count,
        adrp_resolved_count,
    };

    let timings = IndexTimings {
        stage0_ms,
        stage1_ms,
        stage2_ms,
        stage3_ms,
        total_ms,
    };

    let ParsedBinary {
        format,
        arch,
        is_arm64e,
        image_base,
        entry_va,
        fat_slices,
        slice_range,
        sections,
        import_stubs,
        imports_by_got_va,
        rebases_by_va,
        pdb_path,
        metrics,
        ..
    } = parsed;

    BuiltIndexParts {
        binary_sha256: sha_digest,
        format,
        arch,
        is_arm64e,
        image_base,
        entry_va,
        fat_slices,
        sections,
        functions,
        strings,
        xrefs_by_to,
        func_out_offsets,
        func_out_targets,
        func_in_offsets,
        func_in_callers,
        external_names,
        string_arena,
        import_stubs,
        imports_by_got_va,
        rebases_by_va,
        pdb_path,
        metrics,
        timings,
        stats,
        slice_range,
    }
}

fn build_initial_functions(
    parsed: &ParsedBinary<'_>,
) -> (Vec<FunctionRecord>, Vec<u8>, FxHashSet<u64>) {
    let mut seeds = parsed.seeds.clone();
    seeds.sort_unstable_by_key(|s| (s.start_va, s.source));

    let mut functions = Vec::with_capacity(seeds.len());
    let mut string_arena = Vec::with_capacity(seeds.len() * 24);
    let mut existing = FxHashSet::with_capacity_and_hasher(seeds.len(), Default::default());

    let mut i = 0;
    while i < seeds.len() {
        let start = seeds[i].start_va;
        let mut end = seeds[i].end_va.unwrap_or(0);
        let mut name_opt = seeds[i].name.as_deref();
        let flags = seeds[i].source as u32;
        i += 1;
        while i < seeds.len() && seeds[i].start_va == start {
            if end == 0 {
                end = seeds[i].end_va.unwrap_or(0);
            }
            if name_opt.is_none() {
                name_opt = seeds[i].name.as_deref();
            }
            i += 1;
        }
        if !parsed.is_exec_va(start) {
            continue;
        }
        existing.insert(start);
        // Keep Stage 1 cold load sub-second: store raw name only; demangle lazily on inspection.
        let fallback_name;
        let raw_name = if let Some(raw) = name_opt {
            raw
        } else {
            fallback_name = format!("sub_{start:x}");
            fallback_name.as_str()
        };
        let name_off = string_arena.len() as u32;
        let name_len = raw_name.len() as u32;
        string_arena.extend_from_slice(raw_name.as_bytes());
        functions.push(FunctionRecord {
            start_va: start,
            end_va: end,
            name_off,
            name_len,
            flags,
            block_hint: 0,
        });
    }

    fill_function_ends(parsed, &mut functions);
    (functions, string_arena, existing)
}

fn fill_function_ends(parsed: &ParsedBinary<'_>, functions: &mut [FunctionRecord]) {
    let mut sec_bounds: Vec<(u64, u64)> = parsed
        .exec_sections
        .iter()
        .map(|s| (s.va, s.va + s.bytes.len() as u64))
        .collect();
    sec_bounds.sort_unstable();

    let n = functions.len();
    for idx in 0..n {
        let start = functions[idx].start_va;
        let sec_end = sec_bounds
            .iter()
            .find(|&&(s, e)| start >= s && start < e)
            .map(|&(_, e)| e)
            .unwrap_or(start);

        let next_start = if idx + 1 < n {
            functions[idx + 1].start_va
        } else {
            sec_end
        };
        let max_end = sec_end.min(next_start);
        if functions[idx].end_va <= start || functions[idx].end_va > max_end {
            functions[idx].end_va = max_end.max(start);
        }
    }
}

fn extract_strings(parsed: &ParsedBinary<'_>) -> Vec<StringRef> {
    const CHUNK: usize = 256 * 1024;
    let mut tasks = Vec::new();
    for sec in &parsed.ro_sections {
        let bytes = sec.bytes;
        let mut start = 0usize;
        while start < bytes.len() {
            let end = (start + CHUNK).min(bytes.len());
            tasks.push((sec.va, sec.file_off, bytes, start, end));
            start = end;
        }
    }

    let mut per_chunk: Vec<Vec<StringRef>> = tasks
        .into_par_iter()
        .map(|(sec_va, sec_off, bytes, start, end)| {
            let mut out = Vec::new();
            let mut pos = start;
            if pos > 0 && bytes[pos - 1] != 0 {
                if let Some(nul) = memchr(0, &bytes[pos..]) {
                    pos += nul + 1;
                } else {
                    return out;
                }
            }
            while pos < end {
                if bytes[pos] == 0 {
                    pos += 1;
                    continue;
                }
                let Some(rel_nul) = memchr(0, &bytes[pos..]) else {
                    break;
                };
                let str_end = pos + rel_nul;
                let len = rel_nul;
                if (4..=4096).contains(&len) {
                    let slice = &bytes[pos..str_end];
                    if slice.iter().all(|&b| {
                        (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\t' || b == b'\r'
                    }) {
                        out.push(StringRef {
                            va: sec_va + pos as u64,
                            file_off: sec_off.wrapping_add(pos as u32),
                            len_and_enc: (len as u32) & 0x0fff_ffff,
                        });
                    }
                }
                pos = str_end + 1;
            }
            out
        })
        .collect();

    let total: usize = per_chunk.iter().map(Vec::len).sum();
    let mut all = Vec::with_capacity(total);
    for mut v in per_chunk.drain(..) {
        all.append(&mut v);
    }
    all.par_sort_unstable_by_key(|s| s.va);
    all
}

struct ScanBatchOut {
    xrefs: Vec<Xref>,
    calls: Vec<u64>,
    insts: usize,
    adrp_count: usize,
    adrp_resolved: usize,
}

fn scan_functions_parallel(
    parsed: &ParsedBinary<'_>,
    functions: &[FunctionRecord],
) -> (Vec<Vec<Xref>>, Vec<Vec<u64>>, usize, usize, usize) {
    let mut batches: Vec<&[FunctionRecord]> = Vec::new();
    let mut batch_start = 0usize;
    let mut batch_bytes = 0usize;
    for (idx, f) in functions.iter().enumerate() {
        let sz = f.size() as usize;
        batch_bytes += sz;
        if batch_bytes >= 256 * 1024 && idx > batch_start {
            batches.push(&functions[batch_start..=idx]);
            batch_start = idx + 1;
            batch_bytes = 0;
        }
    }
    if batch_start < functions.len() {
        batches.push(&functions[batch_start..]);
    }

    let results: Vec<ScanBatchOut> = batches
        .into_par_iter()
        .map(|batch| scan_batch(parsed, batch))
        .collect();

    let mut all_xrefs = Vec::with_capacity(results.len());
    let mut all_calls = Vec::with_capacity(results.len());
    let mut insts = 0usize;
    let mut adrp_count = 0usize;
    let mut adrp_resolved = 0usize;
    for r in results {
        insts += r.insts;
        adrp_count += r.adrp_count;
        adrp_resolved += r.adrp_resolved;
        all_xrefs.push(r.xrefs);
        all_calls.push(r.calls);
    }
    (all_xrefs, all_calls, insts, adrp_count, adrp_resolved)
}

fn scan_batch(parsed: &ParsedBinary<'_>, batch: &[FunctionRecord]) -> ScanBatchOut {
    let mut xrefs = Vec::with_capacity(batch.len() * 8);
    let mut calls = Vec::with_capacity(batch.len() * 3);
    let mut insts = 0usize;
    let mut adrp_count = 0usize;
    let mut adrp_resolved = 0usize;

    for func in batch {
        let len = func.size() as usize;
        if len == 0 {
            continue;
        }
        let Some(bytes) = find_code_slice(parsed, func.start_va, len) else {
            continue;
        };
        match parsed.arch {
            BinaryArch::Arm64 => scan_arm64_func(
                &parsed.import_stubs,
                func.start_va,
                func.end_va,
                bytes,
                &mut xrefs,
                &mut calls,
                &mut insts,
                &mut adrp_count,
                &mut adrp_resolved,
            ),
            BinaryArch::X86_64 => scan_x86_64_func(
                &parsed.import_stubs,
                func.start_va,
                func.end_va,
                bytes,
                &mut xrefs,
                &mut calls,
                &mut insts,
            ),
        }
    }

    ScanBatchOut {
        xrefs,
        calls,
        insts,
        adrp_count,
        adrp_resolved,
    }
}

#[inline]
fn find_code_slice<'a>(parsed: &'a ParsedBinary<'a>, va: u64, len: usize) -> Option<&'a [u8]> {
    for sec in &parsed.exec_sections {
        if va >= sec.va && va < sec.va.saturating_add(sec.bytes.len() as u64) {
            let off = (va - sec.va) as usize;
            let avail = sec.bytes.len() - off;
            return Some(&sec.bytes[off..off + len.min(avail)]);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn scan_arm64_func(
    import_stubs: &FxHashMap<u64, ImportStub>,
    func_start: u64,
    func_end: u64,
    bytes: &[u8],
    xrefs: &mut Vec<Xref>,
    calls: &mut Vec<u64>,
    insts: &mut usize,
    adrp_count: &mut usize,
    adrp_resolved: &mut usize,
) {
    let mut pages = [None::<u64>; 32];
    for (idx, w) in bytes.chunks_exact(4).enumerate() {
        let va = func_start + (idx * 4) as u64;
        let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        let Ok(insn) = decode_word(word) else {
            continue;
        };
        *insts += 1;

        let br = insn.at(va).branch();
        match br.kind {
            BranchKind::DirectCall => {
                if let Some(target) = br.target {
                    xrefs.push(Xref::new(va, XrefKind::Call, target));
                    calls.push(target);
                }
                pages = [None; 32];
                continue;
            }
            BranchKind::Direct => {
                if let Some(target) = br.target {
                    if !br.conditional
                        && (import_stubs.contains_key(&target)
                            || target < func_start
                            || target >= func_end)
                    {
                        xrefs.push(Xref::new(va, XrefKind::Call, target));
                        calls.push(target);
                    } else if br.conditional {
                        xrefs.push(Xref::new(va, XrefKind::CondJump, target));
                    } else {
                        xrefs.push(Xref::new(va, XrefKind::Jump, target));
                    }
                }
                if !br.conditional {
                    pages = [None; 32];
                }
                continue;
            }
            BranchKind::Return | BranchKind::Indirect | BranchKind::IndirectCall => {
                pages = [None; 32];
                continue;
            }
            _ => {}
        }

        let mn = insn.mnemonic();
        let ops = insn.operands();
        match mn {
            ArmMnemonic::Adrp => {
                if let (Some(ArmOperand::Reg(rd)), Some(ArmOperand::Label { offset, pc })) =
                    (ops.first(), ops.get(1))
                {
                    let rdi = rd.reg.num() as usize;
                    if rdi < 31 {
                        pages[rdi] = Some(pc.target(va, *offset, 64));
                        *adrp_count += 1;
                    }
                }
            }
            ArmMnemonic::Adr => {
                if let (Some(ArmOperand::Reg(rd)), Some(ArmOperand::Label { offset, pc })) =
                    (ops.first(), ops.get(1))
                {
                    let target = pc.target(va, *offset, 64);
                    xrefs.push(Xref::new(va, XrefKind::AddrOf, target));
                    let rdi = rd.reg.num() as usize;
                    if rdi < 31 {
                        pages[rdi] = None;
                    }
                }
            }
            ArmMnemonic::Add => {
                if let (Some(ArmOperand::Reg(rn)), Some(ArmOperand::Imm { value, .. })) =
                    (ops.get(1), ops.get(2))
                {
                    let rni = rn.reg.num() as usize;
                    if rni < 31
                        && let Some(base) = pages[rni]
                    {
                        let target = base.wrapping_add_signed(*value);
                        xrefs.push(Xref::new(va, XrefKind::AddrOf, target));
                        *adrp_resolved += 1;
                    }
                }
                if let Some(ArmOperand::Reg(rd)) = ops.first() {
                    let rdi = rd.reg.num() as usize;
                    if rdi < 31 {
                        pages[rdi] = None;
                    }
                }
            }
            ArmMnemonic::Ldr
            | ArmMnemonic::Ldrb
            | ArmMnemonic::Ldrh
            | ArmMnemonic::Ldrsw
            | ArmMnemonic::Ldur => {
                match ops.get(1) {
                    Some(ArmOperand::Mem(m)) => {
                        let bi = m.base.num() as usize;
                        if bi < 31
                            && let Some(base) = pages[bi]
                        {
                            match m.offset {
                                Offset::Imm { value, .. } => {
                                    xrefs.push(Xref::new(
                                        va,
                                        XrefKind::DataRead,
                                        base.wrapping_add_signed(value),
                                    ));
                                    *adrp_resolved += 1;
                                }
                                Offset::None => {
                                    xrefs.push(Xref::new(va, XrefKind::DataRead, base));
                                    *adrp_resolved += 1;
                                }
                                _ => {}
                            }
                        }
                    }
                    Some(ArmOperand::Label { offset, pc }) => {
                        xrefs.push(Xref::new(
                            va,
                            XrefKind::DataRead,
                            pc.target(va, *offset, 64),
                        ));
                    }
                    _ => {}
                }
                if let Some(ArmOperand::Reg(rd)) = ops.first() {
                    let rdi = rd.reg.num() as usize;
                    if rdi < 31 {
                        pages[rdi] = None;
                    }
                }
            }
            ArmMnemonic::Str | ArmMnemonic::Strb | ArmMnemonic::Strh | ArmMnemonic::Stur => {
                if let Some(ArmOperand::Mem(m)) = ops.get(1) {
                    let bi = m.base.num() as usize;
                    if bi < 31
                        && let Some(base) = pages[bi]
                    {
                        match m.offset {
                            Offset::Imm { value, .. } => {
                                xrefs.push(Xref::new(
                                    va,
                                    XrefKind::DataWrite,
                                    base.wrapping_add_signed(value),
                                ));
                                *adrp_resolved += 1;
                            }
                            Offset::None => {
                                xrefs.push(Xref::new(va, XrefKind::DataWrite, base));
                                *adrp_resolved += 1;
                            }
                            _ => {}
                        }
                    }
                }
            }
            ArmMnemonic::Stp | ArmMnemonic::Cmp | ArmMnemonic::Cmn | ArmMnemonic::Tst => {}
            _ => {
                if let Some(ArmOperand::Reg(rd)) = ops.first() {
                    let rdi = rd.reg.num() as usize;
                    if rdi < 31 {
                        pages[rdi] = None;
                    }
                }
            }
        }
    }
}

fn scan_x86_64_func(
    import_stubs: &FxHashMap<u64, ImportStub>,
    func_start: u64,
    func_end: u64,
    bytes: &[u8],
    xrefs: &mut Vec<Xref>,
    calls: &mut Vec<u64>,
    insts: &mut usize,
) {
    let mut dec = X64Decoder::with_ip(64, bytes, func_start, X64Opts::NONE);
    while dec.can_decode() {
        let insn = dec.decode();
        if insn.is_invalid() {
            continue;
        }
        *insts += 1;
        let va = insn.ip();
        match insn.flow_control() {
            FlowControl::Call => {
                let target = insn.near_branch_target();
                if target != 0 {
                    xrefs.push(Xref::new(va, XrefKind::Call, target));
                    calls.push(target);
                }
            }
            FlowControl::UnconditionalBranch => {
                let target = insn.near_branch_target();
                if target != 0 {
                    if import_stubs.contains_key(&target)
                        || target < func_start
                        || target >= func_end
                    {
                        xrefs.push(Xref::new(va, XrefKind::Call, target));
                        calls.push(target);
                    } else {
                        xrefs.push(Xref::new(va, XrefKind::Jump, target));
                    }
                } else if insn.is_ip_rel_memory_operand() {
                    let target = insn.ip_rel_memory_address();
                    xrefs.push(Xref::new(va, XrefKind::DataRead, target));
                }
            }
            FlowControl::ConditionalBranch => {
                let target = insn.near_branch_target();
                if target != 0 {
                    xrefs.push(Xref::new(va, XrefKind::CondJump, target));
                }
            }
            FlowControl::IndirectCall => {
                if insn.is_ip_rel_memory_operand() {
                    let got = insn.ip_rel_memory_address();
                    xrefs.push(Xref::new(va, XrefKind::Call, got));
                }
            }
            _ => {
                if insn.is_ip_rel_memory_operand() {
                    let target = insn.ip_rel_memory_address();
                    let kind = if insn.mnemonic() == X64Mnemonic::Lea {
                        XrefKind::AddrOf
                    } else {
                        XrefKind::DataRead
                    };
                    xrefs.push(Xref::new(va, kind, target));
                }
            }
        }
    }
}

#[inline]
fn find_func_idx(functions: &[FunctionRecord], va: u64) -> Option<usize> {
    let idx = functions.partition_point(|f| f.start_va <= va);
    if idx == 0 {
        return None;
    }
    let idx = idx - 1;
    (va < functions[idx].end_va).then_some(idx)
}

#[allow(clippy::type_complexity)]
fn finalize_csr_and_counts(
    parsed: &ParsedBinary<'_>,
    functions: &mut [FunctionRecord],
    strings: &[StringRef],
    xrefs_by_to: &[Xref],
) -> (
    Vec<u32>,
    Vec<u32>,
    Vec<u32>,
    Vec<u32>,
    Vec<String>,
    usize,
    usize,
) {
    let mut external_names = Vec::new();
    let mut ext_to_id = FxHashMap::default();
    let mut call_edges: Vec<(u32, u32)> = Vec::new();
    let mut in_edges: Vec<(u32, u32)> = Vec::new();
    let mut call_xref_count = 0usize;
    let mut string_xref_count = 0usize;

    for x in xrefs_by_to {
        match x.kind() {
            Some(XrefKind::Call) => {
                call_xref_count += 1;
                let Some(caller_idx) = find_func_idx(functions, x.from_va()) else {
                    continue;
                };
                let callee_va = x.to_va;
                let callee_idx = functions.partition_point(|f| f.start_va <= callee_va);
                if callee_idx > 0 && functions[callee_idx - 1].start_va == callee_va {
                    let target_id = (callee_idx - 1) as u32;
                    call_edges.push((caller_idx as u32, target_id));
                    in_edges.push((target_id, caller_idx as u32));
                } else if let Some(sym) = resolve_parsed_symbol(parsed, functions, callee_va) {
                    let ext_id = *ext_to_id.entry(callee_va).or_insert_with(|| {
                        let id = external_names.len() as u32;
                        external_names.push(sym);
                        id
                    });
                    call_edges.push((caller_idx as u32, EXTERNAL_TARGET_BIT | ext_id));
                }
            }
            Some(XrefKind::AddrOf | XrefKind::DataRead | XrefKind::DataWrite) => {
                let to_va = x.to_va;
                let idx = strings.partition_point(|s| s.va <= to_va);
                if idx > 0 {
                    let s = &strings[idx - 1];
                    if to_va < s.va + s.len() as u64 {
                        string_xref_count += 1;
                        if let Some(caller_idx) = find_func_idx(functions, x.from_va()) {
                            functions[caller_idx].flags |= FUNC_FLAG_HAS_STRINGS;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    call_edges.par_sort_unstable();
    call_edges.dedup();
    in_edges.par_sort_unstable();
    in_edges.dedup();

    let n_funcs = functions.len();
    let mut func_out_offsets = vec![0u32; n_funcs + 1];
    for &(caller, _) in &call_edges {
        func_out_offsets[caller as usize + 1] += 1;
    }
    for i in 1..=n_funcs {
        func_out_offsets[i] += func_out_offsets[i - 1];
    }
    let func_out_targets: Vec<u32> = call_edges.into_iter().map(|(_, t)| t).collect();

    let mut func_in_offsets = vec![0u32; n_funcs + 1];
    for &(callee, _) in &in_edges {
        func_in_offsets[callee as usize + 1] += 1;
    }
    for i in 1..=n_funcs {
        func_in_offsets[i] += func_in_offsets[i - 1];
    }
    let func_in_callers: Vec<u32> = in_edges.into_iter().map(|(_, c)| c).collect();

    (
        func_out_offsets,
        func_out_targets,
        func_in_offsets,
        func_in_callers,
        external_names,
        call_xref_count,
        string_xref_count,
    )
}

fn resolve_parsed_symbol(
    parsed: &ParsedBinary<'_>,
    _functions: &[FunctionRecord],
    va: u64,
) -> Option<String> {
    if let Some(stub) = parsed.import_stubs.get(&va) {
        return Some(stub.symbol_name.clone());
    }
    if let Some(got) = parsed.imports_by_got_va.get(&va) {
        return Some(got.clone());
    }
    None
}
