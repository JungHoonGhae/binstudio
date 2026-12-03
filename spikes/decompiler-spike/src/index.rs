use crate::loader::{BinaryArch, LoadedBinary, SeedSource, demangle_symbol, load_binary};
use exarmo_aarch64::{BranchKind, Mnemonic as ArmMnemonic, Offset, Operand as ArmOperand, decode_word};
use iced_x86::{Decoder as X64Decoder, DecoderOptions as X64Opts, FlowControl, Mnemonic as X64Mnemonic};
use memchr::memchr;
use memmap2::Mmap;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::fs::File;
use std::path::Path;
use std::time::Instant;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    /// Lower 56 bits: from_va, upper 8 bits: XrefKind.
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

/// Exactly 32 bytes; symbol name lives in `BinaryIndex::string_arena`.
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

/// Exactly 16 bytes; references string slice directly in mapped binary.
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
}

#[derive(Debug, Clone, Default)]
pub struct IndexTimings {
    pub stage0_ms: f64,
    pub stage1_ms: f64,
    pub stage2_ms: f64,
    pub stage3_ms: f64,
    pub total_ms: f64,
}

#[derive(Debug, Clone, Default)]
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

pub struct BinaryIndex {
    pub functions: Vec<FunctionRecord>,
    pub strings: Vec<StringRef>,
    pub xrefs_by_to: Vec<Xref>,
    pub func_out_offsets: Vec<u32>,
    pub func_out_targets: Vec<u32>,
    pub external_names: Vec<String>,
    pub string_arena: Vec<u8>,
    pub timings: IndexTimings,
    pub stats: IndexStats,
}

impl BinaryIndex {
    pub fn function_name(&self, idx: usize) -> &str {
        let f = &self.functions[idx];
        let start = f.name_off as usize;
        let end = start + f.name_len as usize;
        std::str::from_utf8(&self.string_arena[start..end]).unwrap_or("")
    }

    pub fn find_function(&self, va: u64) -> Option<usize> {
        let idx = self.functions.partition_point(|f| f.start_va <= va);
        if idx == 0 {
            return None;
        }
        let f = &self.functions[idx - 1];
        if va < f.end_va { Some(idx - 1) } else { None }
    }

    pub fn xrefs_to(&self, target_va: u64) -> &[Xref] {
        let lo = self.xrefs_by_to.partition_point(|x| x.to_va < target_va);
        let hi = self.xrefs_by_to.partition_point(|x| x.to_va <= target_va);
        &self.xrefs_by_to[lo..hi]
    }
}

pub enum BackingData {
    Mmap(Mmap),
    Owned(Vec<u8>),
}

impl BackingData {
    pub fn as_slice(&self) -> &[u8] {
        match self {
            BackingData::Mmap(m) => m,
            BackingData::Owned(v) => v,
        }
    }
}

pub fn open_backing(path: &Path, no_mmap: bool) -> Result<BackingData, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
    if no_mmap || meta.len() < 16 * 1024 * 1024 {
        let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        Ok(BackingData::Owned(bytes))
    } else {
        let file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        let mmap =
            unsafe { Mmap::map(&file) }.map_err(|e| format!("mmap {}: {e}", path.display()))?;
        #[cfg(unix)]
        let _ = mmap.advise(memmap2::Advice::WillNeed);
        Ok(BackingData::Mmap(mmap))
    }
}

pub fn index_file(path: &Path, no_mmap: bool) -> Result<BinaryIndex, String> {
    let total_t0 = Instant::now();
    let t0 = Instant::now();
    let backing = open_backing(path, no_mmap)?;
    let raw = backing.as_slice();
    let loaded = load_binary(raw)?;
    let stage0_ms = t0.elapsed().as_secs_f64() * 1000.0;
    build_index_from_loaded(&loaded, raw.len(), stage0_ms, total_t0)
}

pub fn index_bytes(raw: &[u8]) -> Result<BinaryIndex, String> {
    let total_t0 = Instant::now();
    let t0 = Instant::now();
    let loaded = load_binary(raw)?;
    let stage0_ms = t0.elapsed().as_secs_f64() * 1000.0;
    build_index_from_loaded(&loaded, raw.len(), stage0_ms, total_t0)
}

pub fn build_index_from_loaded(
    loaded: &LoadedBinary<'_>,
    file_bytes: usize,
    stage0_ms: f64,
    total_t0: Instant,
) -> Result<BinaryIndex, String> {
    // Stage 1: build sorted FunctionRecord table + string_arena in parallel with memchr string extraction
    let t1 = Instant::now();
    let (
        (mut functions, mut string_arena, existing_starts),
        strings,
    ) = rayon::join(
        || build_initial_functions(loaded),
        || extract_strings(loaded),
    );
    let stage1_ms = t1.elapsed().as_secs_f64() * 1000.0;

    // Stage 2: parallel decode + thread-local xref scanning
    let t2 = Instant::now();
    let (batch_xrefs, batch_calls, inst_count, adrp_count, adrp_resolved_count) =
        scan_functions_parallel(loaded, &functions);
    let stage2_ms = t2.elapsed().as_secs_f64() * 1000.0;

    // Stage 3: discover unseeded call targets, merge + parallel sort xrefs, build CSR callgraph
    let t3 = Instant::now();
    let mut extra_targets = Vec::new();
    let mut seen_extra = FxHashSet::default();
    for targets in &batch_calls {
        for &target in targets {
            if !existing_starts.contains(&target)
                && !loaded.import_stubs.contains_key(&target)
                && loaded.is_exec_va(target)
                && seen_extra.insert(target)
            {
                extra_targets.push(target);
            }
        }
    }
    let discovered_extra_funcs = extra_targets.len();
    if !extra_targets.is_empty() {
        for target in extra_targets {
            let name = format!("sub_{target:x}");
            let name_off = string_arena.len() as u32;
            let name_len = name.len() as u32;
            string_arena.extend_from_slice(name.as_bytes());
            functions.push(FunctionRecord {
                start_va: target,
                end_va: target + 4,
                name_off,
                name_len,
                flags: SeedSource::CallTarget as u32,
                block_hint: 0,
            });
        }
        functions.par_sort_unstable_by_key(|f| f.start_va);
        fill_function_ends(loaded, &mut functions);
    }

    let total_xrefs: usize = batch_xrefs.iter().map(Vec::len).sum();
    let mut xrefs_by_to = Vec::with_capacity(total_xrefs);
    for v in batch_xrefs {
        xrefs_by_to.extend(v);
    }
    xrefs_by_to.par_sort_unstable_by_key(|x| x.to_va);

    let (func_out_offsets, func_out_targets, external_names, call_xref_count, string_xref_count) =
        finalize_csr_and_counts(loaded, &functions, &strings, &xrefs_by_to);

    let stage3_ms = t3.elapsed().as_secs_f64() * 1000.0;
    let total_ms = total_t0.elapsed().as_secs_f64() * 1000.0;

    let code_bytes: usize = loaded.exec_sections.iter().map(|s| s.bytes.len()).sum();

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

    Ok(BinaryIndex {
        functions,
        strings,
        xrefs_by_to,
        func_out_offsets,
        func_out_targets,
        external_names,
        string_arena,
        timings,
        stats,
    })
}

fn build_initial_functions(
    loaded: &LoadedBinary<'_>,
) -> (Vec<FunctionRecord>, Vec<u8>, FxHashSet<u64>) {
    let mut seeds = loaded.seeds.clone();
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
        if !loaded.is_exec_va(start) {
            continue;
        }
        existing.insert(start);
        let name_str;
        let resolved_name = if let Some(raw) = name_opt {
            if raw.contains("_Z") || raw.starts_with("_R") || raw.starts_with('?') {
                name_str = demangle_symbol(raw);
                name_str.as_str()
            } else {
                raw
            }
        } else {
            name_str = format!("sub_{start:x}");
            name_str.as_str()
        };
        let name_off = string_arena.len() as u32;
        let name_len = resolved_name.len() as u32;
        string_arena.extend_from_slice(resolved_name.as_bytes());
        functions.push(FunctionRecord {
            start_va: start,
            end_va: end,
            name_off,
            name_len,
            flags,
            block_hint: 0,
        });
    }

    fill_function_ends(loaded, &mut functions);
    (functions, string_arena, existing)
}

fn fill_function_ends(loaded: &LoadedBinary<'_>, functions: &mut [FunctionRecord]) {
    let mut sec_bounds: Vec<(u64, u64)> = loaded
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

fn extract_strings(loaded: &LoadedBinary<'_>) -> Vec<StringRef> {
    const CHUNK: usize = 256 * 1024;
    let mut tasks = Vec::new();
    for sec in &loaded.ro_sections {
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
            // Align chunk starts > 0 to after the next NUL so strings are never split.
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
                if len >= 4 && len <= 4096 {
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
    loaded: &LoadedBinary<'_>,
    functions: &[FunctionRecord],
) -> (Vec<Vec<Xref>>, Vec<Vec<u64>>, usize, usize, usize) {
    // Group functions into batches of ~256 KB of code for good load balancing and zero lock contention.
    let mut batches: Vec<&[FunctionRecord]> = Vec::new();
    let mut batch_start = 0usize;
    let mut batch_bytes = 0usize;
    for (idx, f) in functions.iter().enumerate() {
        let sz = f.end_va.saturating_sub(f.start_va) as usize;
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
        .map(|batch| scan_batch(loaded, batch))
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

fn scan_batch(loaded: &LoadedBinary<'_>, batch: &[FunctionRecord]) -> ScanBatchOut {
    let mut xrefs = Vec::with_capacity(batch.len() * 8);
    let mut calls = Vec::with_capacity(batch.len() * 3);
    let mut insts = 0usize;
    let mut adrp_count = 0usize;
    let mut adrp_resolved = 0usize;

    for func in batch {
        let len = func.end_va.saturating_sub(func.start_va) as usize;
        if len == 0 {
            continue;
        }
        let Some(bytes) = find_code_slice(loaded, func.start_va, len) else {
            continue;
        };
        match loaded.arch {
            BinaryArch::Arm64 => scan_arm64_func(
                loaded,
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
                loaded,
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
fn find_code_slice<'a>(loaded: &'a LoadedBinary<'a>, va: u64, len: usize) -> Option<&'a [u8]> {
    for sec in &loaded.exec_sections {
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
    loaded: &LoadedBinary<'_>,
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
                        && (loaded.import_stubs.contains_key(&target)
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
                let mut resolved_addr = None;
                if let (Some(ArmOperand::Reg(rn)), Some(ArmOperand::Imm { value, .. })) =
                    (ops.get(1), ops.get(2))
                {
                    let rni = rn.reg.num() as usize;
                    if rni < 31 {
                        if let Some(base) = pages[rni] {
                            let target = base.wrapping_add_signed(*value);
                            resolved_addr = Some(target);
                            xrefs.push(Xref::new(va, XrefKind::AddrOf, target));
                            *adrp_resolved += 1;
                        }
                    }
                }
                if let Some(ArmOperand::Reg(rd)) = ops.first() {
                    let rdi = rd.reg.num() as usize;
                    if rdi < 31 {
                        pages[rdi] = resolved_addr.and(None);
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
                        if bi < 31 {
                            if let Some(base) = pages[bi] {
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
                    if bi < 31 {
                        if let Some(base) = pages[bi] {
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
    loaded: &LoadedBinary<'_>,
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
                    if loaded.import_stubs.contains_key(&target)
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

fn finalize_csr_and_counts(
    loaded: &LoadedBinary<'_>,
    functions: &[FunctionRecord],
    strings: &[StringRef],
    xrefs_by_to: &[Xref],
) -> (Vec<u32>, Vec<u32>, Vec<String>, usize, usize) {
    let mut external_names = Vec::new();
    let mut ext_to_id = FxHashMap::default();
    let mut call_edges: Vec<(u32, u32)> = Vec::new();
    let mut call_xref_count = 0usize;
    let mut string_xref_count = 0usize;

    for x in xrefs_by_to {
        match x.kind() {
            Some(XrefKind::Call) => {
                call_xref_count += 1;
                let from_va = x.from_va();
                let caller_idx = functions.partition_point(|f| f.start_va <= from_va);
                if caller_idx == 0 {
                    continue;
                }
                let caller_idx = caller_idx - 1;
                if from_va >= functions[caller_idx].end_va {
                    continue;
                }
                let callee_va = x.to_va;
                let callee_idx = functions.partition_point(|f| f.start_va <= callee_va);
                if callee_idx > 0 && functions[callee_idx - 1].start_va == callee_va {
                    call_edges.push((caller_idx as u32, (callee_idx - 1) as u32));
                } else if let Some(sym) = loaded.resolve_symbol(callee_va) {
                    let ext_id = *ext_to_id.entry(callee_va).or_insert_with(|| {
                        let id = external_names.len() as u32;
                        external_names.push(sym.to_string());
                        id
                    });
                    call_edges.push((caller_idx as u32, 0x8000_0000 | ext_id));
                }
            }
            Some(XrefKind::AddrOf | XrefKind::DataRead | XrefKind::DataWrite) => {
                let to_va = x.to_va;
                let idx = strings.partition_point(|s| s.va <= to_va);
                if idx > 0 {
                    let s = &strings[idx - 1];
                    if to_va < s.va + s.len() as u64 {
                        string_xref_count += 1;
                    }
                }
            }
            _ => {}
        }
    }

    call_edges.par_sort_unstable();
    call_edges.dedup();

    let n_funcs = functions.len();
    let mut func_out_offsets = vec![0u32; n_funcs + 1];
    for &(caller, _) in &call_edges {
        func_out_offsets[caller as usize + 1] += 1;
    }
    for i in 1..=n_funcs {
        func_out_offsets[i] += func_out_offsets[i - 1];
    }
    let func_out_targets: Vec<u32> = call_edges.into_iter().map(|(_, t)| t).collect();

    (
        func_out_offsets,
        func_out_targets,
        external_names,
        call_xref_count,
        string_xref_count,
    )
}
