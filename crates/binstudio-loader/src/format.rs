//! Zero-copy Mach-O, ELF, and PE container parsing and stub resolution.

use std::collections::hash_map::Entry;
use std::ops::Range;
use std::path::Path;

use exarmo_aarch64::{Mnemonic as ArmMnemonic, Offset, Operand as ArmOperand, decode_word};
use gimli::{BaseAddresses, CieOrFde, EhFrame, LittleEndian as GimliLE, UnwindSection};
use iced_x86::{Decoder as X64Decoder, DecoderOptions as X64Opts, Mnemonic as X64Mnemonic, OpKind};
use macho_unwind_info::UnwindInfo;
use object::endian::LittleEndian as LE;
use object::macho;
use object::pe;
use object::read::elf::ElfFile64;
use object::read::macho::{
    FatArch, Fixup, LoadCommandVariant, MachOFatFile32, MachOFatFile64, MachOFile64, Nlist,
};
use object::read::pe::{ExportTarget, Import as PeImport, PeFile64};
use object::{
    Architecture, Endianness, FileKind, Object, ObjectSection, ObjectSymbol, ObjectSymbolTable,
    RelocationTarget, SectionKind, SymbolKind,
};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::LoaderError;
use crate::pdb::load_pdb_symbols;

/// Container format of the loaded binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    MachO,
    Elf,
    Pe,
}

/// Target instruction set architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryArch {
    Arm64,
    X86_64,
}

/// Provenance source for a discovered function entry address.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeedSource {
    FunctionStarts = 0,
    UnwindInfo = 1,
    EhFrame = 2,
    Pdata = 3,
    Symtab = 4,
    Export = 5,
    DebugInfo = 6,
    CallTarget = 7,
    EntryPoint = 8,
}

impl SeedSource {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::FunctionStarts),
            1 => Some(Self::UnwindInfo),
            2 => Some(Self::EhFrame),
            3 => Some(Self::Pdata),
            4 => Some(Self::Symtab),
            5 => Some(Self::Export),
            6 => Some(Self::DebugInfo),
            7 => Some(Self::CallTarget),
            8 => Some(Self::EntryPoint),
            _ => None,
        }
    }
}

/// Slice descriptor inside a FAT Universal Mach-O container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FatSliceInfo {
    pub arch: String,
    pub offset: usize,
    pub size: usize,
    pub is_arm64e: bool,
}

/// Resolved dynamic import trampoline stub (`__stubs`, `__auth_stubs`, `.plt`, or `FF 25` IAT).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportStub {
    pub stub_va: u64,
    pub got_va: u64,
    pub symbol_name: String,
    pub via_chained_bind: bool,
}

/// Container-level counters collected during Stage 0 parsing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoaderMetrics {
    pub function_starts_count: usize,
    pub unwind_info_count: usize,
    pub eh_frame_fde_count: usize,
    pub pdata_entry_count: usize,
    pub chained_rebase_count: usize,
    pub chained_bind_count: usize,
    pub chained_auth_rebase_count: usize,
    pub chained_auth_bind_count: usize,
    pub import_stub_count: usize,
    pub got_import_count: usize,
    pub eat_export_count: usize,
    pub pdb_symbol_count: usize,
}

/// Owned, lifetime-free section descriptor stored inside `BinaryIndex`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionRecord {
    pub name: String,
    pub va: u64,
    pub file_off: usize,
    pub file_size: usize,
    pub virtual_size: u64,
    pub executable: bool,
    pub is_rodata: bool,
    pub is_cstring: bool,
}

#[derive(Clone)]
pub(crate) struct CodeSection<'data> {
    pub va: u64,
    pub bytes: &'data [u8],
}

#[derive(Clone)]
pub(crate) struct RoSection<'data> {
    pub va: u64,
    pub file_off: u32,
    pub bytes: &'data [u8],
}

#[derive(Clone)]
pub(crate) struct FunctionSeed {
    pub start_va: u64,
    pub end_va: Option<u64>,
    pub name: Option<String>,
    pub source: SeedSource,
}

pub(crate) struct ParsedBinary<'data> {
    pub format: BinaryFormat,
    pub arch: BinaryArch,
    pub is_arm64e: bool,
    pub image_base: u64,
    pub entry_va: u64,
    pub fat_slices: Vec<FatSliceInfo>,
    pub slice_range: Range<usize>,
    pub sections: Vec<SectionRecord>,
    pub exec_sections: Vec<CodeSection<'data>>,
    pub ro_sections: Vec<RoSection<'data>>,
    pub seeds: Vec<FunctionSeed>,
    pub import_stubs: FxHashMap<u64, ImportStub>,
    pub imports_by_got_va: FxHashMap<u64, String>,
    /// Mach-O chained rebases: the address of each pointer and the address dyld stores there
    /// (before sliding). In the file, such a pointer holds a chain entry.
    pub rebases_by_va: FxHashMap<u64, u64>,
    pub pdb_path: Option<String>,
    pub metrics: LoaderMetrics,
}

impl<'data> ParsedBinary<'data> {
    pub fn is_exec_va(&self, va: u64) -> bool {
        self.exec_sections
            .iter()
            .any(|s| va >= s.va && va < s.va.saturating_add(s.bytes.len() as u64))
    }
}

fn upsert_seed(
    seeds: &mut Vec<FunctionSeed>,
    seed_idx: &mut FxHashMap<u64, usize>,
    start_va: u64,
    end_va: Option<u64>,
    name: Option<String>,
    source: SeedSource,
) {
    if let Some(&idx) = seed_idx.get(&start_va) {
        let existing = &mut seeds[idx];
        if existing.end_va.is_none() && end_va.is_some() {
            existing.end_va = end_va;
        }
        if existing.name.is_none() && name.is_some() {
            existing.name = name;
        }
    } else {
        let idx = seeds.len();
        seed_idx.insert(start_va, idx);
        seeds.push(FunctionSeed {
            start_va,
            end_va,
            name,
            source,
        });
    }
}

pub(crate) fn parse_binary<'data>(
    raw: &'data [u8],
    pdb_override: Option<&Path>,
) -> Result<ParsedBinary<'data>, LoaderError> {
    let kind = FileKind::parse(raw).map_err(|e| LoaderError::Parse(format!("FileKind: {e}")))?;
    match kind {
        FileKind::MachOFat32 | FileKind::MachOFat64 | FileKind::MachO64 => parse_macho(raw, kind),
        FileKind::Elf64 => parse_elf(raw),
        FileKind::Pe64 => parse_pe(raw, pdb_override),
        other => Err(LoaderError::UnsupportedFormat(format!("{other:?}"))),
    }
}

fn parse_macho<'data>(
    raw: &'data [u8],
    kind: FileKind,
) -> Result<ParsedBinary<'data>, LoaderError> {
    let mut fat_slices = Vec::new();
    let (slice_range, slice_data, is_arm64e_from_fat) = match kind {
        FileKind::MachOFat32 => {
            let fat = MachOFatFile32::parse(raw)
                .map_err(|e| LoaderError::Parse(format!("MachOFat32: {e}")))?;
            let mut chosen = None;
            for arch in fat.arches() {
                let arm64e = (arch.cpusubtype().0 & 0xff) == macho::CPU_SUBTYPE_ARM64E.0;
                let (off, sz) = arch.file_range();
                fat_slices.push(FatSliceInfo {
                    arch: format!("{:?}", arch.architecture()),
                    offset: off as usize,
                    size: sz as usize,
                    is_arm64e: arm64e,
                });
                if chosen.is_none() && arch.architecture() == Architecture::Aarch64 {
                    let start = off as usize;
                    let end = start.saturating_add(sz as usize);
                    let data = arch
                        .data(raw)
                        .map_err(|e| LoaderError::Parse(format!("fat slice: {e}")))?;
                    chosen = Some((start..end, data, arm64e));
                }
            }
            if let Some(c) = chosen {
                c
            } else {
                let first = fat
                    .arches()
                    .first()
                    .ok_or_else(|| LoaderError::Parse("empty FAT32 binary".to_string()))?;
                let arm64e = (first.cpusubtype().0 & 0xff) == macho::CPU_SUBTYPE_ARM64E.0;
                let (off, sz) = first.file_range();
                let start = off as usize;
                let end = start.saturating_add(sz as usize);
                let data = first
                    .data(raw)
                    .map_err(|e| LoaderError::Parse(format!("fat slice: {e}")))?;
                (start..end, data, arm64e)
            }
        }
        FileKind::MachOFat64 => {
            let fat = MachOFatFile64::parse(raw)
                .map_err(|e| LoaderError::Parse(format!("MachOFat64: {e}")))?;
            let mut chosen = None;
            for arch in fat.arches() {
                let arm64e = (arch.cpusubtype().0 & 0xff) == macho::CPU_SUBTYPE_ARM64E.0;
                let (off, sz) = arch.file_range();
                fat_slices.push(FatSliceInfo {
                    arch: format!("{:?}", arch.architecture()),
                    offset: off as usize,
                    size: sz as usize,
                    is_arm64e: arm64e,
                });
                if chosen.is_none() && arch.architecture() == Architecture::Aarch64 {
                    let start = off as usize;
                    let end = start.saturating_add(sz as usize);
                    let data = arch
                        .data(raw)
                        .map_err(|e| LoaderError::Parse(format!("fat slice: {e}")))?;
                    chosen = Some((start..end, data, arm64e));
                }
            }
            if let Some(c) = chosen {
                c
            } else {
                let first = fat
                    .arches()
                    .first()
                    .ok_or_else(|| LoaderError::Parse("empty FAT64 binary".to_string()))?;
                let arm64e = (first.cpusubtype().0 & 0xff) == macho::CPU_SUBTYPE_ARM64E.0;
                let (off, sz) = first.file_range();
                let start = off as usize;
                let end = start.saturating_add(sz as usize);
                let data = first
                    .data(raw)
                    .map_err(|e| LoaderError::Parse(format!("fat slice: {e}")))?;
                (start..end, data, arm64e)
            }
        }
        FileKind::MachO64 => (0..raw.len(), raw, false),
        _ => unreachable!(),
    };

    let macho = MachOFile64::<Endianness>::parse(slice_data)
        .map_err(|e| LoaderError::Parse(format!("MachOFile64: {e}")))?;
    let endian = macho.endian();
    let arch = match macho.architecture() {
        Architecture::Aarch64 => BinaryArch::Arm64,
        Architecture::X86_64 => BinaryArch::X86_64,
        other => return Err(LoaderError::UnsupportedFormat(format!("Mach-O {other:?}"))),
    };
    let is_arm64e = is_arm64e_from_fat
        || (macho.macho_header().cpusubtype.get(endian).0 & 0xff) == macho::CPU_SUBTYPE_ARM64E.0;

    let mut metrics = LoaderMetrics::default();
    let mut sections = Vec::new();
    let mut exec_sections = Vec::new();
    let mut ro_sections = Vec::new();
    let mut stub_sections = Vec::new();

    for sec in macho.sections() {
        let name = sec.name().unwrap_or("").to_string();
        let va = sec.address();
        let data = sec.data().unwrap_or(&[]);
        let (file_off, file_sz) = sec.file_range().unwrap_or((0, 0));
        let is_stub = name == "__stubs" || name == "__auth_stubs";
        let executable = !is_stub && (name == "__text" || sec.kind() == SectionKind::Text);
        let is_cstring = name == "__cstring" || sec.kind() == SectionKind::ReadOnlyString;
        let is_rodata = !executable
            && !is_stub
            && (matches!(
                sec.kind(),
                SectionKind::ReadOnlyData
                    | SectionKind::ReadOnlyString
                    | SectionKind::ReadOnlyDataWithRel
            ) || matches!(
                name.as_str(),
                "__cstring" | "__const" | "__objc_methname" | "__objc_classname" | "__ustring"
            ));

        if va != 0 && sec.size() > 0 {
            sections.push(SectionRecord {
                name: name.clone(),
                va,
                file_off: file_off as usize,
                file_size: (file_sz as usize).min(data.len()),
                virtual_size: sec.size(),
                executable,
                is_rodata,
                is_cstring,
            });
        }

        if is_stub {
            let ms = sec.macho_section();
            stub_sections.push((
                name,
                va,
                data,
                ms.reserved1.get(endian),
                ms.reserved2.get(endian),
            ));
        } else if executable && !data.is_empty() {
            exec_sections.push(CodeSection { va, bytes: data });
        } else if is_rodata && !data.is_empty() {
            ro_sections.push(RoSection {
                va,
                file_off: file_off as u32,
                bytes: data,
            });
        }
    }

    let mut segments_vm_and_bytes: Vec<(u64, &'data [u8])> = Vec::new();
    let mut text_vmaddr: u64 = 0;
    let mut func_starts_cmd = None;
    let mut chained_cmd = None;
    let mut dyld_info_cmd = None;
    let mut dysymtab_cmd = None;

    let mut cmds = macho
        .macho_load_commands()
        .map_err(|e| LoaderError::Parse(format!("load_commands: {e}")))?;
    while let Some(cmd) = cmds
        .next()
        .map_err(|e| LoaderError::Parse(format!("cmd next: {e}")))?
    {
        if let Some((seg, _)) = cmd
            .segment_64()
            .map_err(|e| LoaderError::Parse(format!("seg64: {e}")))?
        {
            let vmaddr = seg.vmaddr.get(endian);
            let fileoff = seg.fileoff.get(endian) as usize;
            let filesize = seg.filesize.get(endian) as usize;
            if &seg.segname[..6] == b"__TEXT" {
                text_vmaddr = vmaddr;
            }
            let seg_slice = slice_data
                .get(fileoff..fileoff.saturating_add(filesize).min(slice_data.len()))
                .unwrap_or(&[]);
            segments_vm_and_bytes.push((vmaddr, seg_slice));
        } else if let Some(dysym) = cmd
            .dysymtab()
            .map_err(|e| LoaderError::Parse(format!("dysym: {e}")))?
        {
            dysymtab_cmd = Some(dysym);
        } else if let Some(cf) = cmd
            .dyld_chained_fixups()
            .map_err(|e| LoaderError::Parse(format!("chained_fixups: {e}")))?
        {
            chained_cmd = Some(cf);
        } else if let Some(di) = cmd
            .dyld_info()
            .map_err(|e| LoaderError::Parse(format!("dyld_info: {e}")))?
        {
            dyld_info_cmd = Some(di);
        } else if let Ok(LoadCommandVariant::LinkeditData(le)) = cmd.variant()
            && le.cmd.get(endian) == macho::LC_FUNCTION_STARTS
        {
            func_starts_cmd = Some(le);
        }
    }

    let mut seeds = Vec::new();
    let mut seed_idx = FxHashMap::default();

    if let Some(fs_cmd) = func_starts_cmd
        && let Ok(mut iter) = fs_cmd.function_starts(endian, slice_data, text_vmaddr)
    {
        while let Ok(Some(addr)) = iter.next() {
            metrics.function_starts_count += 1;
            upsert_seed(
                &mut seeds,
                &mut seed_idx,
                addr,
                None,
                None,
                SeedSource::FunctionStarts,
            );
        }
    }

    if let Some(unwind_sec) = macho.section_by_name("__unwind_info")
        && let Ok(unwind_bytes) = unwind_sec.data()
        && let Ok(ui) = UnwindInfo::parse(unwind_bytes)
    {
        let mut iter = ui.functions();
        while let Ok(Some(func)) = iter.next() {
            let start_va = text_vmaddr + u64::from(func.start_address);
            let end_va = text_vmaddr + u64::from(func.end_address);
            metrics.unwind_info_count += 1;
            upsert_seed(
                &mut seeds,
                &mut seed_idx,
                start_va,
                Some(end_va),
                None,
                SeedSource::UnwindInfo,
            );
        }
    }

    for sym in macho.symbols() {
        let addr = sym.address();
        if addr == 0 {
            continue;
        }
        if let Ok(raw_name) = sym.name()
            && !raw_name.is_empty()
            && matches!(sym.kind(), SymbolKind::Text)
        {
            upsert_seed(
                &mut seeds,
                &mut seed_idx,
                addr,
                None,
                Some(raw_name.to_string()),
                SeedSource::Symtab,
            );
        }
    }

    // Apple Clang -O0 emits 32-bit inline jump tables inside __text that LC_FUNCTION_STARTS
    // sometimes indexes as separate entries; those data words decode as ARM64 `udf` or 0.
    if arch == BinaryArch::Arm64 {
        seeds.retain(|seed| {
            if seed.name.is_some()
                || !matches!(
                    seed.source,
                    SeedSource::FunctionStarts | SeedSource::UnwindInfo
                )
            {
                return true;
            }
            let Some(sec) = exec_sections.iter().find(|s| {
                seed.start_va >= s.va
                    && seed.start_va + 4 <= s.va.saturating_add(s.bytes.len() as u64)
            }) else {
                return true;
            };
            let off = (seed.start_va - sec.va) as usize;
            let word = u32::from_le_bytes([
                sec.bytes[off],
                sec.bytes[off + 1],
                sec.bytes[off + 2],
                sec.bytes[off + 3],
            ]);
            if word == 0 {
                return false;
            }
            matches!(decode_word(word), Ok(ref i) if i.mnemonic() != ArmMnemonic::Udf)
        });
    }

    let mut imports_by_got_va = FxHashMap::default();
    let mut rebases_by_va = FxHashMap::default();
    if let Some(cf_cmd) = chained_cmd
        && let Ok(fixups) = cf_cmd.chained_fixups(endian, slice_data)
    {
        let mut import_names = Vec::new();
        if let Ok(mut imp_iter) = fixups.imports(endian) {
            while let Ok(Some(imp)) = imp_iter.next() {
                import_names.push(String::from_utf8_lossy(imp.name).into_owned());
            }
        }
        if let Ok(mut seg_iter) = fixups.segments(endian) {
            while let Ok(Some(seg)) = seg_iter.next() {
                let seg_idx = seg.index() as usize;
                if let Some(&(seg_vmaddr, seg_bytes)) = segments_vm_and_bytes.get(seg_idx) {
                    let mut f_iter = seg.fixups(endian, text_vmaddr, seg_bytes);
                    while let Ok(Some((off, fixup))) = f_iter.next() {
                        match fixup {
                            Fixup::Rebase(r) => {
                                metrics.chained_rebase_count += 1;
                                if r.auth.is_some() {
                                    metrics.chained_auth_rebase_count += 1;
                                }
                                // The target is an offset from `__TEXT`; the top byte is a tag.
                                let target = text_vmaddr
                                    .wrapping_add(r.target_offset & 0x00ff_ffff_ffff_ffff);
                                rebases_by_va.insert(seg_vmaddr + off, target);
                            }
                            Fixup::Bind(b) => {
                                metrics.chained_bind_count += 1;
                                if b.auth.is_some() {
                                    metrics.chained_auth_bind_count += 1;
                                }
                                if let Some(name) = import_names.get(b.ordinal as usize) {
                                    let got_va = seg_vmaddr + off;
                                    imports_by_got_va.insert(got_va, name.clone());
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    // Without chained fixups (x86_64 linked for macOS 12 or earlier, or arm64 linked with
    // `-undefined dynamic_lookup`), the `LC_DYLD_INFO(_ONLY)` opcodes name the import that dyld
    // binds at each location. A segment index counts every `LC_SEGMENT_64`, as
    // `segments_vm_and_bytes` does. A repeat count in the opcodes comes from the file, so each
    // stream stops after as many binds as the file has pointer-sized words, and the symbol names
    // copied stop at `MAX_BIND_NAME_BYTES`.
    if let Some(di) = dyld_info_cmd {
        const MAX_BIND_NAME_BYTES: usize = 64 << 20;
        let max_binds = slice_data.len() / 8;
        let mut name_bytes = 0usize;
        'streams: for binds in [
            di.binds(endian, slice_data, 8),
            di.weak_binds(endian, slice_data, 8),
            di.lazy_binds(endian, slice_data, 8),
        ] {
            let Ok(mut binds) = binds else {
                continue;
            };
            let mut seen = 0usize;
            while seen < max_binds
                && let Ok(Some(b)) = binds.next()
            {
                seen += 1;
                if let Some(&(seg_vmaddr, seg_bytes)) =
                    segments_vm_and_bytes.get(b.segment_index as usize)
                    && b.segment_offset < seg_bytes.len() as u64
                    && let Some(va) = seg_vmaddr.checked_add(b.segment_offset)
                    && let Entry::Vacant(slot) = imports_by_got_va.entry(va)
                {
                    name_bytes += b.symbol.len();
                    if name_bytes > MAX_BIND_NAME_BYTES {
                        break 'streams;
                    }
                    slot.insert(String::from_utf8_lossy(b.symbol).into_owned());
                }
            }
        }
    }
    metrics.got_import_count = imports_by_got_va.len();

    let indirect_syms = dysymtab_cmd.and_then(|d| d.indirect_symbols(endian, slice_data).ok());
    let macho_symtab = macho.macho_symbol_table();

    let mut import_stubs = FxHashMap::default();
    for (sec_name, sec_va, sec_bytes, reserved1, reserved2) in stub_sections {
        let entry_size = if reserved2 != 0 {
            reserved2 as usize
        } else if sec_name == "__auth_stubs" {
            16
        } else {
            12
        };
        if entry_size == 0 || sec_bytes.len() < entry_size {
            continue;
        }
        let count = sec_bytes.len() / entry_size;
        for idx in 0..count {
            let stub_off = idx * entry_size;
            let stub_va = sec_va + stub_off as u64;
            let stub_slice = &sec_bytes[stub_off..stub_off + entry_size];

            let got_va = if arch == BinaryArch::Arm64 {
                decode_arm64_stub_got_va(stub_va, stub_slice)
            } else {
                decode_x64_stub_got_va(stub_va, stub_slice)
            };

            let mut via_chained_bind = false;
            let mut sym_name = got_va.and_then(|g| {
                imports_by_got_va.get(&g).map(|n| {
                    via_chained_bind = true;
                    n.clone()
                })
            });

            if sym_name.is_none()
                && let Some(ind) = indirect_syms
                && let Some(entry) = ind.get(reserved1 as usize + idx)
                && let Some(raw_idx) = entry.get(endian).index()
                && let Ok(sym) = macho_symtab.symbol(object::SymbolIndex(raw_idx as usize))
                && let Ok(bytes) = sym.name(endian, macho_symtab.strings())
            {
                sym_name = Some(String::from_utf8_lossy(bytes).into_owned());
            }

            if let Some(name) = sym_name {
                import_stubs.insert(
                    stub_va,
                    ImportStub {
                        stub_va,
                        got_va: got_va.unwrap_or(0),
                        symbol_name: name,
                        via_chained_bind,
                    },
                );
            }
        }
    }
    metrics.import_stub_count = import_stubs.len();

    let image_base = if text_vmaddr != 0 {
        text_vmaddr
    } else {
        sections.iter().map(|s| s.va).min().unwrap_or(0)
    };

    Ok(ParsedBinary {
        format: BinaryFormat::MachO,
        arch,
        is_arm64e,
        image_base,
        entry_va: macho.entry(),
        fat_slices,
        slice_range,
        sections,
        exec_sections,
        ro_sections,
        seeds,
        import_stubs,
        imports_by_got_va,
        rebases_by_va,
        pdb_path: None,
        metrics,
    })
}

pub(crate) fn decode_arm64_stub_got_va(stub_va: u64, bytes: &[u8]) -> Option<u64> {
    let mut pages = [None::<u64>; 32];
    let mut last_add_target = None;
    for (i, w) in bytes.chunks_exact(4).enumerate() {
        let va = stub_va + (i * 4) as u64;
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
                    let idx = rd.reg.num() as usize;
                    if idx < 31 {
                        pages[idx] = Some(pc.target(va, *offset, 64));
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
                    let rni = rn.reg.num() as usize;
                    if rni < 31
                        && let Some(base) = pages[rni]
                    {
                        let target = base.wrapping_add_signed(*value);
                        let rdi = rd.reg.num() as usize;
                        if rdi < 31 {
                            pages[rdi] = Some(target);
                        }
                        last_add_target = Some(target);
                    }
                }
            }
            ArmMnemonic::Ldr => {
                if let Some(ArmOperand::Mem(m)) = ops.get(1) {
                    let bi = m.base.num() as usize;
                    if bi < 31
                        && let Some(base) = pages[bi]
                    {
                        let off = match m.offset {
                            Offset::Imm { value, .. } => value,
                            Offset::None => 0,
                            _ => continue,
                        };
                        return Some(base.wrapping_add_signed(off));
                    }
                }
            }
            _ => {}
        }
    }
    last_add_target
}

fn decode_x64_stub_got_va(stub_va: u64, bytes: &[u8]) -> Option<u64> {
    let mut dec = X64Decoder::with_ip(64, bytes, stub_va, X64Opts::NONE);
    while dec.can_decode() {
        let insn = dec.decode();
        if insn.is_ip_rel_memory_operand() {
            return Some(insn.ip_rel_memory_address());
        }
    }
    None
}

fn parse_elf<'data>(raw: &'data [u8]) -> Result<ParsedBinary<'data>, LoaderError> {
    let elf = ElfFile64::<Endianness>::parse(raw)
        .map_err(|e| LoaderError::Parse(format!("ElfFile64: {e}")))?;
    let arch = match elf.architecture() {
        Architecture::X86_64 => BinaryArch::X86_64,
        Architecture::Aarch64 => BinaryArch::Arm64,
        other => return Err(LoaderError::UnsupportedFormat(format!("ELF {other:?}"))),
    };

    let mut metrics = LoaderMetrics::default();
    let mut sections = Vec::new();
    let mut exec_sections = Vec::new();
    let mut ro_sections = Vec::new();
    let mut plt_sections = Vec::new();
    let mut eh_frame_sec: Option<(u64, &'data [u8])> = None;
    let mut text_va_opt: Option<u64> = None;

    for sec in elf.sections() {
        let name = sec.name().unwrap_or("").to_string();
        let va = sec.address();
        let data = sec.data().unwrap_or(&[]);
        let (file_off, file_sz) = sec.file_range().unwrap_or((0, 0));
        let is_plt = name == ".plt" || name == ".plt.sec" || name == ".plt.got";
        let executable = !is_plt && sec.kind() == SectionKind::Text;
        let is_cstring = name.contains("rodata") || sec.kind() == SectionKind::ReadOnlyString;
        let is_rodata = !executable
            && !is_plt
            && (matches!(
                sec.kind(),
                SectionKind::ReadOnlyData
                    | SectionKind::ReadOnlyString
                    | SectionKind::ReadOnlyDataWithRel
            ) || matches!(
                name.as_str(),
                ".rodata" | ".rodata.str1.1" | ".rodata.str1.8"
            ));

        if va != 0 && sec.size() > 0 {
            sections.push(SectionRecord {
                name: name.clone(),
                va,
                file_off: file_off as usize,
                file_size: (file_sz as usize).min(data.len()),
                virtual_size: sec.size(),
                executable,
                is_rodata,
                is_cstring,
            });
        }

        if name == ".text" {
            text_va_opt = Some(va);
        }
        if name == ".eh_frame" {
            eh_frame_sec = Some((va, data));
        }
        if is_plt {
            plt_sections.push((name, va, data));
        } else if executable && !data.is_empty() {
            exec_sections.push(CodeSection { va, bytes: data });
        } else if is_rodata && !data.is_empty() {
            ro_sections.push(RoSection {
                va,
                file_off: file_off as u32,
                bytes: data,
            });
        }
    }

    let mut seeds = Vec::new();
    let mut seed_idx = FxHashMap::default();

    if let Some((eh_va, eh_bytes)) = eh_frame_sec {
        let mut bases = BaseAddresses::default().set_eh_frame(eh_va);
        if let Some(tva) = text_va_opt {
            bases = bases.set_text(tva);
        }
        let eh = EhFrame::new(eh_bytes, GimliLE);
        let mut entries = eh.entries(&bases);
        while let Ok(Some(entry)) = entries.next() {
            if let CieOrFde::Fde(partial) = entry
                && let Ok(fde) = partial.parse(EhFrame::cie_from_offset)
            {
                let start = fde.initial_address();
                let end = start + fde.len();
                metrics.eh_frame_fde_count += 1;
                if start != 0 {
                    upsert_seed(
                        &mut seeds,
                        &mut seed_idx,
                        start,
                        Some(end),
                        None,
                        SeedSource::EhFrame,
                    );
                }
            }
        }
    }

    for sym in elf.symbols().chain(elf.dynamic_symbols()) {
        let addr = sym.address();
        if addr == 0 {
            continue;
        }
        if let Ok(name) = sym.name()
            && !name.is_empty()
            && matches!(sym.kind(), SymbolKind::Text)
        {
            upsert_seed(
                &mut seeds,
                &mut seed_idx,
                addr,
                (sym.size() > 0).then(|| addr + sym.size()),
                Some(name.to_string()),
                SeedSource::Symtab,
            );
        }
    }

    let mut imports_by_got_va = FxHashMap::default();
    let dynsym_table = elf.dynamic_symbol_table();
    let resolve_dyn_sym = |sym_idx: object::SymbolIndex| -> Option<String> {
        if let Some(ref dt) = dynsym_table
            && let Ok(sym) = dt.symbol_by_index(sym_idx)
            && let Ok(name) = sym.name()
            && !name.is_empty()
        {
            return Some(name.to_string());
        }
        if let Ok(sym) = elf.symbol_by_index(sym_idx)
            && let Ok(name) = sym.name()
            && !name.is_empty()
        {
            return Some(name.to_string());
        }
        None
    };

    if let Some(relocs) = elf.dynamic_relocations() {
        for (offset, reloc) in relocs {
            if let RelocationTarget::Symbol(sym_idx) = reloc.target()
                && let Some(name) = resolve_dyn_sym(sym_idx)
            {
                imports_by_got_va.insert(offset, name);
            }
        }
    }
    for sec in elf.sections() {
        let sname = sec.name().unwrap_or("");
        if sname == ".rela.plt" || sname == ".rela.dyn" {
            for (addr, reloc) in sec.relocations() {
                if let RelocationTarget::Symbol(sym_idx) = reloc.target()
                    && let Some(name) = resolve_dyn_sym(sym_idx)
                {
                    imports_by_got_va.entry(addr).or_insert(name);
                }
            }
        }
    }
    metrics.got_import_count = imports_by_got_va.len();

    let mut import_stubs = FxHashMap::default();
    for (sec_name, sec_va, sec_bytes) in plt_sections {
        let slot_size = 16usize;
        let header_bytes = if sec_name == ".plt" {
            if arch == BinaryArch::Arm64 { 32 } else { 16 }
        } else {
            0
        };
        if sec_bytes.len() <= header_bytes {
            continue;
        }
        let mut off = header_bytes;
        while off + slot_size <= sec_bytes.len() {
            let stub_va = sec_va + off as u64;
            let stub_bytes = &sec_bytes[off..off + slot_size];
            let got_va = match arch {
                BinaryArch::X86_64 => {
                    let mut dec = X64Decoder::with_ip(64, stub_bytes, stub_va, X64Opts::NONE);
                    let mut found = None;
                    while dec.can_decode() {
                        let insn = dec.decode();
                        if insn.mnemonic() == X64Mnemonic::Jmp && insn.is_ip_rel_memory_operand() {
                            found = Some(insn.ip_rel_memory_address());
                            break;
                        }
                    }
                    found
                }
                BinaryArch::Arm64 => decode_arm64_stub_got_va(stub_va, stub_bytes),
            };
            if let Some(got_va) = got_va
                && let Some(sym_name) = imports_by_got_va.get(&got_va)
            {
                import_stubs.insert(
                    stub_va,
                    ImportStub {
                        stub_va,
                        got_va,
                        symbol_name: sym_name.clone(),
                        via_chained_bind: false,
                    },
                );
            }
            off += slot_size;
        }
    }
    metrics.import_stub_count = import_stubs.len();

    let image_base = sections.iter().map(|s| s.va).min().unwrap_or(0);
    let entry_va = elf.entry();
    if entry_va != 0
        && exec_sections
            .iter()
            .any(|s| entry_va >= s.va && entry_va < s.va.saturating_add(s.bytes.len() as u64))
    {
        upsert_seed(
            &mut seeds,
            &mut seed_idx,
            entry_va,
            None,
            None,
            SeedSource::EntryPoint,
        );
    }

    Ok(ParsedBinary {
        format: BinaryFormat::Elf,
        arch,
        is_arm64e: false,
        image_base,
        entry_va,
        fat_slices: Vec::new(),
        slice_range: 0..raw.len(),
        sections,
        exec_sections,
        ro_sections,
        seeds,
        import_stubs,
        imports_by_got_va,
        rebases_by_va: FxHashMap::default(),
        pdb_path: None,
        metrics,
    })
}

/// One x64 `RUNTIME_FUNCTION`: code range and `UNWIND_INFO` location, all as RVAs.
#[derive(Clone, Copy, Debug)]
struct PdataEntry {
    begin: u32,
    end: u32,
    unwind: u32,
}

/// `UNWIND_INFO` flag of an entry that continues another function's code.
const UNW_FLAG_CHAININFO: u8 = 0x4;

/// Returns the begin RVA of the entry that `unwind_info` continues, when it has `UNW_FLAG_CHAININFO`.
fn chained_parent(unwind_info: &[u8]) -> Option<u32> {
    let (&ver_flags, rest) = unwind_info.split_first()?;
    if (ver_flags >> 3) & UNW_FLAG_CHAININFO == 0 {
        return None;
    }
    // The parent RUNTIME_FUNCTION follows the unwind codes, padded to an even number of 2-byte slots.
    let codes = usize::from(*rest.get(1)?);
    let at = 4 + 2 * (codes + (codes & 1));
    let begin = unwind_info.get(at..at + 4)?;
    Some(u32::from_le_bytes([begin[0], begin[1], begin[2], begin[3]]))
}

/// Folds chained `.pdata` entries into the function they continue; returns one `(begin, end)` RVA range per function.
///
/// MSVC describes one function with several entries (for example when it shrink-wraps the prologue); every entry
/// after the first carries `UNW_FLAG_CHAININFO` and names the entry it continues. Seeding each entry as its own
/// function cut the real function short and made it look as if it never returned. A chained entry that does not
/// start where its function's code so far ends stays its own range, because a function record holds one range.
fn fold_chained_pdata<'a>(
    entries: &[PdataEntry],
    unwind_at: impl Fn(u32) -> Option<&'a [u8]>,
) -> Vec<(u32, u32)> {
    let by_begin: FxHashMap<u32, PdataEntry> = entries.iter().map(|e| (e.begin, *e)).collect();
    let root_of = |entry: &PdataEntry| {
        let mut cur = *entry;
        for _ in 0..32 {
            match unwind_at(cur.unwind)
                .and_then(chained_parent)
                .and_then(|p| by_begin.get(&p))
            {
                Some(parent) if parent.begin != cur.begin => cur = *parent,
                _ => break,
            }
        }
        cur.begin
    };

    let mut sorted = entries.to_vec();
    sorted.sort_unstable_by_key(|e| e.begin);
    let mut ranges: Vec<(u32, u32)> = Vec::with_capacity(sorted.len());
    let mut range_of_root: FxHashMap<u32, usize> = FxHashMap::default();
    for e in &sorted {
        let root = root_of(e);
        match range_of_root.get(&root) {
            Some(&i) if root != e.begin && ranges[i].1 == e.begin => ranges[i].1 = e.end,
            _ => {
                range_of_root.entry(e.begin).or_insert(ranges.len());
                ranges.push((e.begin, e.end));
            }
        }
    }
    ranges
}

fn parse_pe<'data>(
    raw: &'data [u8],
    pdb_override: Option<&Path>,
) -> Result<ParsedBinary<'data>, LoaderError> {
    let pe = PeFile64::parse(raw).map_err(|e| LoaderError::Parse(format!("PeFile64: {e}")))?;
    let image_base = pe.relative_address_base();
    let arch = match pe.architecture() {
        Architecture::X86_64 => BinaryArch::X86_64,
        Architecture::Aarch64 => BinaryArch::Arm64,
        other => return Err(LoaderError::UnsupportedFormat(format!("PE {other:?}"))),
    };

    let mut metrics = LoaderMetrics::default();
    let mut sections = Vec::new();
    let mut exec_sections = Vec::new();
    let mut ro_sections = Vec::new();

    for sec in pe.sections() {
        let name = sec.name().unwrap_or("").to_string();
        let va = sec.address();
        let data = sec.data().unwrap_or(&[]);
        let (file_off, file_sz) = sec.file_range().unwrap_or((0, 0));
        let executable = sec.kind() == SectionKind::Text;
        let is_rodata = !executable
            && (matches!(
                sec.kind(),
                SectionKind::ReadOnlyData | SectionKind::ReadOnlyString
            ) || name == ".rdata");

        if va != 0 && sec.size() > 0 {
            sections.push(SectionRecord {
                name: name.clone(),
                va,
                file_off: file_off as usize,
                file_size: (file_sz as usize).min(data.len()),
                virtual_size: sec.size(),
                executable,
                is_rodata,
                is_cstring: false,
            });
        }

        if executable && !data.is_empty() {
            exec_sections.push(CodeSection { va, bytes: data });
        } else if is_rodata && !data.is_empty() {
            ro_sections.push(RoSection {
                va,
                file_off: file_off as u32,
                bytes: data,
            });
        }
    }

    let mut seeds = Vec::new();
    let mut seed_idx = FxHashMap::default();

    // Parse .pdata (IMAGE_DIRECTORY_ENTRY_EXCEPTION) zero-copy into ImageRuntimeFunctionEntry slices.
    let dirs = pe.data_directories();
    let section_table = pe.section_table();
    if let Some(exc_dir) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        let rva = exc_dir.virtual_address.get(LE);
        let dir_size = exc_dir.size.get(LE) as usize;
        if let Some(exc_bytes) = section_table.pe_data_at(raw, rva) {
            let slice = &exc_bytes[..dir_size.min(exc_bytes.len())];
            let entry_size = std::mem::size_of::<pe::ImageRuntimeFunctionEntry>();
            let mut entries = Vec::with_capacity(slice.len() / entry_size);
            for chunk in slice.chunks_exact(entry_size) {
                let begin = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let end = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                let unwind = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
                if begin == 0 || end <= begin {
                    continue;
                }
                metrics.pdata_entry_count += 1;
                entries.push(PdataEntry { begin, end, unwind });
            }
            let ranges = if arch == BinaryArch::X86_64 {
                fold_chained_pdata(&entries, |rva| section_table.pe_data_at(raw, rva))
            } else {
                entries.iter().map(|e| (e.begin, e.end)).collect()
            };
            for (begin, end) in ranges {
                upsert_seed(
                    &mut seeds,
                    &mut seed_idx,
                    image_base + u64::from(begin),
                    Some(image_base + u64::from(end)),
                    None,
                    SeedSource::Pdata,
                );
            }
        }
    }

    // Parse EAT (Export Address Table)
    if let Ok(Some(export_table)) = pe.export_table()
        && let Ok(exports) = export_table.exports()
    {
        for exp in exports {
            if let ExportTarget::Address(rva) = exp.target {
                let va = image_base + u64::from(rva);
                metrics.eat_export_count += 1;
                let name = exp
                    .name
                    .map(|n| String::from_utf8_lossy(n).into_owned())
                    .unwrap_or_else(|| format!("ord_{}", exp.ordinal.0));
                upsert_seed(
                    &mut seeds,
                    &mut seed_idx,
                    va,
                    None,
                    Some(name),
                    SeedSource::Export,
                );
            }
        }
    }

    // Parse IAT (Import Address Table)
    let mut imports_by_got_va = FxHashMap::default();
    if let Ok(Some(import_table)) = pe.import_table()
        && let Ok(mut descs) = import_table.descriptors()
    {
        while let Ok(Some(desc)) = descs.next() {
            let dll = import_table
                .name(desc.name.get(LE))
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_else(|_| "unknown.dll".to_string());
            let ilt_rva = desc.original_first_thunk.get(LE);
            let iat_rva = desc.first_thunk.get(LE);
            let lookup_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };
            if lookup_rva == 0 || iat_rva == 0 {
                continue;
            }
            if let Ok(mut thunks) = import_table.thunks(lookup_rva) {
                let mut idx = 0u64;
                while let Ok(Some(thunk)) = thunks.next::<pe::ImageNtHeaders64>() {
                    let iat_va = image_base + u64::from(iat_rva) + idx * 8;
                    if let Ok(imp) = import_table.import::<pe::ImageNtHeaders64>(thunk) {
                        let sym = match imp {
                            PeImport::Name(_, name) => {
                                format!("{}!{}", dll, String::from_utf8_lossy(name))
                            }
                            PeImport::Ordinal(ord) => format!("{dll}!#{ord}"),
                        };
                        imports_by_got_va.insert(iat_va, sym);
                    }
                    idx += 1;
                }
            }
        }
    }
    metrics.got_import_count = imports_by_got_va.len();

    // Scan executable sections for `jmp qword ptr [rip + disp32]` (FF 25) IAT thunks
    let mut import_stubs = FxHashMap::default();
    if arch == BinaryArch::X86_64 && !imports_by_got_va.is_empty() {
        for sec in &exec_sections {
            let mut dec = X64Decoder::with_ip(64, sec.bytes, sec.va, X64Opts::NONE);
            while dec.can_decode() {
                let insn = dec.decode();
                if insn.mnemonic() == X64Mnemonic::Jmp
                    && insn.op0_kind() == OpKind::Memory
                    && insn.is_ip_rel_memory_operand()
                {
                    let target_got = insn.ip_rel_memory_address();
                    if let Some(name) = imports_by_got_va.get(&target_got) {
                        import_stubs.insert(
                            insn.ip(),
                            ImportStub {
                                stub_va: insn.ip(),
                                got_va: target_got,
                                symbol_name: name.clone(),
                                via_chained_bind: false,
                            },
                        );
                    }
                }
            }
        }
    }
    metrics.import_stub_count = import_stubs.len();

    let pdb_path = pe
        .pdb_info()
        .ok()
        .flatten()
        .map(|cv| String::from_utf8_lossy(cv.path()).into_owned());

    if let Some(pdb_file) = pdb_override {
        let pdb_syms = load_pdb_symbols(pdb_file, image_base)?;
        metrics.pdb_symbol_count = pdb_syms.len();
        for ps in pdb_syms {
            upsert_seed(
                &mut seeds,
                &mut seed_idx,
                ps.va,
                None,
                Some(ps.name),
                SeedSource::DebugInfo,
            );
        }
    }

    let entry_va = pe.entry();
    if entry_va != 0
        && exec_sections
            .iter()
            .any(|s| entry_va >= s.va && entry_va < s.va.saturating_add(s.bytes.len() as u64))
    {
        upsert_seed(
            &mut seeds,
            &mut seed_idx,
            entry_va,
            None,
            None,
            SeedSource::EntryPoint,
        );
    }

    Ok(ParsedBinary {
        format: BinaryFormat::Pe,
        arch,
        is_arm64e: false,
        image_base,
        entry_va,
        fat_slices: Vec::new(),
        slice_range: 0..raw.len(),
        sections,
        exec_sections,
        ro_sections,
        seeds,
        import_stubs,
        imports_by_got_va,
        rebases_by_va: FxHashMap::default(),
        pdb_path,
        metrics,
    })
}
