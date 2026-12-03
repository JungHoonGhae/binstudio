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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    MachO,
    Elf,
    Pe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryArch {
    Arm64,
    X86_64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SeedSource {
    FunctionStarts,
    UnwindInfo,
    EhFrame,
    Pdata,
    Symtab,
    Export,
    CallTarget,
}

#[derive(Debug, Clone)]
pub struct FatSliceInfo {
    pub arch: String,
    pub offset: usize,
    pub size: usize,
    pub is_arm64e: bool,
}

#[derive(Debug, Clone)]
pub struct CodeSection<'data> {
    pub name: String,
    pub va: u64,
    pub bytes: &'data [u8],
}

#[derive(Debug, Clone)]
pub struct RoSection<'data> {
    pub name: String,
    pub va: u64,
    pub file_off: u32,
    pub bytes: &'data [u8],
    pub is_cstring: bool,
}

#[derive(Debug, Clone)]
pub struct MappedSection<'data> {
    pub name: String,
    pub va: u64,
    pub size: u64,
    pub bytes: &'data [u8],
}

#[derive(Debug, Clone)]
pub struct FunctionSeed {
    pub start_va: u64,
    pub end_va: Option<u64>,
    pub name: Option<String>,
    pub source: SeedSource,
}

#[derive(Debug, Clone)]
pub struct ImportStub {
    pub stub_va: u64,
    pub got_va: u64,
    pub symbol_name: String,
    pub via_chained_bind: bool,
}

#[derive(Debug, Clone, Default)]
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
}

pub struct LoadedBinary<'data> {
    pub format: BinaryFormat,
    pub arch: BinaryArch,
    pub is_arm64e: bool,
    pub entry_va: u64,
    pub fat_slices: Vec<FatSliceInfo>,
    pub slice_data: &'data [u8],
    pub exec_sections: Vec<CodeSection<'data>>,
    pub ro_sections: Vec<RoSection<'data>>,
    pub mapped_sections: Vec<MappedSection<'data>>,
    pub seeds: Vec<FunctionSeed>,
    pub symbols_by_va: FxHashMap<u64, String>,
    pub import_stubs: FxHashMap<u64, ImportStub>,
    pub imports_by_got_va: FxHashMap<u64, String>,
    pub metrics: LoaderMetrics,
}

impl<'data> LoadedBinary<'data> {
    pub fn read_bytes_at_va(&self, va: u64, max_len: usize) -> Option<&'data [u8]> {
        for sec in &self.mapped_sections {
            if va >= sec.va && va < sec.va.saturating_add(sec.bytes.len() as u64) {
                let off = (va - sec.va) as usize;
                let end = (off + max_len).min(sec.bytes.len());
                return Some(&sec.bytes[off..end]);
            }
        }
        None
    }

    pub fn read_cstring_at_va(&self, va: u64) -> Option<String> {
        let bytes = self.read_bytes_at_va(va, 512)?;
        let nul = bytes.iter().position(|&b| b == 0)?;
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

    pub fn is_exec_va(&self, va: u64) -> bool {
        self.exec_sections
            .iter()
            .any(|s| va >= s.va && va < s.va.saturating_add(s.bytes.len() as u64))
    }

    pub fn resolve_symbol(&self, va: u64) -> Option<&str> {
        if let Some(stub) = self.import_stubs.get(&va) {
            return Some(&stub.symbol_name);
        }
        if let Some(name) = self.symbols_by_va.get(&va) {
            return Some(name);
        }
        None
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

pub fn demangle_symbol(raw: &str) -> String {
    let trimmed = raw.strip_prefix('_').unwrap_or(raw);
    if trimmed.starts_with("_R") || (trimmed.starts_with("_ZN") && trimmed.contains("17h")) {
        if let Ok(d) = rustc_demangle::try_demangle(trimmed) {
            return format!("{d:#}");
        }
        if let Ok(d) = rustc_demangle::try_demangle(raw) {
            return format!("{d:#}");
        }
    }
    if trimmed.starts_with("_Z") {
        if let Ok(sym) = cpp_demangle::Symbol::new(trimmed) {
            if let Ok(d) = sym.demangle() {
                return d;
            }
        }
    }
    if raw.starts_with('?') {
        if let Ok(d) =
            msvc_demangler::demangle(raw, msvc_demangler::DemangleFlags::COMPLETE)
        {
            return d;
        }
    }
    raw.to_string()
}

pub fn load_binary<'data>(raw: &'data [u8]) -> Result<LoadedBinary<'data>, String> {
    let kind = FileKind::parse(raw).map_err(|e| format!("FileKind::parse: {e}"))?;
    match kind {
        FileKind::MachOFat32 | FileKind::MachOFat64 | FileKind::MachO64 => load_macho(raw, kind),
        FileKind::Elf64 => load_elf(raw),
        FileKind::Pe64 => load_pe(raw),
        other => Err(format!("Unsupported binary file kind: {other:?}")),
    }
}

fn load_macho<'data>(raw: &'data [u8], kind: FileKind) -> Result<LoadedBinary<'data>, String> {
    let mut fat_slices = Vec::new();
    let (slice_data, is_arm64e_from_fat) = match kind {
        FileKind::MachOFat32 => {
            let fat = MachOFatFile32::parse(raw).map_err(|e| format!("MachOFat32: {e}"))?;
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
                    chosen = Some((arch.data(raw).map_err(|e| format!("fat slice: {e}"))?, arm64e));
                }
            }
            if let Some(c) = chosen {
                c
            } else {
                let first = fat
                    .arches()
                    .first()
                    .ok_or_else(|| "empty FAT32 binary".to_string())?;
                let arm64e = (first.cpusubtype().0 & 0xff) == macho::CPU_SUBTYPE_ARM64E.0;
                (
                    first.data(raw).map_err(|e| format!("fat slice: {e}"))?,
                    arm64e,
                )
            }
        }
        FileKind::MachOFat64 => {
            let fat = MachOFatFile64::parse(raw).map_err(|e| format!("MachOFat64: {e}"))?;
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
                    chosen = Some((arch.data(raw).map_err(|e| format!("fat slice: {e}"))?, arm64e));
                }
            }
            if let Some(c) = chosen {
                c
            } else {
                let first = fat
                    .arches()
                    .first()
                    .ok_or_else(|| "empty FAT64 binary".to_string())?;
                let arm64e = (first.cpusubtype().0 & 0xff) == macho::CPU_SUBTYPE_ARM64E.0;
                (
                    first.data(raw).map_err(|e| format!("fat slice: {e}"))?,
                    arm64e,
                )
            }
        }
        FileKind::MachO64 => (raw, false),
        _ => unreachable!(),
    };

    let macho = MachOFile64::<Endianness>::parse(slice_data)
        .map_err(|e| format!("MachOFile64::parse: {e}"))?;
    let endian = macho.endian();
    let arch = match macho.architecture() {
        Architecture::Aarch64 => BinaryArch::Arm64,
        Architecture::X86_64 => BinaryArch::X86_64,
        other => return Err(format!("Unsupported Mach-O architecture: {other:?}")),
    };
    let is_arm64e = is_arm64e_from_fat
        || (macho.macho_header().cpusubtype.get(endian).0 & 0xff) == macho::CPU_SUBTYPE_ARM64E.0;

    let mut metrics = LoaderMetrics::default();
    let mut exec_sections = Vec::new();
    let mut ro_sections = Vec::new();
    let mut mapped_sections = Vec::new();
    let mut stub_sections = Vec::new();

    for sec in macho.sections() {
        let name = sec.name().unwrap_or("").to_string();
        let va = sec.address();
        let data = sec.data().unwrap_or(&[]);
        let (file_off, _) = sec.file_range().unwrap_or((0, 0));
        if va != 0 && !data.is_empty() {
            mapped_sections.push(MappedSection {
                name: name.clone(),
                va,
                size: data.len() as u64,
                bytes: data,
            });
        }
        if name == "__stubs" || name == "__auth_stubs" {
            let ms = sec.macho_section();
            stub_sections.push((
                name.clone(),
                va,
                data,
                ms.reserved1.get(endian),
                ms.reserved2.get(endian),
            ));
        } else if name == "__text" || sec.kind() == SectionKind::Text {
            if !data.is_empty() {
                exec_sections.push(CodeSection {
                    name: name.clone(),
                    va,
                    bytes: data,
                });
            }
        } else if matches!(
            sec.kind(),
            SectionKind::ReadOnlyData | SectionKind::ReadOnlyString | SectionKind::ReadOnlyDataWithRel
        ) || matches!(
            name.as_str(),
            "__cstring" | "__const" | "__objc_methname" | "__objc_classname" | "__ustring"
        ) {
            if !data.is_empty() {
                ro_sections.push(RoSection {
                    name: name.clone(),
                    va,
                    file_off: file_off as u32,
                    bytes: data,
                    is_cstring: name == "__cstring" || sec.kind() == SectionKind::ReadOnlyString,
                });
            }
        }
    }

    let mut segments_vm_and_bytes: Vec<(u64, &'data [u8])> = Vec::new();
    let mut text_vmaddr: u64 = 0;
    let mut func_starts_cmd = None;
    let mut chained_cmd = None;
    let mut dysymtab_cmd = None;

    let mut cmds = macho
        .macho_load_commands()
        .map_err(|e| format!("load_commands: {e}"))?;
    while let Some(cmd) = cmds.next().map_err(|e| format!("cmd next: {e}"))? {
        if let Some((seg, _)) = cmd.segment_64().map_err(|e| format!("seg64: {e}"))? {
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
        } else if let Some(dysym) = cmd.dysymtab().map_err(|e| format!("dysym: {e}"))? {
            dysymtab_cmd = Some(dysym);
        } else if let Some(cf) = cmd
            .dyld_chained_fixups()
            .map_err(|e| format!("chained_fixups: {e}"))?
        {
            chained_cmd = Some(cf);
        } else if let Ok(LoadCommandVariant::LinkeditData(le)) = cmd.variant() {
            if le.cmd.get(endian) == macho::LC_FUNCTION_STARTS {
                func_starts_cmd = Some(le);
            }
        }
    }

    let mut seeds = Vec::new();
    let mut seed_idx = FxHashMap::default();

    if let Some(fs_cmd) = func_starts_cmd {
        if let Ok(mut iter) = fs_cmd.function_starts(endian, slice_data, text_vmaddr) {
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
    }

    if let Some(unwind_sec) = macho.section_by_name("__unwind_info") {
        if let Ok(unwind_bytes) = unwind_sec.data() {
            if let Ok(ui) = UnwindInfo::parse(unwind_bytes) {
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
        }
    }

    let mut symbols_by_va = FxHashMap::default();
    for sym in macho.symbols() {
        let addr = sym.address();
        if addr == 0 {
            continue;
        }
        if let Ok(raw_name) = sym.name() {
            if raw_name.is_empty() {
                continue;
            }
            if matches!(sym.kind(), SymbolKind::Text) {
                symbols_by_va
                    .entry(addr)
                    .or_insert_with(|| raw_name.to_string());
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
    }

    let mut imports_by_got_va = FxHashMap::default();
    if let Some(cf_cmd) = chained_cmd {
        if let Ok(fixups) = cf_cmd.chained_fixups(endian, slice_data) {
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

            if sym_name.is_none() {
                if let Some(ind) = indirect_syms {
                    let ind_idx = reserved1 as usize + idx;
                    if let Some(entry) = ind.get(ind_idx) {
                        if let Some(raw_idx) = entry.get(endian).index() {
                            if let Ok(sym) =
                                macho_symtab.symbol(object::SymbolIndex(raw_idx as usize))
                            {
                                if let Ok(bytes) = sym.name(endian, macho_symtab.strings()) {
                                    sym_name = Some(String::from_utf8_lossy(bytes).into_owned());
                                }
                            }
                        }
                    }
                }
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

    Ok(LoadedBinary {
        format: BinaryFormat::MachO,
        arch,
        is_arm64e,
        entry_va: macho.entry(),
        fat_slices,
        slice_data,
        exec_sections,
        ro_sections,
        mapped_sections,
        seeds,
        symbols_by_va,
        import_stubs,
        imports_by_got_va,
        metrics,
    })
}

fn decode_arm64_stub_got_va(stub_va: u64, bytes: &[u8]) -> Option<u64> {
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
                    if let Some(base) = pages.get(rn.reg.num() as usize).copied().flatten() {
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
                    if let Some(base) = pages.get(m.base.num() as usize).copied().flatten() {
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

fn load_elf<'data>(raw: &'data [u8]) -> Result<LoadedBinary<'data>, String> {
    let elf = ElfFile64::<Endianness>::parse(raw).map_err(|e| format!("ElfFile64: {e}"))?;
    let arch = match elf.architecture() {
        Architecture::X86_64 => BinaryArch::X86_64,
        Architecture::Aarch64 => BinaryArch::Arm64,
        other => return Err(format!("Unsupported ELF architecture: {other:?}")),
    };

    let mut metrics = LoaderMetrics::default();
    let mut exec_sections = Vec::new();
    let mut ro_sections = Vec::new();
    let mut mapped_sections = Vec::new();
    let mut plt_sections = Vec::new();
    let mut eh_frame_sec: Option<(u64, &'data [u8])> = None;
    let mut text_va_opt: Option<u64> = None;

    for sec in elf.sections() {
        let name = sec.name().unwrap_or("").to_string();
        let va = sec.address();
        let data = sec.data().unwrap_or(&[]);
        let (file_off, _) = sec.file_range().unwrap_or((0, 0));
        if va != 0 && !data.is_empty() {
            mapped_sections.push(MappedSection {
                name: name.clone(),
                va,
                size: data.len() as u64,
                bytes: data,
            });
        }
        if name == ".text" {
            text_va_opt = Some(va);
        }
        if name == ".eh_frame" {
            eh_frame_sec = Some((va, data));
        }
        if name == ".plt" || name == ".plt.sec" || name == ".plt.got" {
            plt_sections.push((name, va, data));
        } else if sec.kind() == SectionKind::Text && !data.is_empty() {
            exec_sections.push(CodeSection {
                name,
                va,
                bytes: data,
            });
        } else if matches!(
            sec.kind(),
            SectionKind::ReadOnlyData | SectionKind::ReadOnlyString | SectionKind::ReadOnlyDataWithRel
        ) || matches!(name.as_str(), ".rodata" | ".rodata.str1.1" | ".rodata.str1.8")
        {
            if !data.is_empty() {
                ro_sections.push(RoSection {
                    name: name.clone(),
                    va,
                    file_off: file_off as u32,
                    bytes: data,
                    is_cstring: name.contains("rodata"),
                });
            }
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
            if let CieOrFde::Fde(partial) = entry {
                if let Ok(fde) = partial.parse(EhFrame::cie_from_offset) {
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
    }

    let mut symbols_by_va = FxHashMap::default();
    for sym in elf.symbols().chain(elf.dynamic_symbols()) {
        let addr = sym.address();
        if addr == 0 {
            continue;
        }
        if let Ok(name) = sym.name() {
            if name.is_empty() {
                continue;
            }
            if matches!(sym.kind(), SymbolKind::Text) {
                symbols_by_va
                    .entry(addr)
                    .or_insert_with(|| name.to_string());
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
    }

    let mut imports_by_got_va = FxHashMap::default();
    let dynsym_table = elf.dynamic_symbol_table();
    let resolve_dyn_sym = |sym_idx: object::SymbolIndex| -> Option<String> {
        if let Some(ref dt) = dynsym_table {
            if let Ok(sym) = dt.symbol_by_index(sym_idx) {
                if let Ok(name) = sym.name() {
                    if !name.is_empty() {
                        return Some(name.to_string());
                    }
                }
            }
        }
        if let Ok(sym) = elf.symbol_by_index(sym_idx) {
            if let Ok(name) = sym.name() {
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
        None
    };

    if let Some(relocs) = elf.dynamic_relocations() {
        for (offset, reloc) in relocs {
            if let RelocationTarget::Symbol(sym_idx) = reloc.target() {
                if let Some(name) = resolve_dyn_sym(sym_idx) {
                    imports_by_got_va.insert(offset, name);
                }
            }
        }
    }
    for sec in elf.sections() {
        let sname = sec.name().unwrap_or("");
        if sname == ".rela.plt" || sname == ".rela.dyn" {
            for (addr, reloc) in sec.relocations() {
                if let RelocationTarget::Symbol(sym_idx) = reloc.target() {
                    if let Some(name) = resolve_dyn_sym(sym_idx) {
                        imports_by_got_va.entry(addr).or_insert(name);
                    }
                }
            }
        }
    }
    metrics.got_import_count = imports_by_got_va.len();

    let mut import_stubs = FxHashMap::default();
    for (sec_name, sec_va, sec_bytes) in plt_sections {
        if arch != BinaryArch::X86_64 {
            continue;
        }
        let slot_size = 16usize;
        let start_slot = if sec_name == ".plt" { 1 } else { 0 };
        let n_slots = sec_bytes.len() / slot_size;
        for slot in start_slot..n_slots {
            let off = slot * slot_size;
            let stub_va = sec_va + off as u64;
            let stub_bytes = &sec_bytes[off..off + slot_size];
            let mut dec = X64Decoder::with_ip(64, stub_bytes, stub_va, X64Opts::NONE);
            while dec.can_decode() {
                let insn = dec.decode();
                if insn.mnemonic() == X64Mnemonic::Jmp && insn.is_ip_rel_memory_operand() {
                    let got_va = insn.ip_rel_memory_address();
                    if let Some(sym_name) = imports_by_got_va.get(&got_va) {
                        import_stubs.insert(
                            stub_va,
                            ImportStub {
                                stub_va,
                                got_va,
                                symbol_name: sym_name.clone(),
                                via_chained_bind: false,
                            },
                        );
                        break;
                    }
                }
            }
        }
    }
    metrics.import_stub_count = import_stubs.len();

    Ok(LoadedBinary {
        format: BinaryFormat::Elf,
        arch,
        is_arm64e: false,
        entry_va: elf.entry(),
        fat_slices: Vec::new(),
        slice_data: raw,
        exec_sections,
        ro_sections,
        mapped_sections,
        seeds,
        symbols_by_va,
        import_stubs,
        imports_by_got_va,
        metrics,
    })
}

fn load_pe<'data>(raw: &'data [u8]) -> Result<LoadedBinary<'data>, String> {
    let pe = PeFile64::parse(raw).map_err(|e| format!("PeFile64: {e}"))?;
    let image_base = pe.relative_address_base();
    let arch = match pe.architecture() {
        Architecture::X86_64 => BinaryArch::X86_64,
        Architecture::Aarch64 => BinaryArch::Arm64,
        other => return Err(format!("Unsupported PE architecture: {other:?}")),
    };

    let mut metrics = LoaderMetrics::default();
    let mut exec_sections = Vec::new();
    let mut ro_sections = Vec::new();
    let mut mapped_sections = Vec::new();

    for sec in pe.sections() {
        let name = sec.name().unwrap_or("").to_string();
        let va = sec.address();
        let data = sec.data().unwrap_or(&[]);
        let (file_off, _) = sec.file_range().unwrap_or((0, 0));
        if va != 0 && !data.is_empty() {
            mapped_sections.push(MappedSection {
                name: name.clone(),
                va,
                size: data.len() as u64,
                bytes: data,
            });
        }
        if sec.kind() == SectionKind::Text && !data.is_empty() {
            exec_sections.push(CodeSection {
                name,
                va,
                bytes: data,
            });
        } else if matches!(
            sec.kind(),
            SectionKind::ReadOnlyData | SectionKind::ReadOnlyString
        ) || name == ".rdata"
        {
            if !data.is_empty() {
                ro_sections.push(RoSection {
                    name,
                    va,
                    file_off: file_off as u32,
                    bytes: data,
                    is_cstring: false,
                });
            }
        }
    }

    let mut seeds = Vec::new();
    let mut seed_idx = FxHashMap::default();
    let mut symbols_by_va = FxHashMap::default();

    // Parse .pdata (IMAGE_DIRECTORY_ENTRY_EXCEPTION) zero-copy into ImageRuntimeFunctionEntry slices.
    let dirs = pe.data_directories();
    let sections = pe.section_table();
    if let Some(exc_dir) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        let rva = exc_dir.virtual_address.get(LE);
        let dir_size = exc_dir.size.get(LE) as usize;
        if let Some(exc_bytes) = sections.pe_data_at(raw, rva) {
            let slice = &exc_bytes[..dir_size.min(exc_bytes.len())];
            let entry_size = std::mem::size_of::<pe::ImageRuntimeFunctionEntry>();
            for chunk in slice.chunks_exact(entry_size) {
                let begin = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let end = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                if begin == 0 || end <= begin {
                    continue;
                }
                let start_va = image_base + u64::from(begin);
                let end_va = image_base + u64::from(end);
                metrics.pdata_entry_count += 1;
                upsert_seed(
                    &mut seeds,
                    &mut seed_idx,
                    start_va,
                    Some(end_va),
                    None,
                    SeedSource::Pdata,
                );
            }
        }
    }

    // Parse EAT (Export Address Table)
    if let Ok(Some(export_table)) = pe.export_table() {
        if let Ok(exports) = export_table.exports() {
            for exp in exports {
                if let ExportTarget::Address(rva) = exp.target {
                    let va = image_base + u64::from(rva);
                    metrics.eat_export_count += 1;
                    let name = exp
                        .name
                        .map(|n| String::from_utf8_lossy(n).into_owned())
                        .unwrap_or_else(|| format!("ord_{}", exp.ordinal.0));
                    symbols_by_va.entry(va).or_insert_with(|| name.clone());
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
    }

    // Parse IAT (Import Address Table)
    let mut imports_by_got_va = FxHashMap::default();
    if let Ok(Some(import_table)) = pe.import_table() {
        if let Ok(mut descs) = import_table.descriptors() {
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

    Ok(LoadedBinary {
        format: BinaryFormat::Pe,
        arch,
        is_arm64e: false,
        entry_va: pe.entry(),
        fat_slices: Vec::new(),
        slice_data: raw,
        exec_sections,
        ro_sections,
        mapped_sections,
        seeds,
        symbols_by_va,
        import_stubs,
        imports_by_got_va,
        metrics,
    })
}
