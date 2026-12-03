use decompiler_spike::index::{XrefKind, index_bytes};
use decompiler_spike::ir::lower_to_ssa;
use decompiler_spike::lift_arm64::lift_arm64_function;
use decompiler_spike::lift_x86_64::lift_x86_64_function;
use decompiler_spike::loader::{BinaryArch, BinaryFormat, SeedSource, load_binary};
use decompiler_spike::structure::decompile_to_c;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture_c_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample.c")
}

fn ensure_compiled_fixtures() -> PathBuf {
    let dir = PathBuf::from("/tmp/hexveil-spike-test-fixtures");
    std::fs::create_dir_all(&dir).expect("mkdir fixtures");
    let src = fixture_c_path();

    let arm_o0 = dir.join("sample_arm64_O0");
    let arm_o2 = dir.join("sample_arm64_O2");
    let x64_o0 = dir.join("sample_x64_O0");
    let x64_o2 = dir.join("sample_x64_O2");

    for (opt, out) in [("-O0", &arm_o0), ("-O2", &arm_o2)] {
        if !out.exists() {
            let st = Command::new("clang")
                .args(["-target", "arm64-apple-darwin", opt, "-g"])
                .arg(&src)
                .arg("-o")
                .arg(out)
                .status()
                .expect("run clang arm64");
            assert!(st.success(), "clang arm64 {opt} failed");
        }
    }
    for (opt, out) in [("-O0", &x64_o0), ("-O2", &x64_o2)] {
        if !out.exists() {
            let st = Command::new("/opt/homebrew/bin/x86_64-linux-gnu-gcc")
                .args([opt, "-g"])
                .arg(&src)
                .arg("-o")
                .arg(out)
                .status()
                .expect("run x86_64-linux-gnu-gcc");
            assert!(st.success(), "gcc x86_64 {opt} failed");
        }
    }
    dir
}

#[test]
fn test_macho_loader_and_stub_resolution() {
    let dir = ensure_compiled_fixtures();
    let bytes = std::fs::read(dir.join("sample_arm64_O2")).unwrap();
    let loaded = load_binary(&bytes).unwrap();
    assert_eq!(loaded.format, BinaryFormat::MachO);
    assert_eq!(loaded.arch, BinaryArch::Arm64);
    assert!(loaded.metrics.function_starts_count >= 5);
    assert!(loaded.metrics.unwind_info_count >= 1);
    assert!(loaded.metrics.chained_bind_count >= 2);

    let stub_names: Vec<&str> = loaded
        .import_stubs
        .values()
        .map(|s| s.symbol_name.as_str())
        .collect();
    assert!(
        stub_names.iter().any(|n| n.contains("printf")),
        "missing _printf stub: {stub_names:?}"
    );
    assert!(
        stub_names.iter().any(|n| n.contains("malloc")),
        "missing _malloc stub: {stub_names:?}"
    );
    assert!(
        loaded.import_stubs.values().all(|s| s.via_chained_bind),
        "expected FixupBind resolution on macOS Mach-O"
    );

    let idx = index_bytes(&bytes).unwrap();
    let printf_stub = loaded
        .import_stubs
        .values()
        .find(|s| s.symbol_name.contains("printf"))
        .unwrap();
    let printf_xrefs = idx.xrefs_to(printf_stub.stub_va);
    assert!(
        printf_xrefs.iter().any(|x| x.kind() == Some(XrefKind::Call)),
        "expected call xref targeting _printf stub"
    );
    assert!(
        idx.external_names.iter().any(|n| n.contains("printf")),
        "expected _printf in CSR external_names"
    );
}

#[test]
fn test_macho_fat_universal_and_arm64e_pac_fixups() {
    let ls_path = Path::new("/bin/ls");
    if !ls_path.exists() {
        return;
    }
    let bytes = std::fs::read(ls_path).unwrap();
    let loaded = load_binary(&bytes).unwrap();
    assert_eq!(loaded.format, BinaryFormat::MachO);
    assert_eq!(loaded.arch, BinaryArch::Arm64);
    assert!(loaded.is_arm64e, "/bin/ls arm64 slice should be arm64e");
    assert!(
        loaded.fat_slices.len() >= 2,
        "expected FAT slices in /bin/ls"
    );
    assert!(
        loaded.metrics.chained_auth_bind_count > 0,
        "expected FixupAuth PAC binds in /bin/ls"
    );
    assert!(
        loaded.metrics.import_stub_count > 10,
        "expected __auth_stubs resolution in /bin/ls"
    );
}

#[test]
fn test_elf_x86_64_loader_and_plt_resolution() {
    let dir = ensure_compiled_fixtures();
    let bytes = std::fs::read(dir.join("sample_x64_O2")).unwrap();
    let loaded = load_binary(&bytes).unwrap();
    assert_eq!(loaded.format, BinaryFormat::Elf);
    assert_eq!(loaded.arch, BinaryArch::X86_64);
    assert!(loaded.metrics.eh_frame_fde_count >= 5);

    let stub_names: Vec<&str> = loaded
        .import_stubs
        .values()
        .map(|s| s.symbol_name.as_str())
        .collect();
    assert!(
        stub_names.contains(&"printf"),
        "missing printf PLT stub: {stub_names:?}"
    );
    assert!(
        stub_names.contains(&"malloc"),
        "missing malloc PLT stub: {stub_names:?}"
    );

    let idx = index_bytes(&bytes).unwrap();
    let printf_stub = loaded
        .import_stubs
        .values()
        .find(|s| s.symbol_name == "printf")
        .unwrap();
    assert!(
        idx.xrefs_to(printf_stub.stub_va)
            .iter()
            .any(|x| x.kind() == Some(XrefKind::Call)),
        "expected call xref targeting printf@plt"
    );
}

/// Build a valid minimal PE64 binary in memory containing `.text` (with `FF 25` IAT jmp thunks
/// and an exported function), `.rdata` (IAT/ILT + EAT), and `.pdata` (`IMAGE_RUNTIME_FUNCTION_ENTRY`).
fn build_synthetic_pe64() -> Vec<u8> {
    let mut img = vec![0u8; 0x3000];
    // DOS header
    img[0..2].copy_from_slice(b"MZ");
    img[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    // PE signature at 0x80
    let pe_off = 0x80usize;
    img[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");

    // COFF FileHeader (20 bytes) at 0x84
    let coff = pe_off + 4;
    img[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // Machine: AMD64
    img[coff + 2..coff + 4].copy_from_slice(&3u16.to_le_bytes()); // NumberOfSections: 3
    img[coff + 16..coff + 18].copy_from_slice(&0x00f0u16.to_le_bytes()); // SizeOfOptionalHeader: 240
    img[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes()); // Characteristics: EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // Optional Header PE32+ (240 bytes) at 0x98
    let opt = coff + 20;
    img[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes()); // Magic PE32+
    img[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
    img[opt + 24..opt + 32].copy_from_slice(&0x14000_0000u64.to_le_bytes()); // ImageBase
    img[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    img[opt + 36..opt + 40].copy_from_slice(&0x0200u32.to_le_bytes()); // FileAlignment
    img[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
    img[opt + 60..opt + 64].copy_from_slice(&0x0400u32.to_le_bytes()); // SizeOfHeaders
    img[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // Subsystem CUI
    img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

    // DataDirectories start at opt + 112
    let dd = opt + 112;
    // [0] Export Table: RVA 0x2200, Size 0x80
    img[dd..dd + 4].copy_from_slice(&0x2200u32.to_le_bytes());
    img[dd + 4..dd + 8].copy_from_slice(&0x80u32.to_le_bytes());
    // [1] Import Table: RVA 0x2000, Size 40
    img[dd + 8..dd + 12].copy_from_slice(&0x2000u32.to_le_bytes());
    img[dd + 12..dd + 16].copy_from_slice(&40u32.to_le_bytes());
    // [3] Exception Table (.pdata): RVA 0x2400, Size 24 (2 entries)
    img[dd + 24..dd + 28].copy_from_slice(&0x2400u32.to_le_bytes());
    img[dd + 28..dd + 32].copy_from_slice(&24u32.to_le_bytes());

    // Section Headers at opt + 240
    let sec = opt + 240;
    let write_sec = |buf: &mut [u8], idx: usize, name: &[u8; 8], vsz: u32, rva: u32, rsz: u32, raw_off: u32, chars: u32| {
        let s = sec + idx * 40;
        buf[s..s + 8].copy_from_slice(name);
        buf[s + 8..s + 12].copy_from_slice(&vsz.to_le_bytes());
        buf[s + 12..s + 16].copy_from_slice(&rva.to_le_bytes());
        buf[s + 16..s + 20].copy_from_slice(&rsz.to_le_bytes());
        buf[s + 20..s + 24].copy_from_slice(&raw_off.to_le_bytes());
        buf[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
    };
    write_sec(&mut img, 0, b".text\0\0\0", 0x1000, 0x1000, 0x1000, 0x1000, 0x60000020);
    write_sec(&mut img, 1, b".rdata\0\0", 0x1000, 0x2000, 0x1000, 0x2000, 0x40000040);
    write_sec(&mut img, 2, b".pdata\0\0", 0x1000, 0x3000, 0x0000, 0x2000, 0x40000040);

    // .text at 0x1000 (RVA 0x1000):
    // 0x1000: exported_add: lea eax, [rcx+rdx]; ret => 8d 04 11 c3
    img[0x1000..0x1004].copy_from_slice(&[0x8d, 0x04, 0x11, 0xc3]);
    // 0x1010: thunk0 -> jmp qword ptr [rip + disp32] targeting IAT[0] at RVA 0x2060
    // next_ip = 0x1016, disp32 = 0x2060 - 0x1016 = 0x104a
    img[0x1010..0x1016].copy_from_slice(&[0xff, 0x25, 0x4a, 0x10, 0x00, 0x00]);
    // 0x1020: thunk1 -> jmp qword ptr [rip + disp32] targeting IAT[1] at RVA 0x2068
    // next_ip = 0x1026, disp32 = 0x2068 - 0x1026 = 0x1042
    img[0x1020..0x1026].copy_from_slice(&[0xff, 0x25, 0x42, 0x10, 0x00, 0x00]);

    // .rdata at 0x2000 (RVA 0x2000):
    // Import Descriptor 0 (20 bytes) + null terminator (20 bytes)
    img[0x2000..0x2004].copy_from_slice(&0x2040u32.to_le_bytes()); // OriginalFirstThunk (ILT)
    img[0x200c..0x2010].copy_from_slice(&0x2080u32.to_le_bytes()); // Name RVA ("KERNEL32.dll")
    img[0x2010..0x2014].copy_from_slice(&0x2060u32.to_le_bytes()); // FirstThunk (IAT)
    // ILT at 0x2040: two 8-byte entries + null
    img[0x2040..0x2048].copy_from_slice(&0x2090u64.to_le_bytes()); // ExitProcess hint/name
    img[0x2048..0x2050].copy_from_slice(&0x20a0u64.to_le_bytes()); // GetStdHandle hint/name
    // IAT at 0x2060
    img[0x2060..0x2068].copy_from_slice(&0x2090u64.to_le_bytes());
    img[0x2068..0x2070].copy_from_slice(&0x20a0u64.to_le_bytes());
    // Strings
    img[0x2080..0x208d].copy_from_slice(b"KERNEL32.dll\0");
    img[0x2092..0x209e].copy_from_slice(b"ExitProcess\0");
    img[0x20a2..0x20af].copy_from_slice(b"GetStdHandle\0");

    // EAT at 0x2200 (RVA 0x2200, 40-byte ImageExportDirectory)
    img[0x220c..0x2210].copy_from_slice(&0x2240u32.to_le_bytes()); // Name RVA
    img[0x2210..0x2214].copy_from_slice(&1u32.to_le_bytes()); // Base = 1
    img[0x2214..0x2218].copy_from_slice(&1u32.to_le_bytes()); // NumberOfFunctions = 1
    img[0x2218..0x221c].copy_from_slice(&1u32.to_le_bytes()); // NumberOfNames = 1
    img[0x221c..0x2220].copy_from_slice(&0x2228u32.to_le_bytes()); // AddressOfFunctions
    img[0x2220..0x2224].copy_from_slice(&0x222cu32.to_le_bytes()); // AddressOfNames
    img[0x2224..0x2228].copy_from_slice(&0x2230u32.to_le_bytes()); // AddressOfNameOrdinals
    img[0x2228..0x222c].copy_from_slice(&0x1000u32.to_le_bytes()); // func RVA
    img[0x222c..0x2230].copy_from_slice(&0x2250u32.to_le_bytes()); // name RVA
    img[0x2230..0x2232].copy_from_slice(&0u16.to_le_bytes()); // ordinal index 0
    img[0x2240..0x224a].copy_from_slice(b"synth.dll\0");
    img[0x2250..0x225d].copy_from_slice(b"exported_add\0");

    // .pdata entries at RVA 0x2400 (file offset 0x2400)
    // Entry 0: 0x1000..0x1004
    img[0x2400..0x2404].copy_from_slice(&0x1000u32.to_le_bytes());
    img[0x2404..0x2408].copy_from_slice(&0x1004u32.to_le_bytes());
    img[0x2408..0x240c].copy_from_slice(&0x2500u32.to_le_bytes());
    // Entry 1: 0x1010..0x1026
    img[0x240c..0x2410].copy_from_slice(&0x1010u32.to_le_bytes());
    img[0x2410..0x2414].copy_from_slice(&0x1026u32.to_le_bytes());
    img[0x2414..0x2418].copy_from_slice(&0x2510u32.to_le_bytes());

    img
}

#[test]
fn test_pe_x86_64_pdata_iat_eat_loader() {
    let pe_bytes = build_synthetic_pe64();
    let loaded = load_binary(&pe_bytes).unwrap();
    assert_eq!(loaded.format, BinaryFormat::Pe);
    assert_eq!(loaded.arch, BinaryArch::X86_64);
    assert_eq!(loaded.metrics.pdata_entry_count, 2);
    assert_eq!(loaded.metrics.eat_export_count, 1);
    assert_eq!(loaded.metrics.got_import_count, 2);
    assert_eq!(loaded.metrics.import_stub_count, 2);

    assert_eq!(
        loaded.symbols_by_va.get(&0x14000_1000).map(String::as_str),
        Some("exported_add")
    );
    assert_eq!(
        loaded.import_stubs.get(&0x14000_1010).map(|s| s.symbol_name.as_str()),
        Some("KERNEL32.dll!ExitProcess")
    );
    assert_eq!(
        loaded.import_stubs.get(&0x14000_1020).map(|s| s.symbol_name.as_str()),
        Some("KERNEL32.dll!GetStdHandle")
    );
    assert!(
        loaded
            .seeds
            .iter()
            .any(|s| s.start_va == 0x14000_1000 && s.source == SeedSource::Pdata)
    );
}

#[test]
fn test_pe_x86_64_real_clang_lld_dll() {
    let pe_path = Path::new("/tmp/hexveil-spike-fixtures/sample_pe.dll");
    if !pe_path.exists() {
        return;
    }
    let bytes = std::fs::read(pe_path).unwrap();
    let loaded = load_binary(&bytes).unwrap();
    assert_eq!(loaded.format, BinaryFormat::Pe);
    assert_eq!(loaded.arch, BinaryArch::X86_64);
    assert!(loaded.metrics.pdata_entry_count >= 3);
    assert!(loaded.metrics.eat_export_count >= 3);
    assert!(
        loaded
            .symbols_by_va
            .values()
            .any(|n| n == "classify_signed_unsigned")
    );
}

fn decompile_all_targets(path: &Path) -> Vec<(String, String)> {
    let raw = std::fs::read(path).unwrap();
    let loaded = load_binary(&raw).unwrap();
    let idx = index_bytes(&raw).unwrap();
    let targets = [
        "classify_signed_unsigned",
        "sum_array",
        "count_steps",
        "local_array_and_call",
        "alloc_helper",
    ];
    let mut out = Vec::new();
    for t in targets {
        let pos = (0..idx.functions.len())
            .find(|&i| {
                let n = idx.function_name(i);
                let clean = n.strip_prefix('_').unwrap_or(n);
                clean == t
            })
            .unwrap_or_else(|| panic!("missing function {t} in {}", path.display()));
        let rec = &idx.functions[pos];
        let len = rec.end_va.saturating_sub(rec.start_va) as usize;
        let bytes = loaded.read_bytes_at_va(rec.start_va, len).unwrap();
        let low = match loaded.arch {
            BinaryArch::Arm64 => {
                lift_arm64_function(&loaded, idx.function_name(pos), rec.start_va, rec.end_va, bytes)
            }
            BinaryArch::X86_64 => {
                lift_x86_64_function(&loaded, idx.function_name(pos), rec.start_va, rec.end_va, bytes)
            }
        };
        let ssa = lower_to_ssa(low, &loaded);
        let c = decompile_to_c(&ssa, &loaded);
        out.push((t.to_string(), c));
    }
    out
}

#[test]
fn test_end_to_end_decompile_and_clang_syntax_check() {
    let dir = ensure_compiled_fixtures();
    let builds = [
        dir.join("sample_arm64_O0"),
        dir.join("sample_arm64_O2"),
        dir.join("sample_x64_O0"),
        dir.join("sample_x64_O2"),
    ];

    for (b_idx, path) in builds.iter().enumerate() {
        let results = decompile_all_targets(path);
        let mut combined_c = String::from(
            "#include <stdint.h>\n#include <stddef.h>\n\
             int printf(const char *fmt, ...);\n\
             void *malloc(size_t s);\n\
             void free(void *p);\n\
             void abort(void);\n\
             void __stack_chk_fail(void);\n\
             int32_t sum_array();\n",
        );

        for (name, c) in &results {
            assert!(
                !c.contains("TODO") && !c.contains("UNIMPL") && !c.contains("???"),
                "placeholder found in {name} ({}):\n{c}",
                path.display()
            );
            match name.as_str() {
                "classify_signed_unsigned" => {
                    assert!(
                        c.contains("if") && (c.contains("100u") || c.contains("50u")),
                        "missing branch/unsigned cmp in {name}:\n{c}"
                    );
                }
                "count_steps" => {
                    assert!(
                        c.contains("while") || c.contains("do {"),
                        "missing loop in {name}:\n{c}"
                    );
                }
                "local_array_and_call" => {
                    assert!(c.contains("buf_0"), "missing local array in {name}:\n{c}");
                    assert!(c.contains("sum_array("), "missing helper call in {name}:\n{c}");
                    assert!(
                        c.contains("printf(\"total=%d\\n\""),
                        "missing printf literal in {name}:\n{c}"
                    );
                }
                "alloc_helper" => {
                    assert!(c.contains("malloc("), "missing malloc in {name}:\n{c}");
                    assert!(c.contains("free("), "missing free in {name}:\n{c}");
                }
                _ => {}
            }
            // Strip sum_array forward prototype collision if sum_array is emitted
            if name != "sum_array" {
                combined_c.push_str(c);
                combined_c.push('\n');
            } else {
                // Verify sum_array compiles standalone in its own translation unit
                let sa_c = format!(
                    "#include <stdint.h>\n#include <stddef.h>\n{c}\n"
                );
                let sa_path = dir.join(format!("decompiled_sum_{b_idx}.c"));
                std::fs::write(&sa_path, sa_c).unwrap();
                let st = Command::new("clang")
                    .args(["-fsyntax-only", "-Wno-everything"])
                    .arg(&sa_path)
                    .status()
                    .unwrap();
                assert!(st.success(), "clang -fsyntax-only failed for sum_array ({}):\n{c}", path.display());
            }
        }

        let out_c = dir.join(format!("decompiled_{b_idx}.c"));
        std::fs::write(&out_c, &combined_c).unwrap();
        let st = Command::new("clang")
            .args(["-fsyntax-only", "-Wno-everything"])
            .arg(&out_c)
            .status()
            .unwrap();
        assert!(
            st.success(),
            "clang -fsyntax-only failed for {}:\n{combined_c}",
            path.display()
        );
    }
}

#[test]
fn test_arm64_exarmo_vs_farm64_decode_parity() {
    let dir = ensure_compiled_fixtures();
    let bytes = std::fs::read(dir.join("sample_arm64_O2")).unwrap();
    let loaded = load_binary(&bytes).unwrap();
    let text = &loaded.exec_sections[0];
    let limit = (text.bytes.len() / 4).min(2000);

    let mut farm_dec = farm64::Decoder::new(
        &text.bytes[..limit * 4],
        text.va,
        farm64::DecoderOptions::NONE,
    );
    let mut farm_insn = farm64::Instruction::default();

    for i in 0..limit {
        let off = i * 4;
        let word = u32::from_le_bytes([
            text.bytes[off],
            text.bytes[off + 1],
            text.bytes[off + 2],
            text.bytes[off + 3],
        ]);
        let ex_res = exarmo_aarch64::decode_word(word);
        farm_dec.decode_into(&mut farm_insn);
        assert!(
            ex_res.is_ok(),
            "exarmo failed at word {word:#010x}"
        );
        assert!(
            !farm_insn.is_invalid(),
            "fARM64 failed at word {word:#010x}"
        );
    }
}
