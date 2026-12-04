use std::process::Command;

use binstudio_loader::{
    BinaryArch, BinaryFormat, LoadOptions, SymbolLang, demangle_symbol_detailed,
    detect_symbol_lang, disassemble_slice, index::BinaryIndex,
};

const SAMPLE_C: &str = r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline))
int32_t sum_array(const int32_t *arr, int32_t n) {
    int32_t acc = 0;
    for (int32_t i = 0; i < n; i++) {
        acc += arr[i];
    }
    return acc;
}

__attribute__((noinline))
int32_t alloc_helper(uint32_t n) {
    int32_t *p = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    if (!p) {
        return -1;
    }
    for (uint32_t i = 0; i < n; i++) {
        p[i] = (int32_t)(i + 1u);
    }
    int32_t s = sum_array(p, (int32_t)n);
    free(p);
    printf("total=%d\n", s);
    return s;
}

int main(void) {
    return alloc_helper(4u);
}
"#;

#[cfg(target_os = "macos")]
#[test]
fn test_macho_arm64_loader_stubs_csr_and_disasm() {
    use binstudio_loader::XrefKind;
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("sample.c");
    let bin = dir.path().join("sample_arm64_O2");
    std::fs::write(&src, SAMPLE_C).unwrap();

    let st = Command::new("clang")
        .args(["-target", "arm64-apple-darwin", "-O2", "-g"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("run clang");
    assert!(st.success(), "clang failed");

    let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
    assert_eq!(idx.format, BinaryFormat::MachO);
    assert_eq!(idx.arch, BinaryArch::Arm64);
    assert!(idx.metrics.function_starts_count >= 3);
    assert!(idx.metrics.unwind_info_count >= 1);
    assert!(idx.metrics.chained_bind_count >= 2);
    assert!(idx.metrics.import_stub_count >= 2);
    assert!(!idx.sha256_hex().is_empty());

    let stub_names: Vec<&str> = idx
        .import_stubs
        .values()
        .map(|s| s.symbol_name.as_str())
        .collect();
    assert!(
        stub_names.iter().any(|n| n.contains("printf")),
        "missing printf stub: {stub_names:?}"
    );
    assert!(
        stub_names.iter().any(|n| n.contains("malloc")),
        "missing malloc stub: {stub_names:?}"
    );
    assert!(
        idx.import_stubs.values().all(|s| s.via_chained_bind),
        "expected FixupBind resolution on macOS Mach-O"
    );

    let printf_stub = idx
        .import_stubs
        .values()
        .find(|s| s.symbol_name.contains("printf"))
        .unwrap();
    let printf_xrefs = idx.xrefs_to(printf_stub.stub_va);
    assert!(
        printf_xrefs
            .iter()
            .any(|x| x.kind() == Some(XrefKind::Call)),
        "expected call xref targeting printf stub"
    );

    let sum_id = (0..idx.functions.len() as u32)
        .find(|&id| idx.raw_function_name(id).contains("sum_array"))
        .expect("sum_array function");
    let alloc_id = (0..idx.functions.len() as u32)
        .find(|&id| idx.raw_function_name(id).contains("alloc_helper"))
        .expect("alloc_helper function");

    assert!(
        idx.callers_of(sum_id).contains(&alloc_id),
        "expected alloc_helper in callers_of(sum_array)"
    );
    assert!(
        idx.callees_of(alloc_id).contains(&sum_id),
        "expected sum_array in callees_of(alloc_helper)"
    );
    assert!(
        idx.functions[alloc_id as usize].has_strings(),
        "expected alloc_helper to have string xrefs"
    );
    assert!(
        idx.strings
            .iter()
            .filter_map(|s| idx.string_value(s))
            .any(|v| v.contains("total=%d")),
        "expected total=%d string in StringRef table"
    );

    let insns = idx.disassemble_function(alloc_id, 256);
    assert!(!insns.is_empty());
    let sum_insns = idx.disassemble_function(sum_id, 256);
    assert!(
        sum_insns.iter().any(|i| i.is_return),
        "expected return in sum_array"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn test_macho_fat_universal_and_arm64e_pac_fixups() {
    let ls_path = std::path::Path::new("/bin/ls");
    if !ls_path.exists() {
        return;
    }
    let idx = BinaryIndex::open(ls_path, &LoadOptions::default()).unwrap();
    assert_eq!(idx.format, BinaryFormat::MachO);
    assert_eq!(idx.arch, BinaryArch::Arm64);
    assert!(idx.is_arm64e, "/bin/ls arm64 slice should be arm64e");
    assert!(idx.fat_slices.len() >= 2, "expected FAT slices in /bin/ls");
    assert!(
        idx.metrics.chained_auth_bind_count > 0,
        "expected FixupAuth PAC binds in /bin/ls"
    );
    assert!(
        idx.metrics.import_stub_count > 10,
        "expected __auth_stubs resolution in /bin/ls"
    );
}

#[test]
fn test_elf_x86_64_loader_and_plt_resolution() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let compiler_path: Option<std::path::PathBuf> = ["gcc", "cc", "clang"]
        .into_iter()
        .find(|c| Command::new(c).arg("--version").output().is_ok())
        .map(std::path::PathBuf::from);
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    let compiler_path: Option<std::path::PathBuf> = {
        let cross = std::path::Path::new("/opt/homebrew/bin/x86_64-linux-gnu-gcc");
        cross.exists().then(|| cross.to_path_buf())
    };
    let Some(gcc) = compiler_path else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("sample.c");
    let bin = dir.path().join("sample_x64_O2");
    std::fs::write(&src, SAMPLE_C).unwrap();

    let st = Command::new(gcc)
        .args(["-O2", "-g"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("run x86_64-linux-gnu-gcc");
    assert!(st.success(), "x86_64-linux-gnu-gcc failed");

    let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
    assert_eq!(idx.format, BinaryFormat::Elf);
    assert_eq!(idx.arch, BinaryArch::X86_64);
    assert!(idx.metrics.eh_frame_fde_count >= 2);

    let stub_names: Vec<&str> = idx
        .import_stubs
        .values()
        .map(|s| s.symbol_name.as_str())
        .collect();
    assert!(
        stub_names
            .iter()
            .any(|n| n.contains("malloc") || n.contains("printf")),
        "missing PLT stub: {stub_names:?}"
    );
    let alloc_id = (0..idx.functions.len() as u32)
        .find(|&id| idx.raw_function_name(id) == "alloc_helper")
        .expect("alloc_helper");
    let insns = idx.disassemble_function(alloc_id, 64);
    assert!(!insns.is_empty());
}

fn build_synthetic_pe64() -> Vec<u8> {
    let mut img = vec![0u8; 0x3000];
    img[0..2].copy_from_slice(b"MZ");
    img[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    let pe_off = 0x80usize;
    img[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");

    let coff = pe_off + 4;
    img[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    img[coff + 2..coff + 4].copy_from_slice(&3u16.to_le_bytes());
    img[coff + 16..coff + 18].copy_from_slice(&0x00f0u16.to_le_bytes());
    img[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

    let opt = coff + 20;
    img[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
    img[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    img[opt + 24..opt + 32].copy_from_slice(&0x0001_4000_0000_u64.to_le_bytes());
    img[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    img[opt + 36..opt + 40].copy_from_slice(&0x0200u32.to_le_bytes());
    img[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes());
    img[opt + 60..opt + 64].copy_from_slice(&0x0400u32.to_le_bytes());
    img[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

    let dd = opt + 112;
    img[dd..dd + 4].copy_from_slice(&0x2200u32.to_le_bytes());
    img[dd + 4..dd + 8].copy_from_slice(&0x80u32.to_le_bytes());
    img[dd + 8..dd + 12].copy_from_slice(&0x2000u32.to_le_bytes());
    img[dd + 12..dd + 16].copy_from_slice(&40u32.to_le_bytes());
    img[dd + 24..dd + 28].copy_from_slice(&0x2400u32.to_le_bytes());
    img[dd + 28..dd + 32].copy_from_slice(&24u32.to_le_bytes());

    let sec = opt + 240;
    let write_sec = |buf: &mut [u8],
                     idx: usize,
                     name: &[u8; 8],
                     vsz: u32,
                     rva: u32,
                     rsz: u32,
                     raw_off: u32,
                     chars: u32| {
        let s = sec + idx * 40;
        buf[s..s + 8].copy_from_slice(name);
        buf[s + 8..s + 12].copy_from_slice(&vsz.to_le_bytes());
        buf[s + 12..s + 16].copy_from_slice(&rva.to_le_bytes());
        buf[s + 16..s + 20].copy_from_slice(&rsz.to_le_bytes());
        buf[s + 20..s + 24].copy_from_slice(&raw_off.to_le_bytes());
        buf[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
    };
    write_sec(
        &mut img,
        0,
        b".text\0\0\0",
        0x1000,
        0x1000,
        0x1000,
        0x1000,
        0x60000020,
    );
    write_sec(
        &mut img,
        1,
        b".rdata\0\0",
        0x1000,
        0x2000,
        0x1000,
        0x2000,
        0x40000040,
    );
    write_sec(
        &mut img,
        2,
        b".pdata\0\0",
        0x1000,
        0x3000,
        0x0000,
        0x2000,
        0x40000040,
    );

    // 0x1000: lea eax, [rcx+rdx]; ret
    img[0x1000..0x1004].copy_from_slice(&[0x8d, 0x04, 0x11, 0xc3]);
    // 0x1010: jmp qword ptr [rip + 0x104a]
    img[0x1010..0x1016].copy_from_slice(&[0xff, 0x25, 0x4a, 0x10, 0x00, 0x00]);
    // 0x1020: jmp qword ptr [rip + 0x1042]
    img[0x1020..0x1026].copy_from_slice(&[0xff, 0x25, 0x42, 0x10, 0x00, 0x00]);

    // Import Descriptor
    img[0x2000..0x2004].copy_from_slice(&0x2040u32.to_le_bytes());
    img[0x200c..0x2010].copy_from_slice(&0x2080u32.to_le_bytes());
    img[0x2010..0x2014].copy_from_slice(&0x2060u32.to_le_bytes());
    img[0x2040..0x2048].copy_from_slice(&0x2090u64.to_le_bytes());
    img[0x2048..0x2050].copy_from_slice(&0x20a0u64.to_le_bytes());
    img[0x2060..0x2068].copy_from_slice(&0x2090u64.to_le_bytes());
    img[0x2068..0x2070].copy_from_slice(&0x20a0u64.to_le_bytes());
    img[0x2080..0x208d].copy_from_slice(b"KERNEL32.dll\0");
    img[0x2092..0x209e].copy_from_slice(b"ExitProcess\0");
    img[0x20a2..0x20af].copy_from_slice(b"GetStdHandle\0");

    // EAT
    img[0x220c..0x2210].copy_from_slice(&0x2240u32.to_le_bytes());
    img[0x2210..0x2214].copy_from_slice(&1u32.to_le_bytes());
    img[0x2214..0x2218].copy_from_slice(&1u32.to_le_bytes());
    img[0x2218..0x221c].copy_from_slice(&1u32.to_le_bytes());
    img[0x221c..0x2220].copy_from_slice(&0x2228u32.to_le_bytes());
    img[0x2220..0x2224].copy_from_slice(&0x222cu32.to_le_bytes());
    img[0x2224..0x2228].copy_from_slice(&0x2230u32.to_le_bytes());
    img[0x2228..0x222c].copy_from_slice(&0x1000u32.to_le_bytes());
    img[0x222c..0x2230].copy_from_slice(&0x2250u32.to_le_bytes());
    img[0x2230..0x2232].copy_from_slice(&0u16.to_le_bytes());
    img[0x2240..0x224a].copy_from_slice(b"synth.dll\0");
    img[0x2250..0x225d].copy_from_slice(b"exported_add\0");

    // .pdata entries
    img[0x2400..0x2404].copy_from_slice(&0x1000u32.to_le_bytes());
    img[0x2404..0x2408].copy_from_slice(&0x1004u32.to_le_bytes());
    img[0x2408..0x240c].copy_from_slice(&0x2500u32.to_le_bytes());
    img[0x240c..0x2410].copy_from_slice(&0x1010u32.to_le_bytes());
    img[0x2410..0x2414].copy_from_slice(&0x1026u32.to_le_bytes());
    img[0x2414..0x2418].copy_from_slice(&0x2510u32.to_le_bytes());

    img
}

#[test]
fn test_pe_x86_64_pdata_iat_eat_loader() {
    let idx = BinaryIndex::from_bytes(build_synthetic_pe64()).unwrap();
    assert_eq!(idx.format, BinaryFormat::Pe);
    assert_eq!(idx.arch, BinaryArch::X86_64);
    assert_eq!(idx.image_base, 0x0001_4000_0000);
    assert_eq!(idx.metrics.pdata_entry_count, 2);
    assert_eq!(idx.metrics.eat_export_count, 1);
    assert_eq!(idx.metrics.got_import_count, 2);
    assert_eq!(idx.metrics.import_stub_count, 2);

    let (_, rec) = idx.function_by_va(0x0001_4000_1000).unwrap();
    assert_eq!(rec.end_va, 0x0001_4000_1004);
    assert_eq!(
        idx.resolve_symbol(0x0001_4000_1000).as_deref(),
        Some("exported_add")
    );
    assert_eq!(
        idx.import_stubs
            .get(&0x0001_4000_1010)
            .map(|s| s.symbol_name.as_str()),
        Some("KERNEL32.dll!ExitProcess")
    );
    assert_eq!(
        idx.import_stubs
            .get(&0x0001_4000_1020)
            .map(|s| s.symbol_name.as_str()),
        Some("KERNEL32.dll!GetStdHandle")
    );
}

#[test]
fn test_pe_chained_pdata_entry_continues_its_function() {
    let mut img = build_synthetic_pe64();
    // One function in two .pdata entries, as MSVC emits when it splits a function's unwind description:
    // 0x1000: push rbx; mov eax, ecx; nop | 0x1004: add eax, edx; pop rbx; ret
    img[0x1000..0x1008].copy_from_slice(&[0x53, 0x89, 0xc8, 0x90, 0x01, 0xd0, 0x5b, 0xc3]);
    // Exception directory: three RUNTIME_FUNCTION entries.
    let pe_off = 0x80usize;
    let exc_dir = pe_off + 4 + 20 + 112 + 3 * 8;
    img[exc_dir + 4..exc_dir + 8].copy_from_slice(&36u32.to_le_bytes());
    let entries: [(u32, u32, u32); 3] = [
        (0x1000, 0x1004, 0x2500),
        (0x1004, 0x1008, 0x2520),
        (0x1010, 0x1026, 0x2510),
    ];
    for (i, (begin, end, unwind)) in entries.iter().enumerate() {
        let at = 0x2400 + i * 12;
        img[at..at + 4].copy_from_slice(&begin.to_le_bytes());
        img[at + 4..at + 8].copy_from_slice(&end.to_le_bytes());
        img[at + 8..at + 12].copy_from_slice(&unwind.to_le_bytes());
    }
    // 0x2500: version 1, no flags, prolog 1, one code: UWOP_PUSH_NONVOL rbx at offset 1.
    img[0x2500..0x2506].copy_from_slice(&[0x01, 0x01, 0x01, 0x00, 0x01, 0x30]);
    // 0x2520: version 1 with UNW_FLAG_CHAININFO, no codes, then the RUNTIME_FUNCTION it continues.
    img[0x2520..0x2524].copy_from_slice(&[0x21, 0x00, 0x00, 0x00]);
    img[0x2524..0x2528].copy_from_slice(&0x1000u32.to_le_bytes());
    img[0x2528..0x252c].copy_from_slice(&0x1004u32.to_le_bytes());
    img[0x252c..0x2530].copy_from_slice(&0x2500u32.to_le_bytes());

    let idx = BinaryIndex::from_bytes(img).unwrap();
    assert_eq!(idx.metrics.pdata_entry_count, 3);
    let (fid, rec) = idx.function_by_va(0x0001_4000_1000).unwrap();
    assert_eq!(
        rec.end_va, 0x0001_4000_1008,
        "the chained entry must extend the function it continues"
    );
    assert!(
        idx.function_by_va(0x0001_4000_1004).is_none(),
        "a chained entry is not a function of its own"
    );
    assert_eq!(idx.find_function(0x0001_4000_1006), Some(fid));
}

#[test]
fn test_lazy_demangling_toolchains_and_swift_tag() {
    assert_eq!(detect_symbol_lang("main"), SymbolLang::Plain);

    let cpp = demangle_symbol_detailed("__ZN9binstudio6Loader4openEv");
    assert_eq!(cpp.lang, SymbolLang::ItaniumCpp);
    assert!(
        cpp.display.contains("binstudio::Loader::open"),
        "got {}",
        cpp.display
    );

    let rust = demangle_symbol_detailed("_RNvCs1234_9binstudio4load");
    assert_eq!(rust.lang, SymbolLang::Rust);
    assert!(
        rust.display.contains("binstudio::load"),
        "got {}",
        rust.display
    );

    let msvc = demangle_symbol_detailed("?foo@@YAHH@Z");
    assert_eq!(msvc.lang, SymbolLang::Msvc);
    assert!(msvc.display.contains("foo"), "got {}", msvc.display);

    let swift = demangle_symbol_detailed("_$s9binstudio5parseyyF");
    assert_eq!(swift.lang, SymbolLang::Swift);
    assert_eq!(swift.display, "[swift] _$s9binstudio5parseyyF");
}

#[test]
fn test_arm64_exarmo_xregsp_num_under_31() {
    // adrp x1, #0 ; add x0, x1, #0x10
    // adrp x1, #0x1000 -> 0x90000001
    // add x0, x1, #0x10 -> 0x91004020 (x1 in add immediate is encoded as Reg::XSp(1)!)
    let mut code = Vec::new();
    code.extend_from_slice(&0x9000_0001u32.to_le_bytes());
    code.extend_from_slice(&0x9100_4020u32.to_le_bytes());
    let insns = disassemble_slice(BinaryArch::Arm64, 0x1000, &code, 8);
    assert_eq!(insns.len(), 2);
    assert_eq!(insns[0].mnemonic, "adrp");
    assert_eq!(insns[1].mnemonic, "add");
    assert!(
        insns[1].operands.contains("x1"),
        "got {}",
        insns[1].operands
    );
}

#[test]
fn test_parse_headers_only_skips_stage2_and_stage3() {
    let dir = tempfile::tempdir().unwrap();
    let pe_path = dir.path().join("synth.exe");
    std::fs::write(&pe_path, build_synthetic_pe64()).unwrap();

    let idx = BinaryIndex::parse_headers_only(&pe_path, &LoadOptions::default()).unwrap();
    assert_eq!(idx.format, BinaryFormat::Pe);
    assert_eq!(idx.arch, BinaryArch::X86_64);
    assert_eq!(idx.timings.stage2_ms, 0.0);
    assert_eq!(idx.timings.stage3_ms, 0.0);
    assert!(idx.xrefs_by_to.is_empty());
    assert_eq!(idx.stats.xref_count, 0);
    assert!(idx.stats.function_count >= 2);
}

#[test]
fn test_pe_call_target_seed_bounds_leaf_function() {
    let mut img = build_synthetic_pe64();
    // 0x1000: call 0x1010; ret (6 bytes)
    img[0x1000..0x1006].copy_from_slice(&[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]);
    // 0x1010: leaf function (11 bytes, intentionally omitted from .pdata)
    // mov eax, ecx; add eax, edx; imul eax, eax, 3; add eax, 1; ret
    img[0x1010..0x1020].fill(0);
    img[0x1010..0x101b].copy_from_slice(&[
        0x89, 0xc8, 0x01, 0xd0, 0x6b, 0xc0, 0x03, 0x83, 0xc0, 0x01, 0xc3,
    ]);
    // Update .pdata entries to [0x1000..0x1006] and [0x1020..0x1026] so 0x1010 is a CallTarget seed only.
    img[0x2404..0x2408].copy_from_slice(&0x1006u32.to_le_bytes());
    img[0x240c..0x2410].copy_from_slice(&0x1020u32.to_le_bytes());
    img[0x2410..0x2414].copy_from_slice(&0x1026u32.to_le_bytes());

    let idx = BinaryIndex::from_bytes(img).unwrap();
    let (_, rec) = idx
        .function_by_va(0x0001_4000_1010)
        .expect("CallTarget leaf function at 0x1010 must be discovered");
    assert!(
        rec.end_va >= 0x0001_4000_101b,
        "CallTarget seed must not clamp end_va to start+4 (got end_va={:#x})",
        rec.end_va
    );
}
