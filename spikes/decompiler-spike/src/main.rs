use decompiler_spike::index::{XrefKind, index_file, open_backing};
use decompiler_spike::ir::lower_to_ssa;
use decompiler_spike::lift_arm64::lift_arm64_function;
use decompiler_spike::lift_x86_64::lift_x86_64_function;
use decompiler_spike::loader::{BinaryArch, load_binary};
use decompiler_spike::structure::decompile_to_c;
use std::path::Path;
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!(
            "usage:\n  {} load <binary>\n  {} index <binary> [--no-mmap]\n  {} decompile <binary> [--func <name>]",
            args[0], args[0], args[0]
        );
        std::process::exit(2);
    }

    match args[1].as_str() {
        "load" => cmd_load(&args[2]),
        "index" => {
            let no_mmap = args.iter().any(|a| a == "--no-mmap");
            cmd_index(&args[2], no_mmap);
        }
        "decompile" => {
            let func_filter = args
                .windows(2)
                .find(|w| w[0] == "--func")
                .map(|w| w[1].as_str());
            cmd_decompile(&args[2], func_filter);
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}

fn cmd_load(path: &str) {
    let backing = open_backing(Path::new(path), false).expect("open failed");
    let loaded = load_binary(backing.as_slice()).expect("load_binary failed");
    let m = &loaded.metrics;
    println!(
        "format={:?} arch={:?} arm64e={} entry={:#x} exec_sections={} ro_sections={} seeds={}",
        loaded.format,
        loaded.arch,
        loaded.is_arm64e,
        loaded.entry_va,
        loaded.exec_sections.len(),
        loaded.ro_sections.len(),
        loaded.seeds.len(),
    );
    if !loaded.fat_slices.is_empty() {
        println!("fat_slices={:?}", loaded.fat_slices);
    }
    println!(
        "metrics: function_starts={} unwind_info={} eh_frame_fde={} pdata={} chained_rebase={} chained_bind={} chained_auth_rebase={} chained_auth_bind={} got_imports={} import_stubs={} eat_exports={}",
        m.function_starts_count,
        m.unwind_info_count,
        m.eh_frame_fde_count,
        m.pdata_entry_count,
        m.chained_rebase_count,
        m.chained_bind_count,
        m.chained_auth_rebase_count,
        m.chained_auth_bind_count,
        m.got_import_count,
        m.import_stub_count,
        m.eat_export_count,
    );
    let mut stubs: Vec<_> = loaded.import_stubs.values().collect();
    stubs.sort_by_key(|s| s.stub_va);
    for s in stubs.iter().take(20) {
        println!(
            "  stub {:#x} -> got {:#x} => {} (chained_bind={})",
            s.stub_va, s.got_va, s.symbol_name, s.via_chained_bind
        );
    }
}

fn cmd_index(path: &str, no_mmap: bool) {
    let idx = index_file(Path::new(path), no_mmap).expect("index_file failed");
    let t = &idx.timings;
    let s = &idx.stats;
    println!(
        "threads={} file_bytes={} ({:.2} MiB) code_bytes={} ({:.2} MiB) insts={}",
        rayon::current_num_threads(),
        s.file_bytes,
        s.file_bytes as f64 / 1048576.0,
        s.code_bytes,
        s.code_bytes as f64 / 1048576.0,
        s.inst_count,
    );
    println!(
        "timings_ms: stage0={:.2} stage1={:.2} stage2={:.2} stage3={:.2} total={:.2}",
        t.stage0_ms, t.stage1_ms, t.stage2_ms, t.stage3_ms, t.total_ms,
    );
    let adrp_pct = if s.adrp_count > 0 {
        (s.adrp_resolved_count as f64 / s.adrp_count as f64) * 100.0
    } else {
        0.0
    };
    println!(
        "counts: functions={} (extra_discovered={}) strings={} xrefs={} call_xrefs={} string_xrefs={} adrp={} adrp_resolved={} ({:.1}%) external_callees={}",
        s.function_count,
        s.discovered_extra_funcs,
        s.string_count,
        s.xref_count,
        s.call_xref_count,
        s.string_xref_count,
        s.adrp_count,
        s.adrp_resolved_count,
        adrp_pct,
        idx.external_names.len(),
    );

    // Quick sample check for call xrefs
    let mut shown_calls = 0usize;
    for x in &idx.xrefs_by_to {
        if x.kind() == Some(XrefKind::Call) && shown_calls < 5 {
            shown_calls += 1;
        }
    }
    let _ = shown_calls;
}

fn cmd_decompile(path: &str, func_filter: Option<&str>) {
    let backing = open_backing(Path::new(path), true).expect("open failed");
    let raw = backing.as_slice();
    let loaded = load_binary(raw).expect("load_binary failed");
    let total_t0 = Instant::now();
    let idx = decompiler_spike::index::build_index_from_loaded(&loaded, raw.len(), 0.0, total_t0)
        .expect("index failed");

    for i in 0..idx.functions.len() {
        let fname = idx.function_name(i);
        let clean = fname.strip_prefix('_').unwrap_or(fname);
        if let Some(filter) = func_filter {
            if clean != filter && fname != filter && !clean.contains(filter) {
                continue;
            }
        } else {
            // Skip CRT startup stubs when dumping sample functions unless explicitly requested
            if !matches!(
                clean,
                "classify_signed_unsigned"
                    | "sum_array"
                    | "count_steps"
                    | "local_array_and_call"
                    | "alloc_helper"
                    | "main"
            ) {
                continue;
            }
        }
        let rec = &idx.functions[i];
        let len = rec.end_va.saturating_sub(rec.start_va) as usize;
        let Some(bytes) = loaded.read_bytes_at_va(rec.start_va, len) else {
            continue;
        };
        let low = match loaded.arch {
            BinaryArch::Arm64 => lift_arm64_function(&loaded, fname, rec.start_va, rec.end_va, bytes),
            BinaryArch::X86_64 => {
                lift_x86_64_function(&loaded, fname, rec.start_va, rec.end_va, bytes)
            }
        };
        let ssa = lower_to_ssa(low, &loaded);
        let c_code = decompile_to_c(&ssa, &loaded);
        println!("// === {} ({:#x}..{:#x}) ===", fname, rec.start_va, rec.end_va);
        println!("{c_code}");
    }
}
