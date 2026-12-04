//! Multi-arch (`arm64-macho`, `x86_64-elf`, `x86_64-pe`) corpus builder emitting
//! stripped/unstripped binaries, DWARF/dSYM/PDB debug info, and JSON ground truth.

use std::path::{Path, PathBuf};
use std::process::Command;

use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::ground_truth::{
    CorpusManifest, CorpusManifestEntry, CorpusTarget, build_binary_ground_truth, find_clang_binary,
};
use crate::{OptLevel, OracleError};

/// Discovered external compiler/linker toolchain paths for building the oracle corpus.
#[derive(Clone, Debug)]
pub struct CorpusToolchains {
    pub clang: String,
    pub dsymutil: Option<String>,
    pub darwin_strip: Option<String>,
    pub elf_x64_gcc: Option<String>,
    pub elf_x64_strip: Option<String>,
    pub rust_lld: Option<PathBuf>,
}

impl CorpusToolchains {
    /// Probes the local host for available Mach-O, ELF, and PE cross-toolchains.
    pub fn discover() -> Self {
        let clang = find_clang_binary();
        let has_cmd = |c: &str, flag: &str| -> bool {
            Command::new(c)
                .arg(flag)
                .output()
                .is_ok_and(|o| o.status.success())
        };

        let dsymutil = if cfg!(target_os = "macos") && has_cmd("dsymutil", "--version") {
            Some("dsymutil".to_string())
        } else {
            None
        };
        let darwin_strip = cfg!(target_os = "macos").then(|| "strip".to_string());

        let elf_x64_gcc = find_x64_elf_gcc();
        let elf_x64_strip = find_x64_elf_strip();
        let rust_lld = find_rust_lld();

        Self {
            clang,
            dsymutil,
            darwin_strip,
            elf_x64_gcc,
            elf_x64_strip,
            rust_lld,
        }
    }

    /// Returns all corpus targets supported on this host.
    pub fn available_targets(&self) -> Vec<CorpusTarget> {
        let mut out = Vec::new();
        if cfg!(target_os = "macos") && self.dsymutil.is_some() {
            out.push(CorpusTarget::Arm64MachO);
        }
        if self.elf_x64_gcc.is_some() {
            out.push(CorpusTarget::X86_64Elf);
        }
        if self.rust_lld.is_some() {
            out.push(CorpusTarget::X86_64Pe);
        }
        out
    }
}

/// Builds every `.c` fixture in `corpus_dir` across `targets` and `-O0`/`-O2`,
/// writes ground truth JSON files, and writes `<out_dir>/corpus-manifest.json`.
pub fn build_corpus(
    corpus_dir: &Path,
    out_dir: &Path,
    requested_targets: Option<&[CorpusTarget]>,
) -> Result<CorpusManifest, OracleError> {
    let tools = CorpusToolchains::discover();
    let targets: Vec<CorpusTarget> = match requested_targets {
        Some(ts) if !ts.is_empty() => ts.to_vec(),
        _ => tools.available_targets(),
    };
    if targets.is_empty() {
        return Err(OracleError::BuildFailed(
            "no corpus compilation targets available on host".to_string(),
        ));
    }

    let mut sources: Vec<PathBuf> = std::fs::read_dir(corpus_dir)
        .map_err(|e| OracleError::Io(corpus_dir.to_path_buf(), e))?
        .filter_map(|ent| ent.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("c"))
        .collect();
    sources.sort();
    if sources.is_empty() {
        return Err(OracleError::BuildFailed(format!(
            "no .c corpus sources found in {}",
            corpus_dir.display()
        )));
    }

    let bin_dir = out_dir.join("bin");
    let gt_dir = out_dir.join("ground-truth");
    std::fs::create_dir_all(&bin_dir).map_err(|e| OracleError::Io(bin_dir.clone(), e))?;
    std::fs::create_dir_all(&gt_dir).map_err(|e| OracleError::Io(gt_dir.clone(), e))?;

    let mut jobs = Vec::new();
    for src in &sources {
        for &target in &targets {
            for opt in [OptLevel::O0, OptLevel::O2] {
                jobs.push((src.clone(), target, opt));
            }
        }
    }

    let built_entries: Vec<Result<CorpusManifestEntry, OracleError>> = jobs
        .par_iter()
        .map(|(src, target, opt)| build_single_entry(&tools, src, *target, *opt, &bin_dir, &gt_dir))
        .collect();

    let mut entries = Vec::with_capacity(built_entries.len());
    for res in built_entries {
        entries.push(res?);
    }
    entries.sort_by(|a, b| a.id.cmp(&b.id));

    let manifest = CorpusManifest {
        corpus_dir: corpus_dir.display().to_string(),
        entries,
    };
    let manifest_path = out_dir.join("corpus-manifest.json");
    let json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| OracleError::BuildFailed(format!("serialize manifest: {e}")))?;
    std::fs::write(&manifest_path, json).map_err(|e| OracleError::Io(manifest_path, e))?;

    Ok(manifest)
}

fn build_single_entry(
    tools: &CorpusToolchains,
    src: &Path,
    target: CorpusTarget,
    opt: OptLevel,
    bin_dir: &Path,
    gt_dir: &Path,
) -> Result<CorpusManifestEntry, OracleError> {
    let stem = src
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown");
    let opt_str = match opt {
        OptLevel::O0 => "O0",
        OptLevel::O2 => "O2",
    };
    let opt_flag = format!("-{opt_str}");
    let id = format!("{stem}_{}_{opt_str}", target.as_str());

    let (unstripped_path, stripped_path, debug_path): (PathBuf, PathBuf, Option<PathBuf>) =
        match target {
            CorpusTarget::Arm64MachO => {
                let obj = bin_dir.join(format!("{id}.o"));
                let unstripped = bin_dir.join(format!("{id}_unstripped"));
                let stripped = bin_dir.join(format!("{id}_stripped"));
                let dsym_bundle = bin_dir.join(format!("{id}_unstripped.dSYM"));
                let dsym_bin = dsym_bundle
                    .join("Contents/Resources/DWARF")
                    .join(format!("{id}_unstripped"));

                // Mandatory 2-step `-c` -> link -> `dsymutil` (1-step loses DWARF functions on Apple clang 21).
                run_cmd(
                    &tools.clang,
                    &[
                        "-target",
                        "arm64-apple-darwin",
                        &opt_flag,
                        "-g",
                        "-c",
                        &src.to_string_lossy(),
                        "-o",
                        &obj.to_string_lossy(),
                    ],
                )?;
                run_cmd(
                    &tools.clang,
                    &[
                        "-target",
                        "arm64-apple-darwin",
                        &obj.to_string_lossy(),
                        "-o",
                        &unstripped.to_string_lossy(),
                    ],
                )?;
                let dsym = tools.dsymutil.as_deref().unwrap_or("dsymutil");
                run_cmd(
                    dsym,
                    &[
                        &unstripped.to_string_lossy(),
                        "-o",
                        &dsym_bundle.to_string_lossy(),
                    ],
                )?;

                std::fs::copy(&unstripped, &stripped)
                    .map_err(|e| OracleError::Io(stripped.clone(), e))?;
                let strip_cmd = tools.darwin_strip.as_deref().unwrap_or("strip");
                run_cmd(strip_cmd, &[&stripped.to_string_lossy()])?;
                let _ = std::fs::remove_file(&obj);

                (unstripped, stripped, Some(dsym_bin))
            }
            CorpusTarget::X86_64Elf => {
                let gcc = tools.elf_x64_gcc.as_deref().ok_or_else(|| {
                    OracleError::BuildFailed("x86_64-linux-gnu-gcc not found".to_string())
                })?;
                let unstripped = bin_dir.join(format!("{id}_unstripped"));
                let stripped = bin_dir.join(format!("{id}_stripped"));

                run_cmd(
                    gcc,
                    &[
                        &opt_flag,
                        "-g",
                        &src.to_string_lossy(),
                        "-o",
                        &unstripped.to_string_lossy(),
                    ],
                )?;
                std::fs::copy(&unstripped, &stripped)
                    .map_err(|e| OracleError::Io(stripped.clone(), e))?;
                let strip_cmd = tools.elf_x64_strip.as_deref().unwrap_or("strip");
                run_cmd(strip_cmd, &["--strip-all", &stripped.to_string_lossy()])?;

                (unstripped, stripped, None)
            }
            CorpusTarget::X86_64Pe => {
                let lld = tools.rust_lld.as_ref().ok_or_else(|| {
                    OracleError::BuildFailed("rust-lld not found under rustc sysroot".to_string())
                })?;
                let obj = bin_dir.join(format!("{id}.obj"));
                let unstripped = bin_dir.join(format!("{id}_unstripped.exe"));
                let stripped = bin_dir.join(format!("{id}_stripped.exe"));
                let pdb = bin_dir.join(format!("{id}.pdb"));

                run_cmd(
                    &tools.clang,
                    &[
                        "-target",
                        "x86_64-pc-windows-msvc",
                        "-DORACLE_FREESTANDING",
                        "-ffreestanding",
                        "-fno-builtin",
                        "-fno-stack-protector",
                        "-mno-stack-arg-probe",
                        "-funwind-tables",
                        "-gcodeview",
                        "-g",
                        &opt_flag,
                        "-c",
                        &src.to_string_lossy(),
                        "-o",
                        &obj.to_string_lossy(),
                    ],
                )?;

                let pdb_arg = format!("/pdb:{}", pdb.display());
                let out_unstripped = format!("/out:{}", unstripped.display());
                let lld_str = lld.to_string_lossy().into_owned();
                run_cmd(
                    &lld_str,
                    &[
                        "-flavor",
                        "link",
                        "/nodefaultlib",
                        "/subsystem:console",
                        "/entry:main",
                        "/debug",
                        &pdb_arg,
                        &out_unstripped,
                        &obj.to_string_lossy(),
                    ],
                )?;

                let out_stripped = format!("/out:{}", stripped.display());
                run_cmd(
                    &lld_str,
                    &[
                        "-flavor",
                        "link",
                        "/nodefaultlib",
                        "/subsystem:console",
                        "/entry:main",
                        "/debug:none",
                        &out_stripped,
                        &obj.to_string_lossy(),
                    ],
                )?;
                let _ = std::fs::remove_file(&obj);

                (unstripped, stripped, Some(pdb))
            }
        };

    let stripped_bytes =
        std::fs::read(&stripped_path).map_err(|e| OracleError::Io(stripped_path.clone(), e))?;
    let sha_bytes = Sha256::digest(&stripped_bytes);
    let sha: String = sha_bytes.iter().map(|b| format!("{b:02x}")).collect();

    let gt = build_binary_ground_truth(
        &id,
        src,
        target,
        opt,
        &unstripped_path,
        &stripped_path,
        debug_path.as_deref(),
        sha,
    )?;

    let gt_path = gt_dir.join(format!("{id}.json"));
    let gt_json = serde_json::to_string_pretty(&gt)
        .map_err(|e| OracleError::BuildFailed(format!("serialize gt {id}: {e}")))?;
    std::fs::write(&gt_path, gt_json).map_err(|e| OracleError::Io(gt_path.clone(), e))?;

    Ok(CorpusManifestEntry {
        id,
        source_name: gt.source_name,
        target,
        opt_level: opt,
        stripped_path: stripped_path.display().to_string(),
        ground_truth_path: gt_path.display().to_string(),
        function_count: gt.functions.len(),
    })
}

fn run_cmd(prog: &str, args: &[&str]) -> Result<(), OracleError> {
    let out = Command::new(prog)
        .args(args)
        .output()
        .map_err(|e| OracleError::CompilerUnavailable(prog.to_string(), e))?;
    if !out.status.success() {
        return Err(OracleError::BuildFailed(format!(
            "command `{prog} {}` failed (status={:?}):\n{}",
            args.join(" "),
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

fn find_x64_elf_gcc() -> Option<String> {
    for cand in [
        "/opt/homebrew/bin/x86_64-linux-gnu-gcc",
        "x86_64-linux-gnu-gcc",
        "gcc",
    ] {
        if let Ok(out) = Command::new(cand).arg("-dumpmachine").output()
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout)
                .trim()
                .starts_with("x86_64")
        {
            return Some(cand.to_string());
        }
    }
    None
}

fn find_x64_elf_strip() -> Option<String> {
    for cand in [
        "/opt/homebrew/bin/x86_64-linux-gnu-strip",
        "x86_64-linux-gnu-strip",
        "strip",
    ] {
        if Command::new(cand)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Some(cand.to_string());
        }
    }
    None
}

fn find_rust_lld() -> Option<PathBuf> {
    let sysroot_out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .ok()?;
    if !sysroot_out.status.success() {
        return None;
    }
    let sysroot = PathBuf::from(String::from_utf8_lossy(&sysroot_out.stdout).trim());
    let rustlib = sysroot.join("lib/rustlib");
    let entries = std::fs::read_dir(&rustlib).ok()?;
    for ent in entries.flatten() {
        let cand = ent.path().join("bin/rust-lld");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}
