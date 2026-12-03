use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn compile_cli_fixture(dir: &std::path::Path) -> PathBuf {
    let c_path = dir.join("cli_fixture.c");
    let bin_path = dir.join("cli_fixture.bin");

    let src = r#"
#include <stdio.h>

__attribute__((noinline))
int sum_and_branch(int a, int b) {
    if (a > b) {
        return a - b + 7;
    }
    return a + b + 11;
}

__attribute__((noinline))
const char *banner_msg(void) {
    return "hexveil-cli-vertical-slice-marker";
}

int main(int argc, char **argv) {
    const char *msg = banner_msg();
    int v = sum_and_branch(argc, 3);
    printf("%s %d\n", msg, v);
    return v & 1;
}
"#;
    std::fs::write(&c_path, src).expect("write CLI C fixture");

    let compiler = ["clang", "cc"]
        .into_iter()
        .find(|cc| Command::new(cc).arg("--version").output().is_ok())
        .expect("clang or cc available");

    let output = Command::new(compiler)
        .args(["-O0", "-g"])
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("compile CLI fixture");
    assert!(
        output.status.success(),
        "C compiler failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    bin_path
}

fn run_hexveil_json(args: &[&str]) -> Value {
    let bin = env!("CARGO_BIN_EXE_hexveil");
    let out = Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run hexveil {:?}: {e}", args));
    assert!(
        out.status.success(),
        "hexveil {:?} failed (stderr: {})",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from hexveil {:?} ({e}): {}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

#[test]
fn test_cli_vertical_slice_all_subcommands() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_path = compile_cli_fixture(dir.path());
    let bin_str = bin_path.to_str().expect("utf8 path");

    let info = run_hexveil_json(&["info", bin_str, "--json"]);
    assert!(info["stats"]["function_count"].as_u64().unwrap() >= 3);
    assert!(info["sha256"].as_str().unwrap().len() == 64);

    let index = run_hexveil_json(&["index", bin_str, "--threads", "2", "--json"]);
    assert!(index["timings"]["total_ms"].as_f64().unwrap() >= 0.0);
    assert_eq!(index["threads"].as_u64(), Some(2));

    let funcs = run_hexveil_json(&[
        "funcs",
        bin_str,
        "--filter",
        "sum_and_branch",
        "--sort",
        "size",
        "--json",
    ]);
    assert!(funcs["returned_count"].as_u64().unwrap() >= 1);
    let func_rva = funcs["functions"][0]["rva"].as_str().unwrap().to_string();

    let strings = run_hexveil_json(&["strings", bin_str, "-q", "vertical-slice-marker", "--json"]);
    assert!(strings["returned_count"].as_u64().unwrap() >= 1);

    let xrefs = run_hexveil_json(&["xrefs", bin_str, &func_rva, "--direction", "both", "--json"]);
    assert_eq!(xrefs["rva"].as_str(), Some(func_rva.as_str()));
    assert!(!xrefs["incoming"].as_array().unwrap().is_empty());

    let disasm = run_hexveil_json(&["disasm", bin_str, "sum_and_branch", "-n", "32", "--json"]);
    assert!(disasm["count"].as_u64().unwrap() >= 3);

    let decompile = run_hexveil_json(&["decompile", bin_str, "sum_and_branch", "--json"]);
    let c_code = decompile["c_code"].as_str().unwrap();
    assert!(c_code.contains("sum_and_branch"), "c_code: {c_code}");
    assert!(!decompile["line_to_rva"].as_array().unwrap().is_empty());

    let bench = run_hexveil_json(&["bench-load", bin_str, "--runs", "2", "--no-mmap", "--json"]);
    assert_eq!(bench["runs"].as_u64(), Some(2));
    assert_eq!(bench["samples"].as_array().unwrap().len(), 2);
}
