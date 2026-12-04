use std::collections::HashMap;
use std::process::Command;

use binstudio_decompile::{
    SymbolOverlay, decompile_function, decompile_function_with_overlay, recover_function_cfg,
};
use binstudio_ir::build_ssa_function;
use binstudio_loader::{BinaryArch, BinaryIndex, LoadOptions};

const SAMPLE_C: &str = include_str!("../../../spikes/decompiler-spike/fixtures/sample.c");

const EXTRA_PARITY_C: &str = r#"
#include <stdint.h>

#define NOINLINE __attribute__((noinline))

struct Pair {
    int32_t a;
    int64_t b;
};

NOINLINE
int32_t dispatch_10(int32_t x, int32_t y, volatile int32_t *sink) {
    switch (x) {
        case 0: *sink += 1; return y + 101;
        case 1: *sink ^= y; return (y * 3) + 47;
        case 2: *sink -= 2; return (y >> 1) + 809;
        case 3: *sink += y * 5; return (y << 2) ^ 13;
        case 4: *sink |= 7; return (y - 9) * 3;
        case 5: *sink &= 0xff; return (y ^ 0x55) + 997;
        case 6: *sink += 11; return (y * 7) - 37;
        case 7: *sink ^= 0x33; return (y + 19) << 1;
        case 8: *sink -= y; return (y & 0x7f) + 19;
        case 9: *sink += 23; return (y * 11) + 431;
        default: return -7;
    }
}

NOINLINE
int32_t div_mod_magic(int32_t a, uint32_t b) {
    int32_t q = a / 3;
    int32_t r = a % 5;
    uint32_t u = b / 7u;
    return q + r + (int32_t)u;
}

NOINLINE
int64_t sum_struct_pair(const struct Pair *p) {
    return (int64_t)p->a + p->b;
}

int main(int argc, char **argv) {
    struct Pair pr;
    volatile int32_t sink = argc;
    pr.a = argc;
    pr.b = (int64_t)argc * 100;
    volatile int32_t s = dispatch_10(argc, argc + 3, &sink);
    volatile int32_t d = div_mod_magic(argc + 17, (uint32_t)(argc + 29));
    volatile int64_t p = sum_struct_pair(&pr);
    return (s + d + (int32_t)p + sink) == 0 ? 1 : 0;
}
"#;

struct TestOverlay {
    fn_names: HashMap<u64, String>,
    var_names: HashMap<(u64, String), String>,
    var_types: HashMap<(u64, String), String>,
    comments: HashMap<u64, String>,
}

impl SymbolOverlay for TestOverlay {
    fn function_name(&self, rva: u64) -> Option<&str> {
        self.fn_names.get(&rva).map(String::as_str)
    }

    fn variable_name(&self, func_rva: u64, var_id: &str) -> Option<&str> {
        self.var_names
            .get(&(func_rva, var_id.to_string()))
            .map(String::as_str)
    }

    fn variable_type(&self, func_rva: u64, var_id: &str) -> Option<&str> {
        self.var_types
            .get(&(func_rva, var_id.to_string()))
            .map(String::as_str)
    }

    fn comment(&self, rva: u64) -> Option<&str> {
        self.comments.get(&rva).map(String::as_str)
    }
}

fn find_func(idx: &BinaryIndex, target: &str) -> u32 {
    (0..idx.functions.len() as u32)
        .find(|&id| {
            let n = idx.raw_function_name(id);
            n.strip_prefix('_').unwrap_or(n) == target
        })
        .unwrap_or_else(|| panic!("missing function {target}"))
}

fn execute_decompiled_fn(dir: &std::path::Path, tag: &str, c_code: &str, main_body: &str) {
    let harness = format!(
        "#include <stdint.h>\n#include <assert.h>\n{c_code}\nint main(void) {{\n{main_body}\nreturn 0;\n}}\n"
    );
    let h_c = dir.join(format!("exec_{tag}.c"));
    let h_bin = dir.join(format!("exec_{tag}"));
    std::fs::write(&h_c, &harness).unwrap();
    let cst = Command::new("clang")
        .args(["-O0"])
        .arg(&h_c)
        .arg("-o")
        .arg(&h_bin)
        .output()
        .expect("compile decompiled test harness");
    assert!(
        cst.status.success(),
        "failed to compile harness {tag}:\n{}\n{}",
        String::from_utf8_lossy(&cst.stderr),
        harness
    );
    let rst = Command::new(&h_bin).status().expect("execute harness");
    assert!(
        rst.success(),
        "runtime assertion failed in {tag} harness!\n{harness}"
    );
}

fn find_x86_64_compiler() -> Option<String> {
    for cand in [
        "/opt/homebrew/bin/x86_64-linux-gnu-gcc",
        "x86_64-linux-gnu-gcc",
        "gcc",
    ] {
        let out = Command::new(cand).arg("-dumpmachine").output();
        if let Ok(o) = out
            && o.status.success()
        {
            let triple = String::from_utf8_lossy(&o.stdout);
            if triple.trim().starts_with("x86_64") {
                return Some(cand.to_string());
            }
        }
    }
    None
}

fn check_clang_syntax(dir: &std::path::Path, tag: &str, c_code: &str, fn_name: &str) {
    let helper_protos = [
        (
            "classify_signed_unsigned",
            "int32_t classify_signed_unsigned(int32_t a, uint32_t b);",
        ),
        ("sum_array", "int32_t sum_array(int32_t *arr, int32_t n);"),
        ("count_steps", "int32_t count_steps(uint32_t n);"),
        (
            "local_array_and_call",
            "int32_t local_array_and_call(int32_t x);",
        ),
        ("alloc_helper", "int32_t alloc_helper(int32_t n);"),
        (
            "dispatch_10",
            "int32_t dispatch_10(int32_t x, int32_t y, int32_t *sink);",
        ),
        (
            "div_mod_magic",
            "int32_t div_mod_magic(int32_t a, uint32_t b);",
        ),
        ("sum_struct_pair", "int64_t sum_struct_pair(const void *p);"),
        ("sum_lanes", "int32_t sum_lanes();"),
    ];
    let mut decls = String::new();
    for (name, proto) in helper_protos {
        if name != fn_name {
            decls.push_str(proto);
            decls.push('\n');
        }
    }
    let wrapped = format!(
        "#include <stdint.h>\n#include <stddef.h>\n\
         int printf(const char *fmt, ...);\n\
         int __printf_chk(int flag, const char *fmt, ...);\n\
         void *malloc(size_t s);\n\
         void free(void *p);\n\
         void abort(void);\n\
         void __stack_chk_fail(void);\n\
         void __unresolved_jump();\n\
         {decls}\n\
         {c_code}\n"
    );
    let path = dir.join(format!("{tag}_{fn_name}.c"));
    std::fs::write(&path, &wrapped).unwrap();
    let out = Command::new("clang")
        .args(["-x", "c", "-fsyntax-only"])
        .arg(&path)
        .output()
        .expect("run clang -fsyntax-only");
    assert!(
        out.status.success(),
        "clang -fsyntax-only FAILED on {tag} {fn_name}:\nstderr:\n{}\nC code:\n{c_code}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_decompile_clang_o0_o2_syntax_provenance_cfg_and_overlay() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("sample.c");
    std::fs::write(&src, SAMPLE_C).unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    let all_six = [
        "classify_signed_unsigned",
        "sum_array",
        "count_steps",
        "local_array_and_call",
        "alloc_helper",
        "main",
    ];

    for (opt_idx, opt) in ["-O0", "-O2"].iter().enumerate() {
        let bin = dir.path().join(format!("sample_{opt_idx}"));
        let st = Command::new("clang")
            .args([opt, "-g"])
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("run clang");
        assert!(st.success(), "clang {opt} failed");

        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();

        for t in all_six {
            let func_id = find_func(&idx, t);
            let dec = decompile_function(&idx, func_id).unwrap();
            let ssa = build_ssa_function(&idx, func_id).unwrap();

            if print_c {
                eprintln!("=== NATIVE {opt} {t} ===\n{}\n", dec.c_code);
            }

            assert_eq!(dec.lines.len(), dec.line_to_rva.len());
            assert!(
                dec.line_to_rva.iter().any(Option::is_some),
                "expected RVA provenance in {t} ({opt})"
            );
            assert!(
                !dec.c_code.contains("TODO")
                    && !dec.c_code.contains("UNIMPL")
                    && !dec.c_code.contains("???")
                    && !dec.c_code.contains("/* intrinsic:")
                    && !dec.c_code.contains("stack_36")
                    && !dec.c_code.contains("(v2 + 4)[-1]"),
                "broken artifact/placeholder found in native {opt} {t}:\n{}",
                dec.c_code
            );

            check_clang_syntax(dir.path(), &format!("native_{opt_idx}"), &dec.c_code, t);

            let cfg = recover_function_cfg(&idx, func_id).unwrap();
            assert!(!cfg.blocks.is_empty(), "empty CFG for {t} ({opt})");
            if matches!(t, "classify_signed_unsigned" | "count_steps") {
                assert!(
                    !cfg.edges.is_empty(),
                    "expected branch edges in {t} ({opt})"
                );
            }

            if t == "sum_array" {
                assert!(
                    dec.signature.contains("int32_t *"),
                    "expected int32_t * first parameter in native {opt} sum_array, got: {}",
                    dec.signature
                );
            }
            if t == "alloc_helper" {
                assert_eq!(
                    dec.c_code.matches("sum_array(").count(),
                    1,
                    "expected single sum_array() call before free() in native {opt} alloc_helper:\n{}",
                    dec.c_code
                );
                if idx.arch == BinaryArch::Arm64 && *opt == "-O2" {
                    assert_eq!(
                        ssa.adrp_resolved, ssa.adrp_total,
                        "expected all hoisted ADRP resolved in ARM64 -O2 alloc_helper"
                    );
                }
            }
            if t == "classify_signed_unsigned" {
                execute_decompiled_fn(
                    dir.path(),
                    &format!("native_{opt_idx}_cls"),
                    &dec.c_code,
                    "assert(classify_signed_unsigned(-5, 10) == -1);\n\
                     assert(classify_signed_unsigned(5, 20) == 0);\n\
                     assert(classify_signed_unsigned(5, 60) == 1);\n\
                     assert(classify_signed_unsigned(12, 80) == 1);\n\
                     assert(classify_signed_unsigned(12, 200) == 2);",
                );
            }
            if t == "count_steps" {
                execute_decompiled_fn(
                    dir.path(),
                    &format!("native_{opt_idx}_collatz"),
                    &dec.c_code,
                    "assert(count_steps(1) == 0);\n\
                     assert(count_steps(6) == 8);\n\
                     assert(count_steps(7) == 16);",
                );
            }
        }

        // Verify SymbolOverlay updates callee name, parameter name/type, and plate comment.
        let sum_id = find_func(&idx, "sum_array");
        let caller_id = find_func(&idx, "local_array_and_call");
        let sum_rva = idx.functions[sum_id as usize].start_va;
        let caller_rva = idx.functions[caller_id as usize].start_va;

        let mut overlay = TestOverlay {
            fn_names: HashMap::new(),
            var_names: HashMap::new(),
            var_types: HashMap::new(),
            comments: HashMap::new(),
        };
        overlay
            .fn_names
            .insert(sum_rva, "accumulate_ints".to_string());
        overlay
            .var_names
            .insert((caller_rva, "arg0".to_string()), "initial_seed".to_string());
        overlay
            .var_types
            .insert((caller_rva, "arg0".to_string()), "uint32_t".to_string());
        overlay
            .comments
            .insert(caller_rva, "한국어 주석 테스트".to_string());

        let patched = decompile_function_with_overlay(&idx, caller_id, &overlay).unwrap();
        assert!(patched.c_code.contains("accumulate_ints("));
        assert!(patched.c_code.contains("uint32_t initial_seed"));
        assert!(patched.c_code.contains("// 한국어 주석 테스트"));
    }
}

#[test]
fn test_decompile_x86_64_elf_o0_o2_and_execute_collatz() {
    let Some(cc) = find_x86_64_compiler() else {
        eprintln!("skipping x86_64 ELF compiler test: no x86_64 GCC found");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("sample.c");
    std::fs::write(&src, SAMPLE_C).unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    let all_six = [
        "classify_signed_unsigned",
        "sum_array",
        "count_steps",
        "local_array_and_call",
        "alloc_helper",
        "main",
    ];

    for (opt_idx, (opt_tag, opt_flags)) in [
        ("-O0", vec!["-O0", "-g"]),
        ("-O2", vec!["-O2", "-g"]),
        ("-O2-sse2", vec!["-O2", "-msse2", "-ftree-vectorize", "-g"]),
        ("-O2-avx2", vec!["-O2", "-mavx2", "-ftree-vectorize", "-g"]),
    ]
    .iter()
    .enumerate()
    {
        let bin = dir.path().join(format!("sample_x64_{opt_idx}"));
        let st = Command::new(&cc)
            .args(opt_flags)
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("run x86_64 compiler");
        assert!(st.success(), "{cc} {opt_tag} failed");

        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
        assert_eq!(idx.arch, BinaryArch::X86_64);

        for t in all_six {
            let func_id = find_func(&idx, t);
            let dec = decompile_function(&idx, func_id).unwrap();

            if print_c {
                eprintln!("=== X86_64 ELF {opt_tag} {t} ===\n{}\n", dec.c_code);
            }

            assert!(
                !dec.c_code.contains("TODO")
                    && !dec.c_code.contains("UNIMPL")
                    && !dec.c_code.contains("???")
                    && !dec.c_code.contains("/* intrinsic:")
                    && !dec.c_code.contains("stack_36")
                    && !dec.c_code.contains("(v2 + 4)[-1]"),
                "broken artifact/placeholder in x86_64 {opt_tag} {t}:\n{}",
                dec.c_code
            );

            check_clang_syntax(dir.path(), &format!("x64_{opt_idx}"), &dec.c_code, t);

            if t == "sum_array" {
                assert!(
                    dec.signature.contains("int32_t *"),
                    "expected int32_t * in x86_64 {opt_tag} sum_array, got: {}",
                    dec.signature
                );
                execute_decompiled_fn(
                    dir.path(),
                    &format!("x64_{opt_idx}_sum"),
                    &dec.c_code,
                    "int32_t arr[5] = {3, 5, 7, 11, 13};\n\
                     assert(sum_array(arr, 0) == 0);\n\
                     assert(sum_array(arr, 5) == 39);\n\
                     int32_t arr19[19];\n\
                     for (int i = 0; i < 19; ++i) arr19[i] = i + 1;\n\
                     assert(sum_array(arr19, 19) == 190);",
                );
            }
            if t == "alloc_helper" {
                assert_eq!(
                    dec.c_code.matches("sum_array(").count(),
                    1,
                    "expected single sum_array() call before free() in x86_64 {opt_tag} alloc_helper:\n{}",
                    dec.c_code
                );
            }
            if t == "classify_signed_unsigned" {
                execute_decompiled_fn(
                    dir.path(),
                    &format!("x64_{opt_idx}_cls"),
                    &dec.c_code,
                    "assert(classify_signed_unsigned(-5, 10) == -1);\n\
                     assert(classify_signed_unsigned(5, 20) == 0);\n\
                     assert(classify_signed_unsigned(5, 60) == 1);\n\
                     assert(classify_signed_unsigned(12, 80) == 1);\n\
                     assert(classify_signed_unsigned(12, 200) == 2);",
                );
            }
        }

        if *opt_tag == "-O2" {
            // Compile and actually EXECUTE decompiled x86_64 -O2 count_steps to prove
            // Collatz loop recovery + SAILR irreducible loop node splitting!
            let cs_id = find_func(&idx, "count_steps");
            let dec_cs = decompile_function(&idx, cs_id).unwrap();
            let harness = format!(
                "#include <stdint.h>\n#include <assert.h>\n{}\n\
                 int main(void) {{\n\
                     assert(count_steps(1) == 0);\n\
                     assert(count_steps(6) == 8);\n\
                     assert(count_steps(7) == 16);\n\
                     return 0;\n\
                 }}\n",
                dec_cs.c_code
            );
            let h_c = dir.path().join("collatz_exec.c");
            let h_bin = dir.path().join("collatz_exec");
            std::fs::write(&h_c, &harness).unwrap();
            let cst = Command::new("clang")
                .args(["-O0"])
                .arg(&h_c)
                .arg("-o")
                .arg(&h_bin)
                .output()
                .unwrap();
            assert!(
                cst.status.success(),
                "failed to compile decompiled x86_64 -O2 count_steps:\nstderr:\n{}\nC:\n{harness}",
                String::from_utf8_lossy(&cst.stderr)
            );
            let rst = Command::new(&h_bin).status().unwrap();
            assert!(
                rst.success(),
                "compiled decompiled x86_64 -O2 count_steps returned wrong result!\nC:\n{}",
                dec_cs.c_code
            );
        }
    }
}

#[test]
fn test_decompile_switch10_magic_div_and_struct_fields() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("extra_parity.c");
    std::fs::write(&src, EXTRA_PARITY_C).unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    let mut configs: Vec<(&str, String, Vec<&str>)> =
        vec![("native_o2", "clang".to_string(), vec!["-O2", "-g"])];
    if let Some(cc) = find_x86_64_compiler() {
        configs.push(("x64_o2_pic", cc.clone(), vec!["-O2", "-fPIC", "-g"]));
        configs.push(("x64_o2_nopie", cc, vec!["-O2", "-fno-pie", "-no-pie", "-g"]));
    }

    for (tag, cc, flags) in configs {
        let bin = dir.path().join(format!("extra_{tag}"));
        let st = Command::new(&cc)
            .args(&flags)
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("compile extra parity fixture");
        assert!(st.success(), "{cc} {tag} failed");

        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();

        // 1. 10-case `-O2` switch jump table
        let sw_id = find_func(&idx, "dispatch_10");
        let dec_sw = decompile_function(&idx, sw_id).unwrap();
        if print_c {
            eprintln!("=== {tag} dispatch_10 ===\n{}\n", dec_sw.c_code);
        }
        assert!(
            dec_sw.c_code.contains("switch ("),
            "expected switch statement in {tag} dispatch_10:\n{}",
            dec_sw.c_code
        );
        for k in 0..=9 {
            assert!(
                dec_sw.c_code.contains(&format!("case {k}:")),
                "missing case {k}: in {tag} dispatch_10:\n{}",
                dec_sw.c_code
            );
        }
        check_clang_syntax(dir.path(), tag, &dec_sw.c_code, "dispatch_10");

        // 2. Magic division & modulo recovery
        let dm_id = find_func(&idx, "div_mod_magic");
        let dec_dm = decompile_function(&idx, dm_id).unwrap();
        if print_c {
            eprintln!("=== {tag} div_mod_magic ===\n{}\n", dec_dm.c_code);
        }
        assert!(
            dec_dm.c_code.contains("/ 3") && dec_dm.c_code.contains("% 5"),
            "expected magic division '/ 3' and '% 5' in {tag} div_mod_magic:\n{}",
            dec_dm.c_code
        );
        check_clang_syntax(dir.path(), tag, &dec_dm.c_code, "div_mod_magic");

        // 3. Struct field recovery (`p->field_0` + `p->field_8`)
        let sp_id = find_func(&idx, "sum_struct_pair");
        let dec_sp = decompile_function(&idx, sp_id).unwrap();
        if print_c {
            eprintln!("=== {tag} sum_struct_pair ===\n{}\n", dec_sp.c_code);
        }
        assert!(
            dec_sp.c_code.contains("->field_"),
            "expected synthetic struct field access '->field_' in {tag} sum_struct_pair:\n{}",
            dec_sp.c_code
        );
        check_clang_syntax(dir.path(), tag, &dec_sp.c_code, "sum_struct_pair");
    }
}

#[test]
fn test_decompile_fp_linked_list_and_switch_convergence() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("convergence.c");
    std::fs::write(
        &src,
        r#"
#include <stdint.h>

__attribute__((noinline))
double clamp_d(double x, double lo, double hi) {
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

struct Node {
    int64_t val;
    struct Node *next;
};

__attribute__((noinline))
int64_t sum_list(const struct Node *head) {
    int64_t s = 0;
    while (head) {
        s += head->val;
        head = head->next;
    }
    return s;
}

__attribute__((noinline))
int64_t dispatch_8(int x) {
    switch (x) {
        case 10: return 101;
        case 20: return 203;
        case 35: return 307;
        case 50: return 409;
        case 75: return 521;
        case 90: return 631;
        case 120: return 743;
        case 200: return 857;
        default: return -1;
    }
}

int main(int argc, char **argv) {
    (void)argv;
    struct Node b = { 7, 0 };
    struct Node a = { 5, &b };
    double d = clamp_d((double)argc, 1.0, 4.0);
    return (int)(d + (double)sum_list(&a) + (double)dispatch_8(argc * 10));
}
"#,
    )
    .unwrap();

    for (opt_idx, opt) in ["-O0", "-O2"].iter().enumerate() {
        let bin = dir.path().join(format!("conv_{opt_idx}"));
        let st = Command::new("clang")
            .args([opt, "-g"])
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("run clang");
        assert!(st.success(), "clang {opt} failed");

        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();

        let clamp_id = find_func(&idx, "clamp_d");
        let dec_clamp = decompile_function(&idx, clamp_id).unwrap();
        assert!(
            dec_clamp.c_code.contains("double"),
            "expected double type in {opt} clamp_d:\n{}",
            dec_clamp.c_code
        );
        assert!(
            !dec_clamp.c_code.contains("TODO")
                && !dec_clamp.c_code.contains("UNIMPL")
                && !dec_clamp.c_code.contains("???"),
            "placeholder in {opt} clamp_d:\n{}",
            dec_clamp.c_code
        );
        check_clang_syntax(
            dir.path(),
            &format!("conv_{opt_idx}"),
            &dec_clamp.c_code,
            "clamp_d",
        );

        let sum_id = find_func(&idx, "sum_list");
        let dec_sum = decompile_function(&idx, sum_id).unwrap();
        assert!(
            dec_sum.c_code.contains("->field_"),
            "expected synthetic linked-list struct field access in {opt} sum_list:\n{}",
            dec_sum.c_code
        );
        check_clang_syntax(
            dir.path(),
            &format!("conv_{opt_idx}"),
            &dec_sum.c_code,
            "sum_list",
        );

        let disp_id = find_func(&idx, "dispatch_8");
        let dec_disp = decompile_function(&idx, disp_id).unwrap();
        assert!(
            !dec_disp.c_code.contains("goto "),
            "unexpected goto in {opt} dispatch_8:\n{}",
            dec_disp.c_code
        );
        check_clang_syntax(
            dir.path(),
            &format!("conv_{opt_idx}"),
            &dec_disp.c_code,
            "dispatch_8",
        );
    }
}

const INDIRECT_CALL_C: &str = r#"
struct obj;
struct vt {
    long (*m0)(struct obj *);
    long (*m1)(struct obj *);
    long (*m2)(struct obj *);
    long (*m3)(struct obj *);
    long (*m4)(struct obj *);
    long (*m5)(struct obj *);
};
struct obj { const struct vt *vt; long n; };
struct ops { long a, b, c; long (*fn)(void *, long); void *ctx; };

__attribute__((noinline)) long call_vslot(struct obj *o) { return o->vt->m5(o) * 3; }
__attribute__((noinline)) long call_field(struct ops *o, long x) { return o->fn(o->ctx, x + 1) + 1; }

int main(int argc, char **argv) {
    (void)argv;
    return (int)(call_vslot((struct obj *)0) + call_field((struct ops *)0, argc));
}
"#;

/// An indirect call prints what it calls: the vtable slot (`m5`, byte offset 40) or the
/// function-pointer field (`fn`, byte offset 24), not an anonymous `indirect_call(...)`.
#[test]
fn test_decompile_indirect_calls_keep_their_target() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("indirect_call.c");
    std::fs::write(&src, INDIRECT_CALL_C).unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    let mut configs: Vec<(&str, String, Vec<&str>)> =
        vec![("native_o2", "clang".to_string(), vec!["-O2"])];
    if let Some(cc) = find_x86_64_compiler() {
        configs.push(("x64_o2_pic", cc, vec!["-O2", "-fPIC"]));
    }

    for (tag, cc, flags) in configs {
        let bin = dir.path().join(format!("icall_{tag}"));
        let st = Command::new(&cc)
            .args(&flags)
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("compile indirect call fixture");
        assert!(st.success(), "{cc} {tag} failed");
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();

        for (name, target_part) in [("call_vslot", " + 40)"), ("call_field", "field_24")] {
            let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
            if print_c {
                eprintln!("=== {tag} {name} ===\n{}\n", dec.c_code);
            }
            assert!(
                !dec.c_code.contains("indirect_call"),
                "{tag} {name} lost its call target:\n{}",
                dec.c_code
            );
            assert!(
                dec.c_code.contains("((int64_t (*)())") && dec.c_code.contains(target_part),
                "{tag} {name} should call through {target_part:?}:\n{}",
                dec.c_code
            );
            check_clang_syntax(dir.path(), tag, &dec.c_code, name);
        }
    }
}

const INDIRECT_JUMP_C: &str = r#"
struct jq { long pad[4]; void (*err_cb)(void *, long); void *err_cb_data; };

__attribute__((noinline)) void report(struct jq *jq, long v) { jq->err_cb(jq->err_cb_data, v + 1); }
__attribute__((noinline)) long tail_param(long (*f)(long), long x) { return f(x * 3); }
__attribute__((noinline)) long cgoto(long i) {
    goto *(&&a + ((i & 1) * (&&b - &&a)));
a:  return i * 7;
b:  return i * 11;
}

int main(int argc, char **argv) {
    (void)argv;
    report((struct jq *)0, argc);
    return (int)(tail_param((long (*)(long))0, argc) + cgoto(argc));
}
"#;

/// A tail call through a function pointer prints as a call (it used to print as `abort()`), and an
/// indirect jump that is not a tail call and cannot be resolved prints as `__unresolved_jump` with
/// its target and a warning, in the C and in `warnings`.
#[test]
fn test_decompile_indirect_jumps_tail_call_or_marked() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("indirect_jump.c");
    std::fs::write(&src, INDIRECT_JUMP_C).unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    let mut configs: Vec<(&str, String, Vec<&str>)> =
        vec![("native_o2", "clang".to_string(), vec!["-O2"])];
    if let Some(cc) = find_x86_64_compiler() {
        configs.push(("x64_o2_pic", cc, vec!["-O2", "-fPIC"]));
    }

    for (tag, cc, flags) in configs {
        let bin = dir.path().join(format!("ijump_{tag}"));
        let st = Command::new(&cc)
            .args(&flags)
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("compile indirect jump fixture");
        assert!(st.success(), "{cc} {tag} failed");
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();

        for (name, call) in [
            ("report", "field_32"),
            ("tail_param", "((int64_t (*)())arg0)("),
        ] {
            let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
            if print_c {
                eprintln!("=== {tag} {name} ===\n{}\n", dec.c_code);
            }
            assert!(
                dec.c_code.contains("((int64_t (*)())") && dec.c_code.contains(call),
                "{tag} {name}: the tail call through {call:?} should print as a call:\n{}",
                dec.c_code
            );
            assert!(
                !dec.c_code.contains("abort()") && !dec.c_code.contains("__unresolved_jump"),
                "{tag} {name}: a tail call is not a trap or an unresolved jump:\n{}",
                dec.c_code
            );
            assert!(dec.warnings.is_empty(), "{tag} {name}: {:?}", dec.warnings);
            check_clang_syntax(dir.path(), tag, &dec.c_code, name);
        }

        let dec = decompile_function(&idx, find_func(&idx, "cgoto")).unwrap();
        if print_c {
            eprintln!("=== {tag} cgoto ===\n{}\n", dec.c_code);
        }
        assert!(
            dec.c_code.contains("__unresolved_jump(")
                && dec
                    .c_code
                    .contains("/* WARNING: unresolved indirect jump at 0x")
                && !dec.c_code.contains("abort()"),
            "{tag} cgoto: the computed goto should be marked, not dropped:\n{}",
            dec.c_code
        );
        assert_eq!(dec.warnings.len(), 1, "{tag} cgoto: {:?}", dec.warnings);
        // No `clang -fsyntax-only` here: with some compilers the label-address arithmetic is
        // typed `void *` on both sides of `-` and `+`, a type-recovery gap separate from this test.
    }
}

const SWITCH_INDEX_C: &str = r#"
#define CASES(e) switch (e) { \
    case 0: return y + 3; case 1: return y * 5; case 2: return y - 7; case 3: return y ^ 0x55; \
    case 4: return y * 9 + 1; case 5: return y << 3; case 6: return y / 3; case 7: return y + 1000; \
    default: __builtin_unreachable(); }

__attribute__((noinline)) int top3(unsigned long w, int y) { CASES(w >> 61) }
__attribute__((noinline)) int mid3(unsigned x, int y) { CASES((x >> 4) & 7) }

int main(int argc, char **argv) {
    (void)argv;
    return top3((unsigned long)argc, argc) + mid3((unsigned)argc, 2);
}
"#;

/// A recovered `switch` is on the index, computed where the jump's block starts. The block
/// overwrites the index register with the table entry and the target before the jump, so
/// computing it at the jump printed `switch (arg0 >> 61u >> 61u)` (always 0) for `w >> 61`.
#[test]
fn test_decompile_switch_on_index_not_jump_target() {
    let Some(cc) = find_x86_64_compiler() else {
        eprintln!("skipping: no x86_64 C compiler");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("switch_index.c");
    std::fs::write(&src, SWITCH_INDEX_C).unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    for (tag, flags) in [
        ("x64_o2_pic", vec!["-O2", "-fPIC"]),
        ("x64_o2_nopie", vec!["-O2", "-fno-pie", "-no-pie"]),
    ] {
        let bin = dir.path().join(format!("switch_index_{tag}"));
        let st = Command::new(&cc)
            .args(&flags)
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("compile switch index fixture");
        assert!(st.success(), "{cc} {tag} failed");
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();

        for (name, index_part) in [("top3", ">> 61"), ("mid3", ">> 4")] {
            let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
            if print_c {
                eprintln!("=== {tag} {name} ===\n{}\n", dec.c_code);
            }
            let switch_line = dec
                .c_code
                .lines()
                .find(|l| l.contains("switch ("))
                .unwrap_or_else(|| panic!("{tag} {name}: no switch:\n{}", dec.c_code));
            assert_eq!(
                switch_line.matches(index_part).count(),
                1,
                "{tag} {name}: the switch should be on the index ({index_part:?} once): {switch_line}\n{}",
                dec.c_code
            );
            for k in 0..=7 {
                assert!(
                    dec.c_code.contains(&format!("case {k}:")),
                    "{tag} {name}: missing case {k}:\n{}",
                    dec.c_code
                );
            }
            check_clang_syntax(dir.path(), tag, &dec.c_code, name);
        }
    }
}

const INCOMING_VALUES_C: &str = r#"
#include <stdarg.h>
#include <stdio.h>

struct big { long v[5]; };

__attribute__((noinline)) void log_to(FILE *f, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
}

__attribute__((noinline)) long many(long a, long b, long c, long d, long e, long f, long g,
                                    long h, long *p) {
    if (p != 0)
        return *p + a + h;
    return b - g;
}

__attribute__((noinline)) struct big make(long a) {
    struct big r = {{a, a + 1, a * 3, a ^ 5, a - 9}};
    return r;
}

int main(int argc, char **argv) {
    long x = argc;
    log_to(stderr, "%s %f\n", argv[0], 1.5);
    struct big b = make(x);
    return (int)(many(x, 2, 3, 4, 5, 6, 7, 8, argc > 1 ? &x : 0) + b.v[2]);
}
"#;

/// Values a function receives outside its register parameters keep their source. Arguments the
/// caller passed on the stack are parameters (they printed as `0`, so `if (p != 0)` became
/// `if (0 != 0)` with reads through a null pointer). A register read before it is written that
/// the calling convention gives no meaning (`al` in a SysV variadic function, the arm64 indirect
/// result register `x8`) prints as `in_<reg>`, declared with a warning (it printed as `0`).
#[test]
fn test_decompile_incoming_stack_args_and_entry_registers() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("incoming_values.c");
    std::fs::write(&src, INCOMING_VALUES_C).unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    let mut configs: Vec<(&str, String, Vec<&str>)> =
        vec![("native_o2", "clang".to_string(), vec!["-O2"])];
    if let Some(cc) = find_x86_64_compiler() {
        // `-fcf-protection` starts each function with `endbr64`, as Ubuntu's GCC does by default.
        configs.push(("x64_o2", cc, vec!["-O2", "-fcf-protection"]));
    }

    for (tag, cc, flags) in configs {
        let bin = dir.path().join(format!("incoming_{tag}"));
        let st = Command::new(&cc)
            .args(&flags)
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("compile incoming values fixture");
        assert!(st.success(), "{cc} {tag} failed");
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
        let x86 = idx.arch == BinaryArch::X86_64;

        let dec = decompile_function(&idx, find_func(&idx, "many")).unwrap();
        if print_c {
            eprintln!("=== {tag} many ===\n{}\n", dec.c_code);
        }
        let sig = dec.c_code.lines().find(|l| l.contains("many(")).unwrap();
        assert!(
            sig.contains("arg8)"),
            "{tag} many: nine parameters, the last three on the stack on x86-64 and the last one on arm64: {sig}\n{}",
            dec.c_code
        );
        assert!(
            dec.c_code.contains("arg8 != 0") || dec.c_code.contains("arg8 == 0"),
            "{tag} many: the null test is on the stack argument:\n{}",
            dec.c_code
        );
        assert!(
            !dec.c_code.contains("0 != 0") && !dec.c_code.contains("*)0"),
            "{tag} many: no constant test and no read through a null pointer:\n{}",
            dec.c_code
        );
        assert!(dec.warnings.is_empty(), "{tag} many: {:?}", dec.warnings);
        check_clang_syntax(dir.path(), tag, &dec.c_code, "many");

        if x86 {
            let dec = decompile_function(&idx, find_func(&idx, "log_to")).unwrap();
            if print_c {
                eprintln!("=== {tag} log_to ===\n{}\n", dec.c_code);
            }
            assert!(
                dec.c_code.contains(
                    " in_rax; /* WARNING: reads rax before writing it, and it is not a parameter"
                ) && dec.c_code.contains("(in_rax & 255"),
                "{tag} log_to: the variadic `al` test reads rax on entry:\n{}",
                dec.c_code
            );
            assert!(
                !dec.c_code.contains("(0 & 255"),
                "{tag} log_to: `al` is not 0:\n{}",
                dec.c_code
            );
            assert_eq!(dec.warnings.len(), 1, "{tag} log_to: {:?}", dec.warnings);
        } else {
            let dec = decompile_function(&idx, find_func(&idx, "make")).unwrap();
            if print_c {
                eprintln!("=== {tag} make ===\n{}\n", dec.c_code);
            }
            assert!(
                dec.c_code.contains(
                    " in_x8; /* WARNING: reads x8 before writing it, and it is not a parameter"
                ),
                "{tag} make: the result is stored through x8 as it was on entry:\n{}",
                dec.c_code
            );
            assert_eq!(dec.warnings.len(), 1, "{tag} make: {:?}", dec.warnings);
            check_clang_syntax(dir.path(), tag, &dec.c_code, "make");
        }
    }
}

const UNEXPRESSED_VALUES_C: &str = r#"
typedef unsigned long u64;

__attribute__((noinline)) u64 carry_hi(u64 a, u64 b, u64 c, u64 d) {
    unsigned __int128 x = ((unsigned __int128)b << 64) | a, y = ((unsigned __int128)d << 64) | c;
    return (u64)((x + y) >> 64);
}
__attribute__((noinline)) u64 swap(u64 a) { return __builtin_bswap64(a) + 1; }
__attribute__((noinline)) int uninit(void) { volatile int x; return x; }

typedef int v4si __attribute__((vector_size(16)));
__attribute__((noinline)) int sum_lanes(v4si v) { return v[0] + v[1] + v[2] + v[3]; }
__attribute__((noinline)) int splat(int x) {
    v4si v = {x, x, x, x};
    return sum_lanes(v) + 1;
}

int main(int argc, char **argv) {
    (void)argv;
    return (int)(carry_hi(argc, 1, 2, 3) + swap(argc)) + uninit() + splat(argc);
}
"#;

/// A value the C cannot express is named and declared with a warning instead of printing as `0`:
/// the result of an instruction that is not lifted (`adc`, `bswap`/`rev`) or a vector with no
/// scalar form (`{x, x, x, x}` passed in a vector register) is `unlifted_<address>`, and a read
/// that no write reaches (an uninitialized local) is `undef_<address>`.
#[test]
fn test_decompile_unexpressed_values_are_named_and_warned() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("unexpressed_values.c");
    std::fs::write(&src, UNEXPRESSED_VALUES_C).unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    let mut configs: Vec<(&str, String, Vec<&str>)> =
        vec![("native_o2", "clang".to_string(), vec!["-O2"])];
    if let Some(cc) = find_x86_64_compiler() {
        configs.push(("x64_o2", cc, vec!["-O2"]));
    }

    for (tag, cc, flags) in configs {
        let bin = dir.path().join(format!("unexpressed_{tag}"));
        let st = Command::new(&cc)
            .args(&flags)
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("compile unexpressed values fixture");
        assert!(st.success(), "{cc} {tag} failed");
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();

        // (function, name prefix, warning, the statement that uses the value)
        for (name, prefix, warning, user) in [
            ("carry_hi", "unlifted_", "/* WARNING: at 0x", "return"),
            ("swap", "unlifted_", "/* WARNING: at 0x", "return"),
            (
                "uninit",
                "undef_",
                "/* WARNING: no write reaches the read at 0x",
                "return",
            ),
            (
                "splat",
                "unlifted_",
                "a vector operation has no C form",
                "v0 = sum_lanes(",
            ),
        ] {
            let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
            if print_c {
                eprintln!("=== {tag} {name} ===\n{}\n", dec.c_code);
            }
            let decl = dec
                .c_code
                .lines()
                .find(|l| l.contains(&format!(" {prefix}")) && l.contains(warning))
                .unwrap_or_else(|| {
                    panic!(
                        "{tag} {name}: no {prefix} declaration with a warning:\n{}",
                        dec.c_code
                    )
                });
            let var = decl
                .split_whitespace()
                .find(|w| w.starts_with(prefix))
                .unwrap()
                .trim_end_matches(';');
            let used = dec
                .c_code
                .lines()
                .find(|l| l.trim_start().starts_with(user))
                .unwrap_or_else(|| panic!("{tag} {name}: no `{user}`:\n{}", dec.c_code));
            assert!(
                used.contains(var),
                "{tag} {name}: the value is {var}, not a constant: {used}\n{}",
                dec.c_code
            );
            assert_eq!(dec.warnings.len(), 1, "{tag} {name}: {:?}", dec.warnings);
            check_clang_syntax(dir.path(), tag, &dec.c_code, name);
        }
    }
}

const TWO_RESULTS_C: &str = r#"
typedef unsigned long u64;

__attribute__((noinline)) u64 hi64(u64 a, u64 b) { return (u64)(((unsigned __int128)a * b) >> 64); }
__attribute__((noinline)) long shi64(long a, long b) { return (long)(((__int128)a * b) >> 64); }
__attribute__((noinline)) u64 qr(u64 a, u64 b) { return a / b + a % b * 3; }
__attribute__((noinline)) int qr32(int a, int b) { return a / b + a % b * 3; }
__attribute__((noinline)) u64 div10(u64 x) { return x / 10; }
__attribute__((noinline)) u64 rem10(u64 x) { return x % 10; }
__attribute__((noinline)) long sdiv7(long x) { return x / 7; }
__attribute__((noinline)) long sdiv15(long x) { return x / 15; }
__attribute__((noinline)) long srem7(long x) { return x % 7; }
__attribute__((noinline)) int swap_in(int *p, int v) {
    return __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST);
}

int main(int argc, char **argv) {
    (void)argv;
    int x = argc;
    return (int)(hi64(argc, 3) + shi64(argc, 3) + qr(argc, 3) + qr32(argc, 5) + div10(argc) +
                 rem10(argc) + sdiv7(argc) + sdiv15(argc) + srem7(argc)) + swap_in(&x, 2);
}
"#;

/// An instruction with two results computes both from its operands as they were before it: x86
/// one-operand `mul` and `imul` (`rdx:rax`), `div` and `idiv` (quotient and remainder), and
/// `xchg` with memory (the old value, not the one just stored). The high half of a 64-bit product
/// (`rdx` after `mul`, arm64 `umulh` and `smulh`) is computed, and a 64-bit division by a constant
/// done with it reads as `/`, signed or not. The decompiled functions are compiled and run.
#[test]
fn test_decompile_two_result_instructions_and_high_multiply_execute() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("two_results.c");
    std::fs::write(&src, TWO_RESULTS_C).unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    let mut configs: Vec<(&str, String)> = vec![("native_o2", "clang".to_string())];
    if let Some(cc) = find_x86_64_compiler() {
        configs.push(("x64_o2", cc));
    }

    for (tag, cc) in configs {
        let bin = dir.path().join(format!("two_results_{tag}"));
        let st = Command::new(&cc)
            .arg("-O2")
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("compile two-result fixture");
        assert!(st.success(), "{cc} {tag} failed");
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
        let is_x64 = idx.arch == BinaryArch::X86_64;

        let mut funcs = vec![
            "hi64", "shi64", "qr", "qr32", "div10", "rem10", "sdiv7", "sdiv15", "srem7",
        ];
        // arm64 exchanges with `swp`, which this test does not cover.
        if is_x64 {
            funcs.push("swap_in");
        }
        let mut code = String::new();
        for name in &funcs {
            let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
            if print_c {
                eprintln!("=== {tag} {name} ===\n{}\n", dec.c_code);
            }
            assert!(dec.warnings.is_empty(), "{tag} {name}: {:?}", dec.warnings);
            code.push_str(&dec.c_code);
            code.push('\n');
        }
        for (name, div) in [("div10", "/ 10u;"), ("sdiv7", "/ 7;"), ("sdiv15", "/ 15;")] {
            let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
            assert!(
                dec.c_code.contains(div),
                "{tag} {name} reads as a division:\n{}",
                dec.c_code
            );
        }

        let mut main_body = String::from(
            "assert(hi64(0xFFFFFFFFFFFFFFFFull, 3) == 2);\n\
             assert(hi64(1ull << 40, 1ull << 40) == 1ull << 16);\n\
             assert(shi64(-5, 1ll << 62) == -2);\n\
             assert(qr(100, 7) == 20);\n\
             assert(qr32(-100, 7) == -20);\n\
             assert(div10(12345678901234567891ull) == 1234567890123456789ull);\n\
             assert(rem10(12345678901234567891ull) == 1);\n\
             long long ks[] = {0, 1, -1, 6, 7, -7, -8, 100, -100, 9223372036854775807ll,\n\
                               -9223372036854775807ll - 1, -9223372036854775807ll};\n\
             for (int i = 0; i < (int)(sizeof ks / sizeof ks[0]); i++) {\n\
                 assert(sdiv7(ks[i]) == ks[i] / 7);\n\
                 assert(sdiv15(ks[i]) == ks[i] / 15);\n\
                 assert(srem7(ks[i]) == ks[i] % 7);\n\
             }\n",
        );
        if is_x64 {
            main_body.push_str("int x = 5;\nassert(swap_in(&x, 9) == 5);\nassert(x == 9);\n");
        }
        execute_decompiled_fn(dir.path(), &format!("two_results_{tag}"), &code, &main_body);
    }
}

const FLAG_CONDITIONS_C: &str = r#"
#include <math.h>
typedef unsigned long u64;

__attribute__((noinline)) int uadd(u64 a, u64 b, u64 *r) { return __builtin_add_overflow(a, b, r); }
__attribute__((noinline)) int uadd5(u64 a, u64 *r) { return __builtin_add_overflow(a, 5, r); }
__attribute__((noinline)) u64 sat(u64 a, u64 b) { u64 s = a + b; return s < a ? ~0ul : s; }
__attribute__((noinline)) int sadd(long a, long b, long *r) { return __builtin_add_overflow(a, b, r); }
__attribute__((noinline)) int ssub(long a, long b, long *r) { return __builtin_sub_overflow(a, b, r); }
__attribute__((noinline)) int umul(u64 a, u64 b, u64 *r) { return __builtin_mul_overflow(a, b, r); }
__attribute__((noinline)) int smul(long a, long b, long *r) { return __builtin_mul_overflow(a, b, r); }
__attribute__((noinline)) int smul32(int a, int b, int *r) { return __builtin_mul_overflow(a, b, r); }
__attribute__((noinline)) int bit_clear(u64 x, int n) { return !((x >> n) & 1); }
__attribute__((noinline)) int bit_pick(u64 x, int n, int a, int b) { return ((x >> n) & 1) ? a : b; }
__attribute__((noinline)) int bit_pick32(unsigned x, int n, int a) {
    if ((x >> n) & 1) return a * 3;
    return a + 11;
}
__attribute__((noinline)) int either(long a, long b) { return a == 3 || b == -5; }
__attribute__((noinline)) int feq(double a, double b) { return a == b; }
__attribute__((noinline)) int fne(double a, double b) { return a != b; }
__attribute__((noinline)) int funord(double a, double b) { return isunordered(a, b); }
__attribute__((noinline)) int uadd128(unsigned __int128 a, unsigned __int128 b, unsigned __int128 *r) {
    return __builtin_add_overflow(a, b, r);
}

int main(int argc, char **argv) {
    (void)argv;
    u64 r;
    long s;
    int i;
    unsigned __int128 w;
    return uadd(argc, 1, &r) + uadd5(argc, &r) + (int)sat(argc, 3) + sadd(argc, 1, &s) +
           ssub(argc, 2, &s) + umul(argc, 3, &r) + smul(argc, 3, &s) + smul32(argc, 3, &i) +
           bit_clear(argc, argc) + bit_pick(argc, argc, 1, 2) + bit_pick32(argc, argc, 3) +
           either(argc, argc) + feq(argc, 1) + fne(argc, 2) + funord(argc, 1) + uadd128(argc, 1, &w);
}
"#;

/// A condition reads what the instruction that set the flags makes of the flag it tests: the
/// carry of an addition (x86 `b` reads it set, arm64 `hs`), the overflow flag of an addition, a
/// subtraction, or a multiply (x86 `o`, arm64 `vs`), the parity flag of an x86 float compare
/// (unordered), a bit that x86 `bt` copies into the carry flag, and the arm64 `ccmn` addition. A
/// condition on flags that are not modeled (x86 `adc`, arm64 `adcs`) is marked. The decompiled
/// functions are compiled and run against edge values, including NaN.
#[test]
fn test_decompile_flag_conditions_execute() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("flag_conditions.c");
    std::fs::write(&src, FLAG_CONDITIONS_C).unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    let mut configs: Vec<(&str, String)> = vec![("native_o2", "clang".to_string())];
    if let Some(cc) = find_x86_64_compiler() {
        configs.push(("x64_o2", cc));
    }

    for (tag, cc) in configs {
        let bin = dir.path().join(format!("flag_conditions_{tag}"));
        let st = Command::new(&cc)
            .arg("-O2")
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("compile flag-condition fixture");
        assert!(st.success(), "{cc} {tag} failed");
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
        let is_x64 = idx.arch == BinaryArch::X86_64;

        let mut funcs = vec![
            "uadd",
            "sat",
            "sadd",
            "ssub",
            "umul",
            "smul",
            "bit_pick",
            "bit_pick32",
            "feq",
            "fne",
            "funord",
        ];
        // arm64 computes `uadd5` with `sbfx`, `smul32` with `smull`, and `bit_clear` without
        // flags, and x86-64 has no `ccmn` for `either`: this test covers none of those.
        if is_x64 {
            funcs.extend(["uadd5", "smul32", "bit_clear"]);
        } else {
            funcs.push("either");
        }
        let mut code = String::from("#include <math.h>\n");
        for name in &funcs {
            let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
            if print_c {
                eprintln!("=== {tag} {name} ===\n{}\n", dec.c_code);
            }
            assert!(dec.warnings.is_empty(), "{tag} {name}: {:?}", dec.warnings);
            code.push_str(&dec.c_code);
            code.push('\n');
        }

        // The carry out of the high half comes from `adc` (`adcs`), whose flags are not modeled.
        let dec = decompile_function(&idx, find_func(&idx, "uadd128")).unwrap();
        assert!(
            dec.warnings
                .iter()
                .any(|w| w.contains("the condition reads flags that are not modeled")),
            "{tag} uadd128 is marked: {:?}\n{}",
            dec.warnings,
            dec.c_code
        );

        let mut main_body = String::from(
            "uint64_t us[] = {0, 1, 4, 5, 3037000499ull, 3037000500ull, 0x7fffffffffffffffull,\n\
                              0x8000000000000000ull, 0xfffffffffffffffaull, 0xfffffffffffffffbull,\n\
                              0xffffffffffffffffull};\n\
             long long ss[] = {0, 1, -1, 2, -2, 3, -5, 3037000500ll, -3037000500ll,\n\
                               0x7fffffffffffffffll, -0x7fffffffffffffffll - 1};\n\
             int is[] = {0, 1, -1, 2, 3, 46341, -46341, 65536, 2147483647, -2147483647 - 1};\n\
             double fs[] = {0.0, -0.0, 1.0, -1.5, NAN, INFINITY};\n\
             uint64_t ur, uref;\n\
             int64_t sr, sref;\n\
             for (unsigned i = 0; i < sizeof us / sizeof us[0]; i++) {\n\
                 for (unsigned j = 0; j < sizeof us / sizeof us[0]; j++) {\n\
                     assert(uadd(us[i], us[j], (void *)&ur) == __builtin_add_overflow(us[i], us[j], &uref));\n\
                     assert(ur == uref);\n\
                     uref = us[i] + us[j];\n\
                     assert(sat(us[i], us[j]) == (uref < us[i] ? ~0ull : uref));\n\
                     assert(umul(us[i], us[j], (void *)&ur) == __builtin_mul_overflow(us[i], us[j], &uref));\n\
                     assert(ur == uref);\n\
                 }\n\
                 for (int n = 0; n < 64; n++) {\n\
                     assert(bit_pick(us[i], n, 7, 9) == (((us[i] >> n) & 1) ? 7 : 9));\n\
                 }\n\
             }\n\
             for (unsigned i = 0; i < sizeof ss / sizeof ss[0]; i++) {\n\
                 for (unsigned j = 0; j < sizeof ss / sizeof ss[0]; j++) {\n\
                     assert(sadd(ss[i], ss[j], (void *)&sr) == __builtin_add_overflow(ss[i], ss[j], &sref));\n\
                     assert(sr == sref);\n\
                     assert(ssub(ss[i], ss[j], (void *)&sr) == __builtin_sub_overflow(ss[i], ss[j], &sref));\n\
                     assert(sr == sref);\n\
                     assert(smul(ss[i], ss[j], (void *)&sr) == __builtin_mul_overflow(ss[i], ss[j], &sref));\n\
                     assert(sr == sref);\n\
                 }\n\
             }\n\
             for (unsigned i = 0; i < sizeof is / sizeof is[0]; i++) {\n\
                 for (int n = 0; n < 32; n++) {\n\
                     assert(bit_pick32(is[i], n, 4) == ((((unsigned)is[i] >> n) & 1) ? 12 : 15));\n\
                 }\n\
             }\n\
             for (unsigned i = 0; i < sizeof fs / sizeof fs[0]; i++) {\n\
                 for (unsigned j = 0; j < sizeof fs / sizeof fs[0]; j++) {\n\
                     assert(feq(fs[i], fs[j]) == (fs[i] == fs[j]));\n\
                     assert(fne(fs[i], fs[j]) == (fs[i] != fs[j]));\n\
                     assert(funord(fs[i], fs[j]) == isunordered(fs[i], fs[j]));\n\
                 }\n\
             }\n",
        );
        if is_x64 {
            main_body.push_str(
                "for (unsigned i = 0; i < sizeof us / sizeof us[0]; i++) {\n\
                     assert(uadd5(us[i], (void *)&ur) == __builtin_add_overflow(us[i], 5, &uref));\n\
                     assert(ur == uref);\n\
                     for (int n = 0; n < 64; n++) {\n\
                         assert(bit_clear(us[i], n) == !((us[i] >> n) & 1));\n\
                     }\n\
                 }\n\
                 int32_t ir, iref;\n\
                 for (unsigned i = 0; i < sizeof is / sizeof is[0]; i++) {\n\
                     for (unsigned j = 0; j < sizeof is / sizeof is[0]; j++) {\n\
                         assert(smul32(is[i], is[j], (void *)&ir) == __builtin_mul_overflow(is[i], is[j], &iref));\n\
                         assert(ir == iref);\n\
                     }\n\
                 }\n",
            );
        } else {
            main_body.push_str(
                "long long es[] = {3, 4, -5, 5, -3};\n\
                 for (unsigned i = 0; i < 5; i++) {\n\
                     for (unsigned j = 0; j < 5; j++) {\n\
                         assert(either(es[i], es[j]) == (es[i] == 3 || es[j] == -5));\n\
                     }\n\
                 }\n",
            );
        }
        execute_decompiled_fn(
            dir.path(),
            &format!("flag_conditions_{tag}"),
            &code,
            &main_body,
        );
    }
}
