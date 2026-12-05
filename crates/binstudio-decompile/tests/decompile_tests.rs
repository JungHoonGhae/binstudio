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

/// Loops and branches whose C needs the phi copies of every edge where the edge goes: a `break`
/// and the loop condition that leave with different values, a `goto` into a loop, a switch or a
/// compare tree whose arms merge, a short-circuit condition whose arms carry values, a loop
/// condition tested after the copies of its back edge, and a value of the first loop read after
/// a second one. Each function is built at `-O1` and `-O2`, and the decompiled C runs against the
/// original.
const CONTROL_FLOW_C: &str = r#"
#include <stdint.h>
#include <stddef.h>
#ifndef FN
#define FN(name) name
#endif
#define NI __attribute__((noinline))

NI int64_t FN(sw_merge)(int64_t x, int64_t y) {
    int64_t r = y;
    switch (x) {
    case 0: r = y * 3; break;
    case 1: r = y + 7; break;
    case 2: r = y ^ 5; break;
    case 3: break;
    case 4: r = 11; break;
    case 5: r = y - 2; break;
    case 6: r = y << 2; break;
    }
    return r + x;
}

NI int64_t FN(find7)(const int64_t *a, int64_t n) {
    int64_t i = 0, r = -1;
    if (n <= 0) return -2;
    do {
        if (a[i] == 7) { r = i * 10; break; }
        i++;
    } while (i < n);
    return r + i;
}

NI int64_t FN(cmp_tree)(int64_t x, int64_t y) {
    int64_t r;
    if (x == 10) r = y + 1;
    else if (x == 20) r = y * 2;
    else if (x == 30) r = y - 3;
    else if (x == 40) r = y;
    else r = 0;
    return r * 5 + x;
}

NI int64_t FN(shared_tail)(int64_t a, int64_t b, int64_t c) {
    int64_t x = 0;
    if (a > 5) { x = a; if (b > 3) goto tail; x += b; }
    else if (c & 1) { x = c * 2; goto tail; }
    x = x * 3 + 1;
tail:
    return x + a - b;
}

NI int64_t FN(sc_phi)(int64_t a, int64_t b, int64_t c) {
    int64_t r = c;
    if (a > 0 && b > 0) r = a + b;
    else if (a < -5 || b < -5) r = a - b;
    return r * 2;
}

NI int64_t FN(sw_loop)(const char *s) {
    int64_t acc = 0, depth = 0;
    for (; *s; s++) {
        switch (*s) {
        case '(': depth++; break;
        case ')': if (depth == 0) return -1; depth--; break;
        case 'a': acc += depth; break;
        case 'b': acc -= depth; continue;
        case 'z': goto done;
        default: acc ^= 1; break;
        }
        acc += 2;
    }
done:
    return acc * 100 + depth;
}

NI int64_t FN(minmax)(const int64_t *a, int64_t n) {
    int64_t lo = a[0], hi = a[0];
    for (int64_t i = 1; i < n; i++) {
        if (a[i] < lo) lo = a[i];
        else if (a[i] > hi) hi = a[i];
    }
    return hi * 1000 + lo;
}

NI int64_t FN(find_val)(const int64_t *a, int64_t n, int64_t key) {
    int64_t r = -1;
    for (int64_t i = 0; i < n; i++) {
        if (a[i] == key) { r = i * 3; break; }
    }
    return r;
}

NI int64_t FN(two_exits)(const int64_t *a, int64_t n) {
    int64_t s = 0, i;
    for (i = 0; i < n; i++) {
        if (a[i] < 0) { s = -s; goto neg; }
        if (a[i] == 0) break;
        s += a[i];
    }
    return s + i;
neg:
    return s * 2 - i;
}

NI int64_t FN(cont_mid)(const int64_t *a, int64_t n) {
    int64_t s = 0;
    int64_t i = 0;
    while (i < n) {
        int64_t v = a[i++];
        if (v & 1) continue;
        if (v > 50) { s -= v; continue; }
        s += v;
    }
    return s;
}

NI int64_t FN(break_both)(const int64_t *a, int64_t n, int64_t m) {
    int64_t s = 0;
    for (int64_t i = 0; i < n; i++) {
        for (int64_t j = 0; j < m; j++) {
            int64_t v = a[i * m + j];
            if (v == 99) goto out;
            if (v < 0) break;
            s += v;
        }
        s *= 2;
    }
out:
    return s;
}

NI int64_t FN(sw_fall)(int64_t x, int64_t y) {
    int64_t r = 1;
    switch (x) {
    case 0: r += y;
    case 1: r *= 3;
    case 2: r -= 1; break;
    case 3: r = y; break;
    case 7: return y * 7;
    default: r = -y;
    }
    return r;
}

NI int64_t FN(dw_cond)(int64_t a, int64_t b) {
    int64_t n = 0;
    do {
        a = a * 3 + 1;
        b -= 2;
        n++;
    } while ((a & 7) != 0 && (b > 0 || n < 4));
    return n * 1000 + (a & 255);
}

NI int64_t FN(ret_dup)(int64_t a, int64_t b) {
    if (a > 10) {
        if (b > 10) return a + b;
        a = a - b;
    } else if (b < 0) {
        a = -a;
    } else {
        return b;
    }
    return a * 2;
}

NI int64_t FN(hexval)(const char *s) {
    int64_t v = 0;
    for (;;) {
        char c = *s++;
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;
        v = v * 16 + d;
    }
    return v;
}

NI int64_t FN(gcd)(int64_t a, int64_t b) {
    if (a < 0) a = -a;
    if (b < 0) b = -b;
    while (b != 0) { int64_t t = a % b; a = b; b = t; }
    return a;
}

NI int64_t FN(collatz_len)(int64_t n) {
    int64_t k = 0;
    if (n <= 0) return -1;
    while (n != 1) {
        if (n & 1) n = 3 * n + 1; else n /= 2;
        k++;
        if (k > 1000) return -2;
    }
    return k;
}

NI int64_t FN(bsearch_i)(const int64_t *a, int64_t n, int64_t key) {
    int64_t lo = 0, hi = n - 1;
    while (lo <= hi) {
        int64_t mid = lo + (hi - lo) / 2;
        if (a[mid] == key) return mid;
        if (a[mid] < key) lo = mid + 1; else hi = mid - 1;
    }
    return -(lo + 1);
}

NI int64_t FN(goto_into)(int64_t n, int64_t k) {
    int64_t s = 0;
    if (k & 1) goto mid;
    while (n > 0) {
        s += 3;
    mid:
        s += n;
        n -= 2;
    }
    return s;
}

NI int64_t FN(trim_len)(const char *s) {
    int64_t len = 0, last = -1;
    while (s[len]) {
        if (s[len] != ' ' && s[len] != '\t') last = len;
        len++;
    }
    return last + 1;
}

NI int64_t FN(last_sum)(const int64_t *a, int64_t n) {
    int64_t i = 0, s = 1, t;
    do { t = s + a[i]; s = t * 3; i++; } while (i < n);
    return t + i;
}

NI int64_t FN(find_or_sum)(const int64_t *a, int64_t n, int64_t k) {
    int64_t s = 0, i = 0;
    while (i < n) {
        if (a[i] == k) { s = -s - 1; break; }
        s += a[i];
        i++;
    }
    return s * 7 + i;
}

NI int64_t FN(scan_then_sum)(const int64_t *a, int64_t n) {
    int64_t i = 0;
    while (i < n && a[i] != 0) i++;
    int64_t s = 0;
    for (int64_t j = i; j < n; j++) s += a[j] * (j - i + 1);
    return s * 100 + i;
}

NI int64_t FN(two_scans)(const char *s, const char *t) {
    const char *p = s, *q = t;
    do { p++; } while (*p != ',');
    do { q++; } while (*q != ';');
    return (p - s) * 100 + (q - t);
}

#ifndef CONTROL_FLOW_REFERENCE
int main(void) { return 0; }
#endif
"#;

/// The checks of each `CONTROL_FLOW_C` function: `CHECK(decompiled, original)`.
const CONTROL_FLOW_CHECKS: &[(&str, &str)] = &[
    (
        "sw_merge",
        r#"for (int64_t x = -2; x < 10; x++) for (int64_t y = -3; y < 4; y++) CHECK(sw_merge(x, y), ref_sw_merge(x, y));"#,
    ),
    (
        "find7",
        r#"int64_t a[] = {1, 2, 7, 4, 7, 9};
for (int64_t s = 0; s < 6; s++) for (int64_t n = -1; n <= 6 - s; n++) CHECK(find7((void *)(a + s), n), ref_find7(a + s, n));"#,
    ),
    (
        "cmp_tree",
        r#"for (int64_t x = -5; x < 50; x++) for (int64_t y = -2; y < 3; y++) CHECK(cmp_tree(x, y), ref_cmp_tree(x, y));"#,
    ),
    (
        "shared_tail",
        r#"for (int64_t a = 3; a < 9; a++) for (int64_t b = 0; b < 6; b++) for (int64_t c = -2; c < 3; c++) CHECK(shared_tail(a, b, c), ref_shared_tail(a, b, c));"#,
    ),
    (
        "sc_phi",
        r#"for (int64_t a = -8; a < 4; a++) for (int64_t b = -8; b < 4; b++) CHECK(sc_phi(a, b, 9), ref_sc_phi(a, b, 9));"#,
    ),
    (
        "sw_loop",
        r#"const char *t[] = {"", "(a)", "((a)b)", ")", "a(b)z(", "xyz", "(((a", "b(a)a", "z"};
for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) CHECK(sw_loop((void *)t[i]), ref_sw_loop(t[i]));"#,
    ),
    (
        "minmax",
        r#"int64_t a[] = {5, 3, 9, -2, 11, 4, 4, 20};
for (int64_t n = 1; n <= 8; n++) CHECK(minmax((void *)a, n), ref_minmax(a, n));"#,
    ),
    (
        "find_val",
        r#"int64_t a[] = {4, 9, 7, 1, 7, 3};
for (int64_t n = 0; n <= 6; n++) for (int64_t k = 0; k < 11; k++) CHECK(find_val((void *)a, n, k), ref_find_val(a, n, k));"#,
    ),
    (
        "two_exits",
        r#"int64_t a[] = {4, 9, 0, 1, -7, 3, 5, -1, 2};
for (int64_t s = 0; s < 9; s++) for (int64_t n = 0; n <= 9 - s; n++) CHECK(two_exits((void *)(a + s), n), ref_two_exits(a + s, n));"#,
    ),
    (
        "cont_mid",
        r#"int64_t a[] = {4, 9, 60, 1, 70, 3, 8, 52, 2, 0};
for (int64_t n = 0; n <= 10; n++) CHECK(cont_mid((void *)a, n), ref_cont_mid(a, n));"#,
    ),
    (
        "break_both",
        r#"int64_t a[] = {1, 2, 3, -1, 5, 6, 7, 8, 99, 10, 11, 12, 13, 14, 15, 16};
for (int64_t n = 0; n <= 4; n++) for (int64_t m = 0; m <= 4; m++) CHECK(break_both((void *)a, n, m), ref_break_both(a, n, m));"#,
    ),
    (
        "sw_fall",
        r#"for (int64_t x = -2; x < 10; x++) for (int64_t y = -3; y < 4; y++) CHECK(sw_fall(x, y), ref_sw_fall(x, y));"#,
    ),
    (
        "dw_cond",
        r#"for (int64_t a = -5; a < 20; a++) for (int64_t b = -3; b < 12; b++) CHECK(dw_cond(a, b), ref_dw_cond(a, b));"#,
    ),
    (
        "ret_dup",
        r#"for (int64_t a = 5; a < 16; a++) for (int64_t b = -3; b < 14; b++) CHECK(ret_dup(a, b), ref_ret_dup(a, b));"#,
    ),
    (
        "hexval",
        r#"const char *t[] = {"", "0", "ff", "1A2b", "dead beef", "g", "7fZ", "FFFFFF"};
for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) CHECK(hexval((void *)t[i]), ref_hexval(t[i]));"#,
    ),
    (
        "gcd",
        r#"for (int64_t a = -12; a < 30; a += 5) for (int64_t b = -9; b < 40; b += 3) CHECK(gcd(a, b), ref_gcd(a, b));"#,
    ),
    (
        "collatz_len",
        r#"for (int64_t n = -2; n < 60; n++) CHECK(collatz_len(n), ref_collatz_len(n));"#,
    ),
    (
        "bsearch_i",
        r#"int64_t a[] = {1, 3, 5, 7, 9, 11, 13};
for (int64_t n = 0; n <= 7; n++) for (int64_t k = 0; k < 15; k++) CHECK(bsearch_i((void *)a, n, k), ref_bsearch_i(a, n, k));"#,
    ),
    (
        "goto_into",
        r#"for (int64_t n = -2; n < 12; n++) for (int64_t k = 0; k < 4; k++) CHECK(goto_into(n, k), ref_goto_into(n, k));"#,
    ),
    (
        "trim_len",
        r#"const char *t[] = {"", " ", "a", "a ", " a\t ", "ab  c\t\t", "\t\t"};
for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) CHECK(trim_len((void *)t[i]), ref_trim_len(t[i]));"#,
    ),
    (
        "last_sum",
        r#"int64_t a[] = {4, -9, 7, 1, 7, 3};
for (int64_t n = 1; n <= 6; n++) CHECK(last_sum((void *)a, n), ref_last_sum(a, n));"#,
    ),
    (
        "find_or_sum",
        r#"int64_t a[] = {4, 9, 7, 1, 7, 3};
for (int64_t n = 0; n <= 6; n++) for (int64_t k = 0; k < 11; k++) CHECK(find_or_sum((void *)a, n, k), ref_find_or_sum(a, n, k));"#,
    ),
    (
        "scan_then_sum",
        r#"int64_t a[] = {4, 9, 0, 1, 7, 3, 0, 2};
for (int64_t s = 0; s < 8; s++) for (int64_t n = 0; n <= 8 - s; n++) CHECK(scan_then_sum((void *)(a + s), n), ref_scan_then_sum(a + s, n));"#,
    ),
    (
        "two_scans",
        r#"const char *u[] = {"a,;", "ab,", "abc,x;", "abcdef,"};
const char *w[] = {"x;", "xy;", "x,y;"};
for (unsigned i = 0; i < 4; i++) for (unsigned j = 0; j < 3; j++) CHECK(two_scans((void *)u[i], (void *)w[j]), ref_two_scans(u[i], w[j]));"#,
    ),
];

#[test]
fn test_decompile_control_flow_execute() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("control_flow.c");
    std::fs::write(&src, CONTROL_FLOW_C).unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    let x64_cc = find_x86_64_compiler();
    let mut configs: Vec<(String, &str, &str)> = Vec::new();
    for opt in ["-O1", "-O2"] {
        configs.push((format!("native{opt}"), "clang", opt));
        if let Some(cc) = &x64_cc {
            configs.push((format!("x64{opt}"), cc, opt));
        }
    }

    // Every build runs before the test fails, so one run shows all that fail.
    let mut failed = Vec::new();
    for (tag, cc, opt) in configs {
        let bin = dir.path().join(format!("control_flow_{tag}"));
        let st = Command::new(cc)
            .arg(opt)
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("compile control-flow fixture");
        assert!(st.success(), "{cc} {tag} failed");
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();

        let mut code = String::from(
            "#include <stdio.h>\n\
             #include <unistd.h>\n\
             static int bad;\n\
             #define CHECK(d, r) do { long long d_ = (long long)(d), r_ = (long long)(r); \\\n\
                 if (d_ != r_ && bad++ < 8) printf(\"%s: got %lld, want %lld\\n\", #d, d_, r_); } while (0)\n\
             #define FN(name) ref_##name\n\
             #define CONTROL_FLOW_REFERENCE\n",
        );
        code.push_str(CONTROL_FLOW_C);
        let mut main_body = String::from("alarm(10);\n");
        let mut checked = 0;
        for (name, checks) in CONTROL_FLOW_CHECKS {
            let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
            if print_c {
                eprintln!("=== {tag} {name} ===\n{}\n", dec.c_code);
            }
            // A warning marks what the C does not model (an unlifted instruction, say), a
            // cause this test does not cover.
            if !dec.warnings.is_empty() {
                continue;
            }
            code.push_str(&dec.c_code);
            code.push('\n');
            main_body.push_str(&format!("{{\n{checks}\n}}\n"));
            checked += 1;
        }
        assert!(
            checked + 3 >= CONTROL_FLOW_CHECKS.len(),
            "{tag}: {checked} of {} functions decompile without a warning",
            CONTROL_FLOW_CHECKS.len()
        );
        main_body.push_str("if (bad) return 1;\n");
        let run = std::panic::catch_unwind(|| {
            execute_decompiled_fn(
                dir.path(),
                &format!("control_flow_{tag}"),
                &code,
                &main_body,
            )
        });
        if run.is_err() {
            failed.push(tag);
        }
    }
    assert!(failed.is_empty(), "decompiled C is wrong for {failed:?}");
}

const SPLIT_CALLEE_C: &str = r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define NI __attribute__((noinline))

/* clamp_scaled laid out as GCC lays out a function with a cold path: the unlikely path is a
   separate function with its own unwind entry, and it jumps back into the middle of
   clamp_scaled. ccache's to_string calls such a function. */
__asm__(
    ".text\n"
    ".globl clamp_scaled\n"
    ".type clamp_scaled, @function\n"
    "clamp_scaled:\n"
    ".cfi_startproc\n"
    "    test %rdi, %rdi\n"
    "    js clamp_scaled_cold\n"
    ".Lclamp_scaled_rejoin:\n"
    "    imul %rsi, %rdi\n"
    "    mov $1000, %eax\n"
    "    cmp %rax, %rdi\n"
    "    cmovg %rax, %rdi\n"
    "    lea (%rdi,%rsi,1), %rax\n"
    "    ret\n"
    ".cfi_endproc\n"
    ".size clamp_scaled, .-clamp_scaled\n"
    ".type clamp_scaled_cold, @function\n"
    "clamp_scaled_cold:\n"
    ".cfi_startproc\n"
    "    neg %rdi\n"
    "    jmp .Lclamp_scaled_rejoin\n"
    ".cfi_endproc\n"
    ".size clamp_scaled_cold, .-clamp_scaled_cold\n");

int64_t clamp_scaled(int64_t v, int64_t k);

NI int64_t total_times_three(int64_t v, int64_t k) { return clamp_scaled(v, k) * 3 + 1; }

NI void die(const char *why) {
    fprintf(stderr, "%s\n", why);
    exit(2);
}

NI int64_t checked_ratio(int64_t a, int64_t b) {
    if (b == 0) die("division by zero");
    return a / b;
}

int main(int argc, char **argv) {
    (void)argv;
    return (int)(total_times_three(argc - 3, 5) + checked_ratio(10, argc));
}
"#;

/// A call is treated as one that does not return only when every path through the callee is
/// seen to end without returning. ccache's `to_string` calls a function whose recorded end is
/// too early (the index splits it where its cold part jumps back in), so the walk over the
/// callee met a branch out of its range and fell off its end, took both as "does not return",
/// and the caller was printed as stopping at the call with `abort()`.
#[test]
fn test_decompile_call_into_truncated_callee_returns() {
    let Some(cc) = find_x86_64_compiler() else {
        eprintln!("skipping: no x86_64 compiler");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("split_callee.c");
    std::fs::write(&src, SPLIT_CALLEE_C).unwrap();
    let bin = dir.path().join("split_callee");
    let st = Command::new(&cc)
        .args(["-O2", "-fno-pie", "-no-pie"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("compile split callee fixture");
    assert!(st.success(), "{cc} failed");
    let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    // The case under test: the index ends clamp_scaled where the cold part jumps back in.
    let clamp = *idx.function_by_id(find_func(&idx, "clamp_scaled")).unwrap();
    assert!(
        clamp.end_va - clamp.start_va < 8,
        "the fixture should leave clamp_scaled cut short in the index: {clamp:?}"
    );

    let dec = decompile_function(&idx, find_func(&idx, "total_times_three")).unwrap();
    if print_c {
        eprintln!("=== total_times_three ===\n{}\n", dec.c_code);
    }
    assert!(
        dec.c_code.contains("clamp_scaled(") && !dec.c_code.contains("abort()"),
        "the call to clamp_scaled returns, so it must not end the function:\n{}",
        dec.c_code
    );

    // A callee that does not return is still recognized: die calls exit on every path.
    let dec = decompile_function(&idx, find_func(&idx, "checked_ratio")).unwrap();
    if print_c {
        eprintln!("=== checked_ratio ===\n{}\n", dec.c_code);
    }
    assert!(
        dec.c_code.contains("die(") && dec.c_code.contains("abort()"),
        "die does not return:\n{}",
        dec.c_code
    );
}

const EXTENSIONS_C: &str = r#"
#include <stdint.h>
#define NI __attribute__((noinline))

NI long byte_diff(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}
NI int byte_class(const unsigned char *table, const char *s) { return table[(unsigned char)*s] * 3; }
NI long half_mix(const unsigned short *u, const short *s) { return (long)*u * 3 + *s; }
NI long signed_byte(const unsigned char *p) { return (signed char)*p * 5; }
NI int field_b(uint32_t x) { return (int32_t)(x << 20) >> 25; }
NI long scaled(int i) { return (long)i << 4; }
NI long count_if(const long *a, long n, long lo, long hi) {
    long c = 0;
    for (long i = 0; i < n; i++)
        if (a[i] >= lo && a[i] <= hi) c++;
        else if (a[i] < lo && c > 0) c--;
    return c;
}

int main(int argc, char **argv) {
    (void)argv;
    unsigned char t[256] = {0};
    long xs[2] = {argc, 2};
    unsigned short u = argc;
    short s = -argc;
    return (int)(byte_diff("a", "b") + byte_class(t, "ab") + half_mix(&u, &s) + signed_byte(t) +
                 field_b(argc) + scaled(argc) + count_if(xs, 2, 0, 1));
}
"#;

/// A value is zero- or sign-extended as the binary extends it, whatever the type the decompiler
/// gives it: a byte the binary zero-extends but types `int8_t` (`movzbl`, arm64 `ldrb`) is not
/// sign-extended, when it is compared, subtracted, or used as an index, and a halfword likewise.
/// arm64 `sbfx` and `sbfiz` sign-extend the field they take. The decompiled functions are compiled
/// and run against bytes and fields with the top bit set.
#[test]
fn test_decompile_zero_and_sign_extension_execute() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("extensions.c");
    std::fs::write(&src, EXTENSIONS_C).unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    let mut configs: Vec<(&str, String, &str)> = vec![
        ("native_o1", "clang".to_string(), "-O1"),
        ("native_o2", "clang".to_string(), "-O2"),
    ];
    if let Some(cc) = find_x86_64_compiler() {
        configs.push(("x64_o1", cc.clone(), "-O1"));
        configs.push(("x64_o2", cc, "-O2"));
    }

    for (tag, cc, opt) in configs {
        let bin = dir.path().join(format!("extensions_{tag}"));
        let st = Command::new(&cc)
            .arg(opt)
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("compile extension fixture");
        assert!(st.success(), "{cc} {tag} failed");
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
        // `scaled` and `count_if` cover arm64 `sbfiz` and `sbfx`. On x86-64 they compute in 64
        // bits what the decompiler types as 32 bits, and `count_if` gets an extra argument,
        // which this test does not cover.
        let arm64 = idx.arch == BinaryArch::Arm64;
        let mut funcs = vec![
            "byte_diff",
            "byte_class",
            "half_mix",
            "signed_byte",
            "field_b",
        ];
        if arm64 {
            funcs.extend(["scaled", "count_if"]);
        }

        let mut code = String::new();
        for name in funcs {
            let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
            if print_c {
                eprintln!("=== {tag} {name} ===\n{}\n", dec.c_code);
            }
            assert!(dec.warnings.is_empty(), "{tag} {name}: {:?}", dec.warnings);
            code.push_str(&dec.c_code);
            code.push('\n');
        }

        let mut main_body = "assert(byte_diff(\"abc\", \"abd\") == -1);\n\
             assert(byte_diff(\"a\\xe9\", \"a\\x41\") == 0xe9 - 0x41);\n\
             assert(byte_diff(\"\\x80\", \"\") == 0x80);\n\
             assert(byte_diff(\"\", \"\\xff\") == -0xff);\n\
             unsigned char t[256];\n\
             for (int i = 0; i < 256; i++) t[i] = (unsigned char)(i * 7 + 1);\n\
             assert(byte_class((void *)t, (void *)\"\\xc3\") == t[0xc3] * 3);\n\
             assert(byte_class((void *)t, (void *)\"\\x10\") == t[0x10] * 3);\n\
             unsigned short u = 0xfff0;\n\
             short s = -2;\n\
             assert(half_mix((void *)&u, (void *)&s) == 0xfff0L * 3 - 2);\n\
             unsigned char p[1] = {0x9c};\n\
             assert(signed_byte((void *)p) == -100 * 5);\n\
             assert(field_b(0xfe0u) == -1);\n\
             assert(field_b(0x800u) == -64);\n\
             assert(field_b(0x7e0u) == 63);\n"
            .to_string();
        if arm64 {
            main_body.push_str(
                "assert(scaled(-3) == -48);\n\
                 assert(scaled(0x7fffffff) == 0x7fffffffL << 4);\n\
                 long xs[] = {1, 2, -1, 3, -1, -1, -1, 4};\n\
                 assert(count_if((void *)xs, 8, 0, 5) == 1);\n\
                 long ys[] = {1, 2, 3, -1};\n\
                 assert(count_if((void *)ys, 4, 0, 5) == 2);\n",
            );
        }
        execute_decompiled_fn(dir.path(), &format!("extensions_{tag}"), &code, &main_body);
    }
}

/// A reproducer in `tests/fixtures/macho-sweep/` (see its README).
fn macho_sweep_fixture(rel: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/macho-sweep")
        .join(rel)
}

/// Builds a reproducer with the host clang, as the fixtures README does.
fn build_macho_fixture(dir: &std::path::Path, out: &str, args: &[&str]) -> std::path::PathBuf {
    let bin = dir.join(out);
    let st = Command::new("clang")
        .args(args)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("run clang");
    assert!(st.success(), "clang {args:?} failed");
    bin
}

/// arm64 pre-indexed loads and stores (`ldr x1, [x0, #16]!`) access the base plus the offset,
/// which is the address the writeback leaves in the base, not the base plus twice the offset
/// (#54). The hand-written functions of `preindex/preindex.s` are decompiled, compiled and run;
/// `keep_next` is the same access in compiled C.
#[test]
fn test_decompile_arm64_preindexed_access_execute() {
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        eprintln!("skipping: the pre-index reproducers are arm64 Mach-O code");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();
    let asm = macho_sweep_fixture("preindex/preindex.s");
    let src = macho_sweep_fixture("preindex/preindex.c");
    let bin_s = build_macho_fixture(dir.path(), "preindex_s", &["-O2", asm.to_str().unwrap()]);
    let bin_c = build_macho_fixture(
        dir.path(),
        "preindex_c",
        &[
            "-O2",
            "-Wl,-undefined,dynamic_lookup",
            src.to_str().unwrap(),
        ],
    );

    let idx = BinaryIndex::open(&bin_s, &LoadOptions::default()).unwrap();
    let mut code = String::new();
    for name in ["ldr_pre", "str_pre", "ldr_post"] {
        let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
        if print_c {
            eprintln!("=== {name} ===\n{}\n", dec.c_code);
        }
        assert!(dec.warnings.is_empty(), "{name}: {:?}", dec.warnings);
        code.push_str(&dec.c_code);
        code.push('\n');
    }
    let main_body = "int64_t a[4] = {10, 20, 30, 40};\n\
         assert(ldr_pre((void *)a) == 30);\n\
         assert(ldr_post((void *)a) == 10);\n\
         str_pre((void *)a, 99);\n\
         assert(a[0] == 10 && a[1] == 99 && a[2] == 30);\n";
    execute_decompiled_fn(dir.path(), "preindex", &code, main_body);

    // `ldp x1, x2, [x0, #16]!` reads offsets 16 and 24. Its struct is checked by name, not run:
    // the struct members are printed without the padding before them (#67).
    let dec = decompile_function(&idx, find_func(&idx, "ldp_pre")).unwrap();
    if print_c {
        eprintln!("=== ldp_pre ===\n{}\n", dec.c_code);
    }
    assert!(
        dec.c_code.contains("field_16")
            && dec.c_code.contains("field_24")
            && !dec.c_code.contains("field_32"),
        "ldp_pre reads offsets 16 and 24:\n{}",
        dec.c_code
    );

    let idx = BinaryIndex::open(&bin_c, &LoadOptions::default()).unwrap();
    let dec = decompile_function(&idx, find_func(&idx, "keep_next")).unwrap();
    if print_c {
        eprintln!("=== keep_next ===\n{}\n", dec.c_code);
    }
    assert!(
        dec.c_code.contains("arg0[2]") && !dec.c_code.contains("arg0[4]"),
        "keep_next loads p[2] with `ldr x8, [x19, #16]!`:\n{}",
        dec.c_code
    );
}

/// An x86_64 Mach-O linked for macOS 12 or earlier binds its GOT with `LC_DYLD_INFO_ONLY` opcodes,
/// not chained fixups. A call and a tail call through the GOT call the import bound there (#62),
/// whether the GOT is in `__DATA` (macOS 10.13) or in `__DATA_CONST` (macOS 12).
#[test]
fn test_decompile_x86_64_macho_got_calls_through_bind_opcodes() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: the reproducer is linked against the macOS SDK");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let asm = macho_sweep_fixture("dyld-info/got_calls.s");
    for min_os in ["10.13", "12.0"] {
        let bin = build_macho_fixture(
            dir.path(),
            &format!("got_calls_{min_os}"),
            &[
                "-arch",
                "x86_64",
                &format!("-mmacosx-version-min={min_os}"),
                asm.to_str().unwrap(),
            ],
        );
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
        assert_eq!(
            idx.metrics.chained_bind_count, 0,
            "macOS {min_os}: the reproducer must be bound with opcodes, not chained fixups"
        );
        let mut got_names: Vec<&str> = idx.imports_by_got_va.values().map(String::as_str).collect();
        got_names.sort_unstable();
        assert_eq!(got_names, ["_free", "_strlen"], "macOS {min_os}");

        let dec = decompile_function(&idx, find_func(&idx, "strlen_plus_one")).unwrap();
        assert!(
            dec.c_code.contains("strlen(arg0)") && !dec.c_code.contains("sub_"),
            "macOS {min_os}: strlen_plus_one calls strlen through the GOT:\n{}",
            dec.c_code
        );
        let dec = decompile_function(&idx, find_func(&idx, "tail_free")).unwrap();
        assert!(
            dec.c_code.contains("free(arg0)") && dec.warnings.is_empty(),
            "macOS {min_os}: tail_free tail-calls free through the GOT:\n{}\n{:?}",
            dec.c_code,
            dec.warnings
        );
    }
}

/// A call does not preserve the caller-saved registers (#55). A read of one after the call is
/// the callee's value, printed as a named unknown with a warning: a second return value in `x1`
/// or `rdx`, or Swift's error register `x21` when the caller zeroed it for the call. The value
/// from before the call is neither tested in its place nor passed as an extra argument of the
/// next call. A stack probe preserves every register, the arguments included.
#[test]
fn test_decompile_macho_call_clobbers_caller_saved_registers() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: the reproducers are linked against the macOS SDK");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();
    let second_return = macho_sweep_fixture("call-clobber/second_return.c");
    let stack_probe = macho_sweep_fixture("call-clobber/stack_probe.c");
    for (arch, reg) in [("arm64", "x1"), ("x86_64", "rdx")] {
        let build = |out: &str, src: &std::path::Path| {
            let bin = build_macho_fixture(
                dir.path(),
                &format!("{out}_{arch}"),
                &[
                    "-O2",
                    "-arch",
                    arch,
                    "-Wl,-undefined,dynamic_lookup",
                    src.to_str().unwrap(),
                ],
            );
            BinaryIndex::open(&bin, &LoadOptions::default()).unwrap()
        };

        let idx = build("second_return", &second_return);
        let dec = decompile_function(&idx, find_func(&idx, "get_or_trap")).unwrap();
        if print_c {
            eprintln!("=== get_or_trap {arch} ===\n{}\n", dec.c_code);
        }
        assert!(
            dec.c_code.contains("lookup(arg0);")
                && dec.c_code.contains(&format!("if ({reg}_after_"))
                && dec.warnings.iter().any(|w| w.contains(&format!(
                    "does not preserve {reg}, which can hold a second return value"
                ))),
            "{arch}: get_or_trap tests {reg} after the call to lookup:\n{}\n{:?}",
            dec.c_code,
            dec.warnings
        );
        let dec = decompile_function(&idx, find_func(&idx, "get_or_default")).unwrap();
        if print_c {
            eprintln!("=== get_or_default {arch} ===\n{}\n", dec.c_code);
        }
        assert!(
            !dec.c_code.contains("return -1;") && !dec.warnings.is_empty(),
            "{arch}: get_or_default does not always return -1:\n{}\n{:?}",
            dec.c_code,
            dec.warnings
        );

        let idx = build("stack_probe", &stack_probe);
        let dec = decompile_function(&idx, find_func(&idx, "big_frame")).unwrap();
        if print_c {
            eprintln!("=== big_frame {arch} ===\n{}\n", dec.c_code);
        }
        assert!(
            dec.c_code.contains(", arg0, arg1, arg2)") && dec.warnings.is_empty(),
            "{arch}: big_frame passes its arguments on after the stack probe:\n{}\n{:?}",
            dec.c_code,
            dec.warnings
        );
    }

    // Swift's error register: `mov x21, #0` before the call, `cmp x21, #0` after it. The x86_64
    // build tests r12 with `neg` and `sbb`, which is not lifted, so only arm64 is checked.
    let src = macho_sweep_fixture("call-clobber/swift_error.c");
    let bin = build_macho_fixture(
        dir.path(),
        "swift_error_arm64",
        &[
            "-O2",
            "-arch",
            "arm64",
            "-Wl,-undefined,dynamic_lookup",
            src.to_str().unwrap(),
        ],
    );
    let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
    let dec = decompile_function(&idx, find_func(&idx, "parse_or_minus_one")).unwrap();
    if print_c {
        eprintln!("=== parse_or_minus_one ===\n{}\n", dec.c_code);
    }
    assert!(
        dec.c_code.contains("x21_after_")
            && dec.c_code.contains("-1")
            && dec
                .warnings
                .iter()
                .any(|w| w.contains("can set x21, Swift's error register")),
        "parse_or_minus_one keeps the error path:\n{}\n{:?}",
        dec.c_code,
        dec.warnings
    );
}

/// A value that the caller moves into an argument register of a call of unknown signature from
/// another register is an argument of that call (#75): both calls of `use(p.hi)` get `x1` (`rdx`)
/// after `make`, and on x86_64, which moves both halves of `p` into `rdi` and `rsi`, both calls of
/// `consume(p)` get them. Both calls of `use(self)` get Swift's `self`, the entry value of `x20`
/// (`r13`). A value left in its own argument register is not taken for an argument, so arm64's
/// `consume(p)`, which leaves the second half in `x1`, still loses it.
#[test]
fn test_decompile_moved_values_are_call_arguments() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: the reproducer is Mach-O built with the host clang");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();
    let src = macho_sweep_fixture("call-clobber/forward.c");
    for (arch, reg, self_reg) in [("arm64", "x1", 20), ("x86_64", "rdx", 13)] {
        let bin = build_macho_fixture(
            dir.path(),
            &format!("forward_{arch}"),
            &[
                "-O2",
                "-arch",
                arch,
                "-Wl,-undefined,dynamic_lookup",
                src.to_str().unwrap(),
            ],
        );
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
        let mut cases = vec![
            ("pass_second", format!("use({reg}_after_")),
            ("pass_self", format!("use(saved_r{self_reg})")),
        ];
        if arch == "x86_64" {
            cases.push(("pass_both", format!("consume(v0, {reg}_after_")));
        }
        for (name, call) in cases {
            let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
            if print_c {
                eprintln!("=== {name} {arch} ===\n{}\n", dec.c_code);
            }
            assert_eq!(
                dec.c_code.matches(call.as_str()).count(),
                2,
                "{arch}: {name} passes the value it moved on to both calls:\n{}",
                dec.c_code
            );
        }
    }
}

/// arm64 Mach-O chained fixups are applied (#56). A load of a rebased pointer is the pointer's
/// target, a load of a read-only slot bound to an import is the import (bound by chained fixups
/// or by opcodes), an `__objc_stubs` entry calls `objc_msgSend` through its bound slot, and a
/// constant string's address is not named after the class bound inside it.
#[test]
fn test_decompile_arm64_macho_chained_fixups_applied() {
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        eprintln!("skipping: the chained-fixup reproducers are arm64 Mach-O code");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();
    let rebase_src = macho_sweep_fixture("chained-fixups/rebase.c");
    let table_src = macho_sweep_fixture("chained-fixups/rebase_table.c");
    let bin = build_macho_fixture(
        dir.path(),
        "rebase",
        &[
            "-O2",
            "-arch",
            "arm64",
            rebase_src.to_str().unwrap(),
            table_src.to_str().unwrap(),
        ],
    );
    let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
    assert!(
        idx.metrics.chained_rebase_count >= 2,
        "the reproducer must be linked with chained fixups"
    );
    let mut code = String::from("static int answer(void) { return 42; }\n");
    for name in ["get_greeting", "call_answer"] {
        let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
        if print_c {
            eprintln!("=== {name} ===\n{}\n", dec.c_code);
        }
        assert!(dec.warnings.is_empty(), "{name}: {:?}", dec.warnings);
        code.push_str(&dec.c_code);
        code.push('\n');
    }
    assert!(
        code.contains("return \"hello\";"),
        "get_greeting returns the string its rebased pointer points to:\n{code}"
    );
    execute_decompiled_fn(
        dir.path(),
        "chained_rebase",
        &code,
        "assert(get_greeting()[0] == 'h');\nassert(call_answer() == 42);\n",
    );

    // Linked as is, the slots are bound with chained fixups; with `-undefined dynamic_lookup`, ld
    // binds them with `LC_DYLD_INFO_ONLY` opcodes, whose file bytes are zero.
    let objc_src = macho_sweep_fixture("chained-fixups/import_data.m");
    for (tag, extra) in [
        ("chained", None),
        ("opcodes", Some("-Wl,-undefined,dynamic_lookup")),
    ] {
        let mut args = vec![
            "-O2",
            "-arch",
            "arm64",
            "-fobjc-arc",
            "-framework",
            "Foundation",
            objc_src.to_str().unwrap(),
        ];
        args.extend(extra);
        let bin = build_macho_fixture(dir.path(), &format!("import_data_{tag}"), &args);
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
        assert_eq!(
            idx.metrics.chained_bind_count > 0,
            tag == "chained",
            "{tag}: the reproducer is bound with the wrong kind of fixups"
        );
        let dec = |name: &str| {
            let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
            if print_c {
                eprintln!("=== {tag} {name} ===\n{}\n", dec.c_code);
            }
            dec
        };
        let make_array = dec("make_array");
        assert!(
            make_array.c_code.contains("objc_opt_new(")
                && make_array.c_code.contains("OBJC_CLASS_$_NSMutableArray")
                && !make_array.c_code.contains("objc_opt_new(0)")
                && !make_array.c_code.contains("-92"),
            "{tag}: make_array passes the class bound in its GOT slot, not the slot's file bytes:\n{}",
            make_array.c_code
        );
        let greeting = dec("greeting");
        assert!(
            !greeting.c_code.contains("CFConstantStringClassReference"),
            "{tag}: greeting returns the string's address, not the class bound inside it:\n{}",
            greeting.c_code
        );
        let stub = dec("objc_msgSend$count");
        assert!(
            stub.c_code.contains("objc_msgSend(")
                && stub.c_code.contains("\"count\"")
                && stub.warnings.is_empty(),
            "{tag}: the __objc_stubs entry sends `count` through objc_msgSend:\n{}\n{:?}",
            stub.c_code,
            stub.warnings
        );
    }
}

/// arm64 saves the callee-saved `d8` to `d15` as the low 64 bits of `v8` to `v15`. The prologue's
/// `stp d9, d8, [sp, #0x10]` is a save like that of `x29` and `x30` next to it: it is not printed,
/// and it ends the local struct below it, whose address escapes to `take` (#64).
#[test]
fn test_decompile_arm64_fp_callee_saves_are_not_locals() {
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        eprintln!("skipping: the reproducer is arm64 Mach-O code");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let src = macho_sweep_fixture("fp-saves/fp_saves.c");
    let bin = build_macho_fixture(
        dir.path(),
        "fp_saves",
        &[
            "-O2",
            "-arch",
            "arm64",
            "-Wl,-undefined,dynamic_lookup",
            src.to_str().unwrap(),
        ],
    );
    let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
    let dec = decompile_function(&idx, find_func(&idx, "fp_and_buf")).unwrap();
    if std::env::var("BINSTUDIO_PRINT_DEC").is_ok() {
        eprintln!("=== fp_and_buf ===\n{}\n", dec.c_code);
    }
    assert!(
        !dec.c_code.contains("saved_r"),
        "fp_and_buf stores the saves of d8 and d9 as locals:\n{}",
        dec.c_code
    );
    assert!(
        dec.c_code.contains("buf_0[4]"),
        "fp_and_buf's struct pair is 16 bytes:\n{}",
        dec.c_code
    );
}

/// An import printed by name as a value is its address, and the C must declare the name (#58):
/// as an array of bytes, whose name is its address, or as a function where the same function
/// also calls it. A class read from a writable `__objc_classrefs` slot is the class. Each output
/// is checked with the flags of the sweep, which accept calls without a prototype and integer
/// conversions but not undeclared names.
#[test]
fn test_decompile_imported_names_used_as_values_are_declared() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: the reproducers are linked against the macOS SDK");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();
    let values_src = macho_sweep_fixture("import-names/import_values.c");
    let class_src = macho_sweep_fixture("import-names/class_ref.m");
    let mut cases = vec![(
        build_macho_fixture(
            dir.path(),
            "import_values",
            &["-O2", "-arch", "arm64", values_src.to_str().unwrap()],
        ),
        vec![
            ("release_with", "int free();"),
            ("err_stream", "extern uint8_t __stderrp[];"),
        ],
    )];
    for arch in ["arm64", "x86_64"] {
        let bin = build_macho_fixture(
            dir.path(),
            &format!("class_ref_{arch}"),
            &[
                "-O2",
                "-arch",
                arch,
                "-mmacosx-version-min=11.0",
                "-fobjc-arc",
                "-fno-objc-msgsend-selector-stubs",
                "-framework",
                "Foundation",
                class_src.to_str().unwrap(),
            ],
        );
        cases.push((
            bin,
            vec![("make_list", "extern uint8_t OBJC_CLASS_$_NSMutableArray[];")],
        ));
    }

    for (bin, funcs) in cases {
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
        for (name, decl) in funcs {
            let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
            if print_c {
                eprintln!("=== {} {name} ===\n{}\n", bin.display(), dec.c_code);
            }
            assert!(
                dec.c_code.contains(decl) && !dec.c_code.contains("*(const uint64_t *)OBJC"),
                "{name} declares `{decl}` and uses it by value:\n{}",
                dec.c_code
            );
            let path = dir.path().join(format!("{name}.c"));
            std::fs::write(&path, format!("#include <stdint.h>\n{}\n", dec.c_code)).unwrap();
            let out = Command::new("clang")
                .args([
                    "-x",
                    "c",
                    "-std=gnu11",
                    "-fsyntax-only",
                    "-Wno-implicit-function-declaration",
                    "-Wno-int-conversion",
                ])
                .arg(&path)
                .output()
                .expect("run clang -fsyntax-only");
            assert!(
                out.status.success(),
                "{name} does not compile:\n{}\n{}",
                String::from_utf8_lossy(&out.stderr),
                dec.c_code
            );
        }
    }
}

/// Swift passes `self` and the async context in registers the platform ABI preserves (`x20` and
/// `x22` on arm64, `r13` and `r14` on x86_64). A read of one before any write is its value on
/// entry, which the C declares with a warning, and a store of `self` into the struct a method
/// passes to its superclass is kept (#57). Each output is checked with the flags of the sweep.
#[test]
fn test_decompile_swift_parameter_registers_are_declared_and_stored() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: the reproducers are Mach-O built with the host clang");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();
    let regs_src = macho_sweep_fixture("swift-registers/swift_registers.c");
    let store_src = macho_sweep_fixture("swift-registers/self_store.c");
    for (arch, self_reg, async_reg) in [("arm64", 20, 22), ("x86_64", 13, 14)] {
        let build = |out: &str, src: &std::path::Path| {
            build_macho_fixture(
                dir.path(),
                &format!("{out}_{arch}"),
                &[
                    "-O2",
                    "-arch",
                    arch,
                    "-Wl,-undefined,dynamic_lookup",
                    src.to_str().unwrap(),
                ],
            )
        };
        let regs = build("swift_registers", &regs_src);
        let store = build("self_store", &store_src);
        let self_saved = format!("saved_r{self_reg}");
        let cases = [
            (&regs, "ctx_field", self_saved.clone(), "+ 16)"),
            (&regs, "ctx_pass", self_saved.clone(), "+ 16)"),
            (&regs, "async_step", format!("saved_r{async_reg}"), "+ 40)"),
            (&store, "call_super", self_saved.clone(), "buf_0 = "),
        ];
        for (bin, name, saved, used) in cases {
            let idx = BinaryIndex::open(bin, &LoadOptions::default()).unwrap();
            let dec = decompile_function(&idx, find_func(&idx, name)).unwrap();
            if print_c {
                eprintln!("=== {arch} {name} ===\n{}\n", dec.c_code);
            }
            assert!(
                dec.c_code.contains(&format!(" {saved}; /* WARNING: "))
                    && dec
                        .warnings
                        .iter()
                        .any(|w| w.contains(&format!("{saved} is its value on entry"))),
                "{arch} {name} declares {saved} with a warning:\n{}",
                dec.c_code
            );
            assert!(
                dec.c_code
                    .lines()
                    .any(|l| l.contains(used) && l.contains(saved.as_str())),
                "{arch} {name} uses {saved} where it reads or stores the register:\n{}",
                dec.c_code
            );
            let path = dir.path().join(format!("{name}_{arch}.c"));
            std::fs::write(&path, format!("#include <stdint.h>\n{}\n", dec.c_code)).unwrap();
            let out = Command::new("clang")
                .args([
                    "-x",
                    "c",
                    "-std=gnu11",
                    "-fsyntax-only",
                    "-Wno-implicit-function-declaration",
                    "-Wno-int-conversion",
                ])
                .arg(&path)
                .output()
                .expect("run clang -fsyntax-only");
            assert!(
                out.status.success(),
                "{arch} {name} does not compile:\n{}\n{}",
                String::from_utf8_lossy(&out.stderr),
                dec.c_code
            );
        }
    }
}

/// The reproducer of #76: `lib_<n>.c` defines `n` functions, and `calls_<n>.c` has `n / 10`
/// functions `get<i>`, each calling ten of them, so the program has `n` imports.
fn write_import_calls_sources(
    dir: &std::path::Path,
    n: usize,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let lib: String = (0..n)
        .map(|i| format!("long f{i}(long x) {{ return x + {i}; }}\n"))
        .collect();
    let mut calls: String = (0..n).map(|i| format!("long f{i}(long x);\n")).collect();
    for g in 0..n / 10 {
        let body: String = (0..10)
            .map(|k| format!(" x = f{}(x);", g * 10 + k))
            .collect();
        calls.push_str(&format!("long get{g}(long x) {{{body} return x; }}\n"));
    }
    calls.push_str("int main(void) { return 0; }\n");
    let lib_c = dir.join(format!("lib_{n}.c"));
    let calls_c = dir.join(format!("calls_{n}.c"));
    std::fs::write(&lib_c, lib).unwrap();
    std::fs::write(&calls_c, calls).unwrap();
    (lib_c, calls_c)
}

/// The other reproducer of #76: `imports_<n>.c` has `n` imported data symbols, read ten at a time
/// by `n / 10` functions `get<i>`.
fn write_import_data_source(dir: &std::path::Path, n: usize) -> std::path::PathBuf {
    let mut src: String = (0..n).map(|i| format!("extern long d{i};\n")).collect();
    for g in 0..n / 10 {
        let terms: Vec<String> = (0..10).map(|k| format!("d{}", g * 10 + k)).collect();
        src.push_str(&format!(
            "long get{g}(void) {{ return {}; }}\n",
            terms.join(" + ")
        ));
    }
    src.push_str("int main(void) { return 0; }\n");
    let path = dir.join(format!("imports_{n}.c"));
    std::fs::write(&path, src).unwrap();
    path
}

/// The least time, over three rounds, to decompile `get0` to `get49` of `bin`. The first round
/// also pays for whatever the index computes once.
fn time_decompiling_get_functions(bin: &std::path::Path) -> std::time::Duration {
    let idx = BinaryIndex::open(bin, &LoadOptions::default()).unwrap();
    let ids: Vec<u32> = (0..50)
        .map(|g| find_func(&idx, &format!("get{g}")))
        .collect();
    (0..3)
        .map(|_| {
            let t0 = std::time::Instant::now();
            for &id in &ids {
                decompile_function(&idx, id).unwrap();
            }
            t0.elapsed()
        })
        .min()
        .unwrap()
}

/// Builds a reproducer of #76 with `n` imports: the library calls with the host clang (ELF on
/// Linux, Mach-O with chained fixups on macOS), or the data imports as an x86_64 Mach-O whose GOT
/// is bound with `LC_DYLD_INFO_ONLY` opcodes.
fn build_import_count_reproducer(
    dir: &std::path::Path,
    data_imports: bool,
    n: usize,
) -> std::path::PathBuf {
    if data_imports {
        let src = write_import_data_source(dir, n);
        return build_macho_fixture(
            dir,
            &format!("imports_{n}"),
            &[
                "-O1",
                "-arch",
                "x86_64",
                "-mmacosx-version-min=10.15",
                "-Wl,-undefined,dynamic_lookup",
                src.to_str().unwrap(),
            ],
        );
    }
    let (lib_c, calls_c) = write_import_calls_sources(dir, n);
    let (lib_file, lib_args) = if cfg!(target_os = "macos") {
        (format!("libimp_{n}.dylib"), vec!["-dynamiclib"])
    } else {
        (format!("libimp_{n}.so"), vec!["-shared", "-fPIC"])
    };
    let mut args = vec!["-O1"];
    args.extend(lib_args);
    args.push(lib_c.to_str().unwrap());
    build_macho_fixture(dir, &lib_file, &args);
    let search = format!("-L{}", dir.display());
    let link = format!("-limp_{n}");
    build_macho_fixture(
        dir,
        &format!("calls_{n}"),
        &["-O1", calls_c.to_str().unwrap(), &search, &link],
    )
}

/// Decompiling a function takes no longer in a binary with more imports (#76). The set of
/// imports that do not return is computed once per binary; computed for every function, it
/// scanned every import stub and GOT slot twice per function, so the same 50 functions took 6
/// to 12 times as long with 8,000 imports as with 500.
#[test]
fn test_decompile_time_does_not_grow_with_import_count() {
    let macos = cfg!(target_os = "macos");
    if !macos && !cfg!(target_os = "linux") {
        eprintln!("skipping: the reproducers are built with clang for ELF or Mach-O");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let variants: &[(&str, bool)] = if macos {
        &[("calls to a library", false), ("x86_64 data imports", true)]
    } else {
        &[("calls to a library", false)]
    };
    for &(variant, data_imports) in variants {
        let time = |n| {
            time_decompiling_get_functions(&build_import_count_reproducer(
                dir.path(),
                data_imports,
                n,
            ))
        };
        let (small, large) = (time(500), time(8000));
        assert!(
            large < small * 3,
            "{variant}: the same 50 functions took {large:?} to decompile with 8,000 imports \
             and {small:?} with 500"
        );
    }
}

/// Calls to arm64 Objective-C selector stubs (`objc_msgSend$<selector>` in `__objc_stubs`, or
/// their stripped `sub_<va>` form) resolve to `objc_msgSend(receiver, "selector", ...)` (#81):
/// receiver and arguments stay intact, tail calls return the result instead of `void`, plain calls
/// whose result is used print once, and 1-character selector names stay strings.
#[test]
fn test_decompile_arm64_objc_selector_stub_calls() {
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        eprintln!("skipping: the reproducer is arm64 Mach-O Objective-C code");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();
    let src = macho_sweep_fixture("objc-stubs/objc_stub_call.m");

    let check_clang = |tag: &str, name: &str, c_code: &str| {
        let path = dir.path().join(format!("{tag}_{name}.c"));
        std::fs::write(&path, format!("#include <stdint.h>\n{c_code}\n")).unwrap();
        let out = Command::new("clang")
            .args([
                "-x",
                "c",
                "-std=gnu11",
                "-fsyntax-only",
                "-Wno-implicit-function-declaration",
                "-Wno-int-conversion",
            ])
            .arg(&path)
            .output()
            .expect("run clang -fsyntax-only");
        assert!(
            out.status.success(),
            "{tag} {name} does not compile:\n{}\n{c_code}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    for (tag, extra) in [
        ("chained", None),
        ("opcodes", Some("-Wl,-undefined,dynamic_lookup")),
    ] {
        let mut args = vec![
            "-O2",
            "-arch",
            "arm64",
            "-fobjc-arc",
            "-framework",
            "Foundation",
            src.to_str().unwrap(),
        ];
        args.extend(extra);
        let bin = build_macho_fixture(dir.path(), &format!("objc_stub_{tag}"), &args);
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();

        let stripped_bin = dir.path().join(format!("objc_stub_{tag}_stripped"));
        std::fs::copy(&bin, &stripped_bin).unwrap();
        let st = Command::new("strip")
            .arg(&stripped_bin)
            .status()
            .expect("run strip");
        assert!(st.success(), "strip failed on {}", stripped_bin.display());
        let stripped_idx = BinaryIndex::open(&stripped_bin, &LoadOptions::default()).unwrap();

        for name in [
            "count_plus_one",
            "make_list",
            "object_at",
            "set_kv",
            "call_one_char",
        ] {
            let fid = find_func(&idx, name);
            let va = idx.function_by_id(fid).unwrap().start_va;
            let stripped_fid = stripped_idx.function_by_va(va).unwrap().0;

            for (kind, dec) in [
                (tag, decompile_function(&idx, fid).unwrap()),
                (
                    &format!("{tag}_stripped"),
                    decompile_function(&stripped_idx, stripped_fid).unwrap(),
                ),
            ] {
                if print_c {
                    eprintln!("=== {kind} {name} ===\n{}\n", dec.c_code);
                }
                assert!(
                    !dec.c_code.contains("objc_msgSend$"),
                    "{kind} {name} must resolve selector stub:\n{}",
                    dec.c_code
                );
                match name {
                    "count_plus_one" => {
                        assert_eq!(
                            dec.c_code.matches("objc_msgSend(").count(),
                            1,
                            "{kind} count_plus_one should call objc_msgSend once:\n{}",
                            dec.c_code
                        );
                        assert!(
                            dec.signature.contains("(void * arg0)")
                                || dec.signature.contains("(int64_t arg0)")
                                || dec.signature.contains("(int32_t arg0)"),
                            "{kind} count_plus_one keeps receiver param:\n{}",
                            dec.c_code
                        );
                        assert!(
                            dec.c_code.contains("objc_msgSend(arg0, \"count\")"),
                            "{kind} count_plus_one passes receiver and selector:\n{}",
                            dec.c_code
                        );
                        assert!(
                            dec.warnings.is_empty(),
                            "{kind} warnings: {:?}",
                            dec.warnings
                        );
                    }
                    "make_list" => {
                        assert!(
                            dec.c_code
                                .contains("extern uint8_t OBJC_CLASS_$_NSMutableArray[];")
                                && dec.c_code.contains("objc_msgSend(")
                                && dec.c_code.contains("\"arrayWithCapacity:\", 4)")
                                && !dec.signature.starts_with("void "),
                            "{kind} make_list passes class receiver, selector, 4 and returns value:\n{}",
                            dec.c_code
                        );
                    }
                    "object_at" => {
                        assert!(
                            dec.c_code
                                .contains("objc_msgSend(arg0, \"objectAtIndex:\", arg1)")
                                && dec.signature.contains("arg1)")
                                && !dec.signature.starts_with("void "),
                            "{kind} object_at passes arg0, selector, arg1 and returns value:\n{}",
                            dec.c_code
                        );
                    }
                    "set_kv" => {
                        assert!(
                            dec.c_code
                                .contains("objc_msgSend(arg0, \"setObject:forKey:\", arg1, arg2)")
                                && dec.signature.contains("arg2)"),
                            "{kind} set_kv passes receiver, selector, arg1, arg2:\n{}",
                            dec.c_code
                        );
                    }
                    "call_one_char" => {
                        assert!(
                            dec.c_code.contains("objc_msgSend(arg0, \"x\")"),
                            "{kind} call_one_char prints 1-char selector as string literal:\n{}",
                            dec.c_code
                        );
                    }
                    _ => unreachable!(),
                }
                check_clang(kind, name, &dec.c_code);
            }
        }
    }
}

/// A `double` zeroed with `xorpd` on one path and computed on another, then stored through two
/// pointers, must remain two 64-bit stores rather than splitting into float + undeclared `phi_N` (#86).
#[test]
fn test_decompile_x86_64_double_store_phi_not_split() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: the reproducer is built as an x86_64 Mach-O dylib");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let src = macho_sweep_fixture("vec-phi/lane_phi.c");
    let bin = build_macho_fixture(
        dir.path(),
        "lane_phi.dylib",
        &["-O2", "-arch", "x86_64", "-shared", src.to_str().unwrap()],
    );
    let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
    let fid = find_func(&idx, "store_twice");
    let dec = decompile_function(&idx, fid).unwrap();
    if std::env::var("BINSTUDIO_PRINT_DEC").is_ok() {
        eprintln!("=== store_twice ===\n{}\n", dec.c_code);
    }
    assert!(
        !dec.c_code.contains("phi_"),
        "store_twice must not emit undeclared phi_N:\n{}",
        dec.c_code
    );
    assert!(
        !dec.c_code.contains("struct struct_0"),
        "store_twice must not split double stores into field_0/field_4:\n{}",
        dec.c_code
    );
    assert!(
        dec.c_code.contains("*arg0 =") && dec.c_code.contains("*arg1 ="),
        "store_twice must emit full 64-bit stores to both pointers:\n{}",
        dec.c_code
    );
    assert!(
        dec.warnings.is_empty(),
        "store_twice warnings must be empty: {:?}",
        dec.warnings
    );

    let c_path = dir.path().join("store_twice.c");
    std::fs::write(&c_path, format!("#include <stdint.h>\n{}\n", dec.c_code)).unwrap();
    let clang = Command::new("clang")
        .args(["-x", "c", "-std=gnu11", "-fsyntax-only"])
        .arg(&c_path)
        .output()
        .expect("run clang -fsyntax-only");
    assert!(
        clang.status.success(),
        "store_twice failed clang -fsyntax-only:\n{}\n{}",
        String::from_utf8_lossy(&clang.stderr),
        dec.c_code
    );

    execute_decompiled_fn(
        dir.path(),
        "store_twice",
        &dec.c_code,
        r#"
            double p = -1.0, q = -1.0;
            store_twice(&p, &q, 0, 5.5, 2.0);
            assert(p == 0.0 && q == 0.0);
            store_twice(&p, &q, 1, 5.5, 2.0);
            assert(p == 3.5 && q == 3.5);
        "#,
    );
}

/// A Mach-O thread-local variable descriptor lives in writable `__thread_vars` and binds its
/// thunk slot to `_tlv_bootstrap`. When `GlobalAddr` resolves that slot to `_tlv_bootstrap`, the
/// decompiled output must declare it so `clang -fsyntax-only` accepts the function (#58).
#[test]
fn test_decompile_macho_tlv_bootstrap_declared() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping: Mach-O __thread_vars is specific to macOS binaries");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let src = macho_sweep_fixture("import-names/tlv_var.c");
    let print_c = std::env::var("BINSTUDIO_PRINT_DEC").is_ok();

    for arch in ["arm64", "x86_64"] {
        let bin = build_macho_fixture(
            dir.path(),
            &format!("tlv_var_{arch}"),
            &["-O2", "-arch", arch, src.to_str().unwrap()],
        );
        let idx = BinaryIndex::open(&bin, &LoadOptions::default()).unwrap();
        let dec = decompile_function(&idx, find_func(&idx, "bump_tls")).unwrap();
        if print_c {
            eprintln!("=== tlv_var {arch} ===\n{}\n", dec.c_code);
        }
        assert!(
            idx.imports_by_got_va
                .values()
                .any(|n| n.contains("tlv_bootstrap")),
            "{arch}: fixture should contain a _tlv_bootstrap bind slot: {:?}",
            idx.imports_by_got_va
        );
        if dec.c_code.contains("_tlv_bootstrap") {
            assert!(
                dec.c_code.contains("extern uint8_t _tlv_bootstrap[];")
                    || dec.c_code.contains("int _tlv_bootstrap();"),
                "{arch}: bump_tls references _tlv_bootstrap without declaring it:\n{}",
                dec.c_code
            );
        }
        let path = dir.path().join(format!("bump_tls_{arch}.c"));
        std::fs::write(&path, format!("#include <stdint.h>\n{}\n", dec.c_code)).unwrap();
        let clang = Command::new("clang")
            .args([
                "-x",
                "c",
                "-std=gnu11",
                "-fsyntax-only",
                "-Wno-implicit-function-declaration",
                "-Wno-int-conversion",
            ])
            .arg(&path)
            .output()
            .expect("run clang -fsyntax-only");
        assert!(
            clang.status.success(),
            "{arch}: bump_tls failed clang -fsyntax-only:\n{}\n{}",
            String::from_utf8_lossy(&clang.stderr),
            dec.c_code
        );
    }
}
