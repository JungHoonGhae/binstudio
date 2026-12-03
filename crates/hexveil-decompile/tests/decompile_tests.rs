use std::collections::HashMap;
use std::process::Command;

use hexveil_decompile::{
    SymbolOverlay, decompile_function, decompile_function_with_overlay, recover_function_cfg,
};
use hexveil_loader::{BinaryIndex, LoadOptions};

const FIXTURE_C: &str = r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define NOINLINE __attribute__((noinline))

NOINLINE
int32_t classify_signed_unsigned(int32_t a, uint32_t b) {
    if (a < 0) {
        return -1;
    } else if (a > 10 && b > 100u) {
        return 2;
    } else if (b > 50u) {
        return 1;
    } else {
        return 0;
    }
}

NOINLINE
int32_t sum_array(const int32_t *arr, int32_t n) {
    int32_t acc = 0;
    for (int32_t i = 0; i < n; i++) {
        acc += arr[i];
    }
    return acc;
}

NOINLINE
uint32_t count_steps(uint32_t x) {
    uint32_t steps = 0;
    while (x > 1u) {
        if ((x & 1u) == 0u) {
            x = x >> 1;
        } else {
            x = x * 3u + 1u;
        }
        steps++;
    }
    return steps;
}

NOINLINE
int32_t local_array_and_call(int32_t seed) {
    int32_t buf[4];
    buf[0] = seed;
    buf[1] = seed + 1;
    buf[2] = seed + 2;
    buf[3] = seed + 3;
    int32_t total = sum_array(buf, 4);
    printf("total=%d\n", total);
    return total;
}

NOINLINE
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
    return s;
}

int main(void) {
    int32_t c = classify_signed_unsigned(12, 200u);
    uint32_t steps = count_steps(7u);
    int32_t t = local_array_and_call(c + (int32_t)steps);
    int32_t h = alloc_helper(4u);
    printf("done=%d\n", t + h);
    return 0;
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

#[test]
fn test_decompile_clang_o0_o2_syntax_provenance_cfg_and_overlay() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("sample.c");
    std::fs::write(&src, FIXTURE_C).unwrap();

    let targets = [
        "classify_signed_unsigned",
        "sum_array",
        "count_steps",
        "local_array_and_call",
        "alloc_helper",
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
        let mut combined_c = String::from(
            "#include <stdint.h>\n#include <stddef.h>\n\
             int printf(const char *fmt, ...);\n\
             void *malloc(size_t s);\n\
             void free(void *p);\n\
             void abort(void);\n\
             void __stack_chk_fail(void);\n\
             int32_t sum_array();\n",
        );

        for t in targets {
            let func_id = (0..idx.functions.len() as u32)
                .find(|&id| {
                    let n = idx.raw_function_name(id);
                    n.strip_prefix('_').unwrap_or(n) == t
                })
                .unwrap_or_else(|| panic!("missing function {t} ({opt})"));

            let dec = decompile_function(&idx, func_id).unwrap();
            assert_eq!(dec.lines.len(), dec.line_to_rva.len());
            assert!(
                dec.line_to_rva.iter().any(Option::is_some),
                "expected RVA provenance in {t} ({opt})"
            );
            assert!(
                !dec.c_code.contains("TODO")
                    && !dec.c_code.contains("UNIMPL")
                    && !dec.c_code.contains("???"),
                "placeholder found in {t} ({opt}):\n{}",
                dec.c_code
            );

            let cfg = recover_function_cfg(&idx, func_id).unwrap();
            assert!(!cfg.blocks.is_empty(), "empty CFG for {t} ({opt})");
            if matches!(t, "classify_signed_unsigned" | "count_steps") {
                assert!(
                    !cfg.edges.is_empty(),
                    "expected branch edges in {t} ({opt})"
                );
            }

            if t != "sum_array" {
                combined_c.push_str(&dec.c_code);
                combined_c.push('\n');
            } else {
                let sa_c = format!("#include <stdint.h>\n#include <stddef.h>\n{}\n", dec.c_code);
                let sa_path = dir.path().join(format!("sum_{opt_idx}.c"));
                std::fs::write(&sa_path, sa_c).unwrap();
                let st = Command::new("clang")
                    .args(["-fsyntax-only", "-Wno-everything"])
                    .arg(&sa_path)
                    .status()
                    .unwrap();
                assert!(
                    st.success(),
                    "clang -fsyntax-only failed on sum_array ({opt})"
                );
            }
        }

        let out_c = dir.path().join(format!("combined_{opt_idx}.c"));
        std::fs::write(&out_c, &combined_c).unwrap();
        let st = Command::new("clang")
            .args(["-fsyntax-only", "-Wno-everything"])
            .arg(&out_c)
            .status()
            .unwrap();
        assert!(
            st.success(),
            "clang -fsyntax-only failed ({opt}):\n{combined_c}"
        );

        // Verify SymbolOverlay updates callee name, parameter name/type, and plate comment.
        let sum_id = (0..idx.functions.len() as u32)
            .find(|&id| {
                let n = idx.raw_function_name(id);
                n.strip_prefix('_').unwrap_or(n) == "sum_array"
            })
            .unwrap();
        let caller_id = (0..idx.functions.len() as u32)
            .find(|&id| {
                let n = idx.raw_function_name(id);
                n.strip_prefix('_').unwrap_or(n) == "local_array_and_call"
            })
            .unwrap();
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
        assert!(
            patched.c_code.contains("accumulate_ints("),
            "expected renamed callee in:\n{}",
            patched.c_code
        );
        assert!(
            patched.c_code.contains("uint32_t initial_seed"),
            "expected renamed/retyped param in:\n{}",
            patched.c_code
        );
        assert!(
            patched.c_code.contains("한국어 주석 테스트"),
            "expected UTF-8 plate comment in:\n{}",
            patched.c_code
        );
    }
}
