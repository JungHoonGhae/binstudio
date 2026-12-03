//! Deterministic synthetic binary index, 1M-line O(1) disasm formatter,
//! and live overlay-reactive C pseudocode emitter.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::{
    BasicBlock, BinaryIndex, BranchKind, CfgEdge, CommentKind, DisasmInsn, FuncId, FunctionMeta,
    OverlaySnapshot, Rva, SectionInfo, VarMeta,
};

/// Single formatted row in the 1M+ line virtualized disassembly view.
#[derive(Clone, Debug)]
pub struct DisasmRow {
    pub row_idx: usize,
    pub rva: Rva,
    pub bytes_hex: String,
    pub mnemonic: String,
    pub operands: String,
    pub comment: Option<String>,
    pub func_id: FuncId,
    pub is_func_header: bool,
    pub call_target: Option<Rva>,
}

/// Single line of decompiled C pseudocode mapped back to an RVA.
#[derive(Clone, Debug)]
pub struct PseudocodeLine {
    pub text: String,
    pub rva: Rva,
}

/// Live C pseudocode view produced from `FunctionMeta` + `OverlaySnapshot`.
#[derive(Clone, Debug)]
pub struct DecompiledFunction {
    pub func_id: FuncId,
    pub rva: Rva,
    pub name: String,
    pub signature: String,
    pub lines: Vec<PseudocodeLine>,
    pub vars: Vec<(String, String, String)>,
}

/// Builds a deterministic ARM64 Mach-O synthetic `BinaryIndex` with `func_count` real CFG
/// functions plus virtualized backing for `total_disasm_lines` disassembly rows.
pub fn make_demo_binary_index(func_count: usize, total_disasm_lines: usize) -> Arc<BinaryIndex> {
    let image_base: u64 = 0x1_0000_0000;
    let text_start = image_base + 0x4000;
    let mut functions = Vec::with_capacity(func_count.max(4));
    let mut caller_map: BTreeMap<usize, Vec<Rva>> = BTreeMap::new();

    let count = func_count.max(4);
    for idx in 0..count {
        let f_rva = text_start + (idx as u64) * 0x120;
        let callee_idx = if idx + 1 < count { idx + 1 } else { 0 };
        let callee_rva = text_start + (callee_idx as u64) * 0x120;
        caller_map.entry(callee_idx).or_default().push(f_rva);

        let default_name = match idx {
            0 => "_main".to_string(),
            1 => "sub_100004120".to_string(),
            2 => "sub_100004240".to_string(),
            _ => format!("sub_{f_rva:x}"),
        };

        let bb0 = BasicBlock {
            id: 0,
            start_rva: f_rva,
            insns: vec![
                DisasmInsn {
                    rva: f_rva,
                    bytes_hex: "fd7bbfa9".into(),
                    mnemonic: "stp".into(),
                    operands: "x29, x30, [sp, #-0x10]!".into(),
                    call_target: None,
                },
                DisasmInsn {
                    rva: f_rva + 4,
                    bytes_hex: "f30300aa".into(),
                    mnemonic: "mov".into(),
                    operands: "x19, x0".into(),
                    call_target: None,
                },
                DisasmInsn {
                    rva: f_rva + 8,
                    bytes_hex: "1f010071".into(),
                    mnemonic: "cmp".into(),
                    operands: "w8, #0x0".into(),
                    call_target: None,
                },
                DisasmInsn {
                    rva: f_rva + 12,
                    bytes_hex: "4c000054".into(),
                    mnemonic: "b.gt".into(),
                    operands: format!("{:#x}", f_rva + 0x20),
                    call_target: None,
                },
            ],
        };

        let bb1 = BasicBlock {
            id: 1,
            start_rva: f_rva + 0x10,
            insns: vec![
                DisasmInsn {
                    rva: f_rva + 0x10,
                    bytes_hex: "00008052".into(),
                    mnemonic: "mov".into(),
                    operands: "w0, #0x0".into(),
                    call_target: None,
                },
                DisasmInsn {
                    rva: f_rva + 0x14,
                    bytes_hex: "08000014".into(),
                    mnemonic: "b".into(),
                    operands: format!("{:#x}", f_rva + 0x58),
                    call_target: None,
                },
            ],
        };

        let bb2 = BasicBlock {
            id: 2,
            start_rva: f_rva + 0x20,
            insns: vec![
                DisasmInsn {
                    rva: f_rva + 0x20,
                    bytes_hex: "e00313aa".into(),
                    mnemonic: "mov".into(),
                    operands: "x0, x19".into(),
                    call_target: None,
                },
                DisasmInsn {
                    rva: f_rva + 0x24,
                    bytes_hex: "00000094".into(),
                    mnemonic: "bl".into(),
                    operands: format!("{callee_rva:#x}"),
                    call_target: Some(callee_rva),
                },
                DisasmInsn {
                    rva: f_rva + 0x28,
                    bytes_hex: "0801080b".into(),
                    mnemonic: "add".into(),
                    operands: "w8, w8, #0x1".into(),
                    call_target: None,
                },
                DisasmInsn {
                    rva: f_rva + 0x2c,
                    bytes_hex: "1f050071".into(),
                    mnemonic: "cmp".into(),
                    operands: "w8, w19".into(),
                    call_target: None,
                },
                DisasmInsn {
                    rva: f_rva + 0x30,
                    bytes_hex: "6bffff54".into(),
                    mnemonic: "b.lt".into(),
                    operands: format!("{:#x}", f_rva + 0x20),
                    call_target: None,
                },
            ],
        };

        let bb3 = BasicBlock {
            id: 3,
            start_rva: f_rva + 0x44,
            insns: vec![
                DisasmInsn {
                    rva: f_rva + 0x44,
                    bytes_hex: "e003082a".into(),
                    mnemonic: "mov".into(),
                    operands: "w0, w8".into(),
                    call_target: None,
                },
            ],
        };

        let bb4 = BasicBlock {
            id: 4,
            start_rva: f_rva + 0x58,
            insns: vec![
                DisasmInsn {
                    rva: f_rva + 0x58,
                    bytes_hex: "fd7bc1a8".into(),
                    mnemonic: "ldp".into(),
                    operands: "x29, x30, [sp], #0x10".into(),
                    call_target: None,
                },
                DisasmInsn {
                    rva: f_rva + 0x5c,
                    bytes_hex: "c0035fd6".into(),
                    mnemonic: "ret".into(),
                    operands: String::new(),
                    call_target: None,
                },
            ],
        };

        let edges = vec![
            CfgEdge {
                from: 0,
                to: 2,
                kind: BranchKind::True,
            },
            CfgEdge {
                from: 0,
                to: 1,
                kind: BranchKind::False,
            },
            CfgEdge {
                from: 1,
                to: 4,
                kind: BranchKind::Unconditional,
            },
            CfgEdge {
                from: 2,
                to: 2,
                kind: BranchKind::True,
            },
            CfgEdge {
                from: 2,
                to: 3,
                kind: BranchKind::False,
            },
            CfgEdge {
                from: 3,
                to: 4,
                kind: BranchKind::Unconditional,
            },
        ];

        functions.push(FunctionMeta {
            id: idx as FuncId,
            rva: f_rva,
            default_name,
            size: 0x120,
            callee_rvas: vec![callee_rva],
            caller_rvas: Vec::new(),
            has_strings: idx % 3 == 0,
            blocks: vec![bb0, bb1, bb2, bb3, bb4],
            edges,
            default_vars: vec![
                VarMeta {
                    id: "arg0".into(),
                    default_name: "ctx_ptr".into(),
                    default_type: "uint8_t *".into(),
                },
                VarMeta {
                    id: "v0".into(),
                    default_name: "round_state".into(),
                    default_type: "int32_t".into(),
                },
                VarMeta {
                    id: "v1".into(),
                    default_name: "status_code".into(),
                    default_type: "int32_t".into(),
                },
            ],
        });
    }

    for (idx, callers) in caller_map {
        functions[idx].caller_rvas = callers;
    }

    let mut hasher = Sha256::new();
    hasher.update(b"hexveil-ui-mcp-spike-demo-v1:");
    hasher.update((count as u64).to_le_bytes());
    hasher.update((total_disasm_lines as u64).to_le_bytes());
    let sha: [u8; 32] = hasher.finalize().into();

    let sections = vec![
        SectionInfo {
            name: "__TEXT,__text".into(),
            start_rva: text_start,
            size: (total_disasm_lines.max(count * 16) as u64) * 4,
            executable: true,
        },
        SectionInfo {
            name: "__TEXT,__cstring".into(),
            start_rva: text_start + 0x0100_0000,
            size: 0x4000,
            executable: false,
        },
    ];

    Arc::new(BinaryIndex::new(
        sha,
        "aarch64-macho",
        image_base,
        sections,
        functions,
        total_disasm_lines.max(count * 16),
    ))
}

/// Generates a deterministic synthetic CFG function with `block_count` blocks and ~1.5x edges
/// (combining diamonds, nested loops with back-edges, and switch/join edges) for layout
/// and 60fps pan/zoom stress benchmarks.
pub fn make_stress_cfg_function(block_count: usize) -> FunctionMeta {
    let n = block_count.max(1);
    let base_rva: Rva = 0x1_0001_0000;
    let mut blocks = Vec::with_capacity(n);
    let mut edges = Vec::with_capacity((n * 3) / 2 + 8);

    for id in 0..n {
        let start_rva = base_rva + (id as u64) * 0x20;
        let insns = vec![
            DisasmInsn {
                rva: start_rva,
                bytes_hex: "0801080b".into(),
                mnemonic: if id == 0 { "stp".into() } else { "add".into() },
                operands: if id == 0 {
                    "x29, x30, [sp, #-0x10]!".into()
                } else {
                    format!("w8, w8, #{:#x}", (id % 13) + 1)
                },
                call_target: None,
            },
            DisasmInsn {
                rva: start_rva + 4,
                bytes_hex: "1f010071".into(),
                mnemonic: "cmp".into(),
                operands: "w8, w9".into(),
                call_target: None,
            },
            DisasmInsn {
                rva: start_rva + 8,
                bytes_hex: "4a000054".into(),
                mnemonic: if id + 1 == n { "ret".into() } else { "b.ge".into() },
                operands: if id + 1 == n {
                    String::new()
                } else {
                    format!("{:#x}", base_rva + (((id + 2).min(n - 1)) as u64) * 0x20)
                },
                call_target: None,
            },
        ];
        blocks.push(BasicBlock {
            id: id as u32,
            start_rva,
            insns,
        });
    }

    for id in 0..n.saturating_sub(1) {
        let u = id as u32;
        if id % 2 == 0 {
            let t = (id + 1).min(n - 1) as u32;
            let f = (id + 2).min(n - 1) as u32;
            edges.push(CfgEdge {
                from: u,
                to: t,
                kind: BranchKind::True,
            });
            if f != t {
                edges.push(CfgEdge {
                    from: u,
                    to: f,
                    kind: BranchKind::False,
                });
            }
        } else {
            let next = (id + 1).min(n - 1) as u32;
            edges.push(CfgEdge {
                from: u,
                to: next,
                kind: BranchKind::Unconditional,
            });
            if id >= 5 && id % 7 == 1 {
                let back = (id - 4) as u32;
                edges.push(CfgEdge {
                    from: u,
                    to: back,
                    kind: BranchKind::True,
                });
            } else if id + 4 < n && id % 5 == 3 {
                edges.push(CfgEdge {
                    from: u,
                    to: (id + 4) as u32,
                    kind: BranchKind::False,
                });
            }
        }
    }

    FunctionMeta {
        id: 9_999,
        rva: base_rva,
        default_name: format!("stress_cfg_{n}_blocks"),
        size: (n as u64) * 0x20,
        callee_rvas: Vec::new(),
        caller_rvas: Vec::new(),
        has_strings: false,
        blocks,
        edges,
        default_vars: vec![VarMeta {
            id: "v0".into(),
            default_name: "state".into(),
            default_type: "uint64_t".into(),
        }],
    }
}

/// Generates a wide, multi-branch diamond+loop CFG (`~16` blocks per layer) so layout
/// crossing minimization, Brandes-Kopf compaction, and wide viewport rendering are stress-tested.
pub fn make_wide_stress_cfg_function(block_count: usize) -> FunctionMeta {
    let n = block_count.max(18);
    let base_rva: Rva = 0x1_0008_0000;
    let mut blocks = Vec::with_capacity(n);
    let mut edges = Vec::with_capacity(n * 2);

    for id in 0..n {
        let start_rva = base_rva + (id as u64) * 0x20;
        let insns = vec![
            DisasmInsn {
                rva: start_rva,
                bytes_hex: "0801080b".into(),
                mnemonic: "ldr".into(),
                operands: format!("w8, [x0, #{:#x}]", (id % 16) * 4),
                call_target: None,
            },
            DisasmInsn {
                rva: start_rva + 4,
                bytes_hex: "1f010071".into(),
                mnemonic: "cmp".into(),
                operands: format!("w8, #{:#x}", id % 32),
                call_target: None,
            },
            DisasmInsn {
                rva: start_rva + 8,
                bytes_hex: "40000054".into(),
                mnemonic: if id + 1 == n { "ret".into() } else { "b.eq".into() },
                operands: if id + 1 == n {
                    String::new()
                } else {
                    format!("{:#x}", base_rva + ((id + 1) as u64) * 0x20)
                },
                call_target: None,
            },
        ];
        blocks.push(BasicBlock {
            id: id as u32,
            start_rva,
            insns,
        });
    }

    // Build rows of width 16: entry 0 fans out into row 1, then each row fans/merges into the next,
    // plus cross-connections and loop back-edges.
    let width = 16usize;
    let row0_end = 1usize;
    let first_row_limit = (1 + width).min(n - 1);
    for c in row0_end..first_row_limit {
        edges.push(CfgEdge {
            from: 0,
            to: c as u32,
            kind: if c % 2 == 1 {
                BranchKind::True
            } else {
                BranchKind::False
            },
        });
    }

    let mut cur = 1usize;
    while cur + 1 < n {
        let row_end = (cur + width).min(n - 1);
        let next_start = row_end;
        let next_end = (next_start + width).min(n - 1);
        if next_start >= next_end {
            for idx in cur..row_end {
                edges.push(CfgEdge {
                    from: idx as u32,
                    to: (n - 1) as u32,
                    kind: BranchKind::Unconditional,
                });
            }
            break;
        }
        let next_len = next_end - next_start;
        for (lane, idx) in (cur..row_end).enumerate() {
            let t = next_start + (lane % next_len);
            let f = next_start + ((lane + 1) % next_len);
            edges.push(CfgEdge {
                from: idx as u32,
                to: t as u32,
                kind: BranchKind::True,
            });
            if f != t {
                edges.push(CfgEdge {
                    from: idx as u32,
                    to: f as u32,
                    kind: BranchKind::False,
                });
            }
            if lane == 0 && idx > width + 1 {
                edges.push(CfgEdge {
                    from: idx as u32,
                    to: (idx - width) as u32,
                    kind: BranchKind::True,
                });
            }
        }
        cur = next_start;
    }

    FunctionMeta {
        id: 10_000,
        rva: base_rva,
        default_name: format!("wide_stress_cfg_{n}_blocks"),
        size: (n as u64) * 0x20,
        callee_rvas: Vec::new(),
        caller_rvas: Vec::new(),
        has_strings: false,
        blocks,
        edges,
        default_vars: vec![VarMeta {
            id: "v0".into(),
            default_name: "lane".into(),
            default_type: "uint32_t".into(),
        }],
    }
}

/// Formats a single row of the 1M-line disassembly stream in O(1) time, reflecting live
/// function renames and comments from `OverlaySnapshot`.
pub fn format_disasm_row(base: &BinaryIndex, snap: &OverlaySnapshot, row_idx: usize) -> DisasmRow {
    let real_rows_per_func = 16usize;
    let real_span = base.functions.len().saturating_mul(real_rows_per_func);

    if row_idx < real_span {
        let f_idx = row_idx / real_rows_per_func;
        let sub = row_idx % real_rows_per_func;
        let func = &base.functions[f_idx];
        if sub == 0 {
            let fname = snap.func_name(func);
            let plate = snap
                .comment_at(func.rva)
                .filter(|c| c.kind == CommentKind::Plate)
                .map(|c| c.text.clone());
            return DisasmRow {
                row_idx,
                rva: func.rva,
                bytes_hex: "--------".into(),
                mnemonic: format!("; === {fname}"),
                operands: format!("({:#x}..{:#x}) ===", func.rva, func.rva + func.size),
                comment: plate,
                func_id: func.id,
                is_func_header: true,
                call_target: None,
            };
        }

        let flat_insns: Vec<&DisasmInsn> =
            func.blocks.iter().flat_map(|b| b.insns.iter()).collect();
        if let Some(insn) = flat_insns.get(sub - 1) {
            let mut operands = insn.operands.clone();
            if let Some(target_rva) = insn.call_target
                && let Some(target_name) = snap.func_name_at(base, target_rva)
            {
                operands = format!("{target_name}  ; {target_rva:#x}");
            }
            let comment = snap
                .comment_at(insn.rva)
                .filter(|c| c.kind == CommentKind::Line || insn.rva != func.rva)
                .map(|c| c.text.clone());
            return DisasmRow {
                row_idx,
                rva: insn.rva,
                bytes_hex: insn.bytes_hex.clone(),
                mnemonic: insn.mnemonic.clone(),
                operands,
                comment,
                func_id: func.id,
                is_func_header: false,
                call_target: insn.call_target,
            };
        }

        let rva = func.rva + (sub as u64) * 4;
        return DisasmRow {
            row_idx,
            rva,
            bytes_hex: "1f2003d5".into(),
            mnemonic: "nop".into(),
            operands: String::new(),
            comment: snap.comment_at(rva).map(|c| c.text.clone()),
            func_id: func.id,
            is_func_header: false,
            call_target: None,
        };
    }

    // Virtualized tail up to 1,000,000+ rows computed in O(1) without heap bloat.
    let base_text = base
        .sections
        .first()
        .map(|s| s.start_rva)
        .unwrap_or(base.image_base);
    let rva = base_text + (row_idx as u64) * 4;
    let func_idx = (row_idx / 32) % base.functions.len().max(1);
    let func = &base.functions[func_idx];
    let comment = snap.comment_at(rva).map(|c| c.text.clone());

    let (mnemonic, operands, call_target) = match row_idx % 6 {
        0 => (
            "adrp".into(),
            format!("x8, {:#x}", (rva & !0xfff) + 0x1000),
            None,
        ),
        1 => (
            "ldr".into(),
            format!("x0, [x8, #{:#x}]", (row_idx * 8) & 0x3f8),
            None,
        ),
        2 => {
            let target_rva = func.rva;
            let name = snap.func_name(func);
            ("bl".into(), format!("{name}  ; {target_rva:#x}"), Some(target_rva))
        }
        3 => ("cmp".into(), "w0, #0x0".into(), None),
        4 => ("b.eq".into(), format!("{:#x}", rva + 12), None),
        _ => (
            "add".into(),
            format!("x9, x9, #{:#x}", (row_idx % 64) + 1),
            None,
        ),
    };

    DisasmRow {
        row_idx,
        rva,
        bytes_hex: format!("{:08x}", (row_idx as u32).wrapping_mul(0x9e37_79b1)),
        mnemonic,
        operands,
        comment,
        func_id: func.id,
        is_func_header: false,
        call_target,
    }
}

/// Formats a compact plain-text representation of a disassembly row for copy/display.
pub fn format_disasm_row_text(row: &DisasmRow) -> String {
    let mut s = String::with_capacity(96);
    let _ = write!(
        &mut s,
        "{:#012x}  {:<8}  {:<8} {}",
        row.rva, row.bytes_hex, row.mnemonic, row.operands
    );
    if let Some(comment) = &row.comment {
        let _ = write!(&mut s, "  // {comment}");
    }
    s
}

/// Generates live C pseudocode for `func_id` reflecting all active overlay renames,
/// variable retypes, and comments.
pub fn decompile_function(
    base: &BinaryIndex,
    snap: &OverlaySnapshot,
    func_id: FuncId,
) -> Option<DecompiledFunction> {
    let func = base.func_by_id(func_id)?;
    let name = snap.func_name(func).to_string();
    let callee_rva = func.callee_rvas.first().copied().unwrap_or(func.rva);
    let callee_name = snap
        .func_name_at(base, callee_rva)
        .unwrap_or("sub_unknown");

    let (arg_name, arg_type) = snap.var_display(func.rva, &func.default_vars[0]);
    let (v0_name, v0_type) = snap.var_display(func.rva, &func.default_vars[1]);
    let (v1_name, v1_type) = snap.var_display(func.rva, &func.default_vars[2]);

    let signature = format!("int32_t {name}({arg_type} {arg_name})");
    let mut lines = Vec::with_capacity(18);

    let cmt = |offset: u64| -> String {
        snap.comment_at(func.rva + offset)
            .map(|c| format!(" // {}", c.text))
            .unwrap_or_default()
    };

    if let Some(plate) = snap.comment_at(func.rva) {
        lines.push(PseudocodeLine {
            text: format!("// {}", plate.text),
            rva: func.rva,
        });
    } else {
        lines.push(PseudocodeLine {
            text: format!("// === {name} ({:#x}..{:#x}) ===", func.rva, func.rva + func.size),
            rva: func.rva,
        });
    }

    lines.push(PseudocodeLine {
        text: format!("{signature} {{"),
        rva: func.rva,
    });
    lines.push(PseudocodeLine {
        text: format!("    {v0_type} {v0_name} = 0;{}", cmt(4)),
        rva: func.rva + 4,
    });
    lines.push(PseudocodeLine {
        text: format!("    {v1_type} {v1_name} = 0;{}", cmt(8)),
        rva: func.rva + 8,
    });

    lines.push(PseudocodeLine {
        text: format!("    if ({v0_name} <= 0) {{{}", cmt(12)),
        rva: func.rva + 12,
    });
    lines.push(PseudocodeLine {
        text: format!("        {v1_name} = 0;{}", cmt(0x10)),
        rva: func.rva + 0x10,
    });
    lines.push(PseudocodeLine {
        text: format!("    }} else {{{}", cmt(0x14)),
        rva: func.rva + 0x14,
    });

    lines.push(PseudocodeLine {
        text: format!("        do {{{}", cmt(0x20)),
        rva: func.rva + 0x20,
    });

    lines.push(PseudocodeLine {
        text: format!("            {v0_name} = {callee_name}({arg_name});{}", cmt(0x24)),
        rva: func.rva + 0x24,
    });
    lines.push(PseudocodeLine {
        text: format!("            {v0_name} += 1;{}", cmt(0x28)),
        rva: func.rva + 0x28,
    });
    lines.push(PseudocodeLine {
        text: format!("        }} while ({v0_name} < (int32_t){arg_name});{}", cmt(0x30)),
        rva: func.rva + 0x30,
    });
    lines.push(PseudocodeLine {
        text: format!("        {v1_name} = {v0_name};{}", cmt(0x44)),
        rva: func.rva + 0x44,
    });
    lines.push(PseudocodeLine {
        text: "    }".into(),
        rva: func.rva + 0x44,
    });

    lines.push(PseudocodeLine {
        text: format!("    return {v1_name};{}", cmt(0x58)),
        rva: func.rva + 0x58,
    });
    lines.push(PseudocodeLine {
        text: format!("}}{}", cmt(0x5c)),
        rva: func.rva + 0x5c,
    });

    Some(DecompiledFunction {
        func_id,
        rva: func.rva,
        name,
        signature,
        lines,
        vars: vec![
            (func.default_vars[0].id.clone(), arg_name, arg_type),
            (func.default_vars[1].id.clone(), v0_name, v0_type),
            (func.default_vars[2].id.clone(), v1_name, v1_type),
        ],
    })
}
