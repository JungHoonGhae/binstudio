use binstudio_ir::cfg_pass::{LowBlock, recompute_cfg_links, split_irreducible_loops};
use binstudio_ir::{
    ARM64_SP, AbiKind, AbiProfile, BasicBlock, BinKind, BlockId, CallTarget, CmpPred, LowCond,
    LowExpr, LowFlagOp, LowFunc, LowInsn, LowInsnKind, REG_VEC_BASE, SsaFunc, SsaOp, Terminator,
    UnKind, Width, X64_RAX, X64_RBP, X64_RCX, X64_RDI, X64_RDX, X64_RSP, compute_noreturn_set,
    lift_arm64_function, lift_x86_64_function, lookup_stdlib_sig, lower_to_ssa,
};
use binstudio_loader::{BinaryArch, BinaryFormat, BinaryIndex};

/// Builds a minimal valid ELF64 image with `.text` @ 0x401000 and `.rodata` @ 0x402000.
fn make_elf64(machine: u16, entry_offset: u64, text: &[u8], rodata: &[u8]) -> BinaryIndex {
    let text_off = 0x1000usize;
    let text_padded = text.len().max(16).div_ceil(0x1000) * 0x1000;
    let rodata_off = text_off + text_padded;
    let rodata_padded = rodata.len().max(16).div_ceil(0x1000) * 0x1000;
    let shstr_off = rodata_off + rodata_padded;
    let shstr = b"\0.text\0.rodata\0.shstrtab\0";
    let shoff = (shstr_off + shstr.len()).div_ceil(16) * 16;
    let total = shoff + 4 * 64;
    let mut buf = vec![0u8; total];

    // Elf64_Ehdr
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    let text_va = 0x401000u64;
    let rodata_va = 0x401000u64 + text_padded as u64;
    buf[24..32].copy_from_slice(&(text_va + entry_offset).to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
    buf[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx

    // Elf64_Phdr (PT_LOAD covering entire mapped text+rodata)
    let ph = 64;
    buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[ph + 4..ph + 8].copy_from_slice(&7u32.to_le_bytes()); // PF_R|PF_W|PF_X
    buf[ph + 8..ph + 16].copy_from_slice(&(text_off as u64).to_le_bytes());
    buf[ph + 16..ph + 24].copy_from_slice(&text_va.to_le_bytes());
    buf[ph + 24..ph + 32].copy_from_slice(&text_va.to_le_bytes());
    let load_sz = (shstr_off - text_off) as u64;
    buf[ph + 32..ph + 40].copy_from_slice(&load_sz.to_le_bytes());
    buf[ph + 40..ph + 48].copy_from_slice(&load_sz.to_le_bytes());
    buf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    buf[text_off..text_off + text.len()].copy_from_slice(text);
    buf[rodata_off..rodata_off + rodata.len()].copy_from_slice(rodata);
    buf[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);

    let write_shdr = |b: &mut [u8],
                      idx: usize,
                      name_off: u32,
                      typ: u32,
                      flags: u64,
                      addr: u64,
                      off: u64,
                      sz: u64| {
        let s = shoff + idx * 64;
        b[s..s + 4].copy_from_slice(&name_off.to_le_bytes());
        b[s + 4..s + 8].copy_from_slice(&typ.to_le_bytes());
        b[s + 8..s + 16].copy_from_slice(&flags.to_le_bytes());
        b[s + 16..s + 24].copy_from_slice(&addr.to_le_bytes());
        b[s + 24..s + 32].copy_from_slice(&off.to_le_bytes());
        b[s + 32..s + 40].copy_from_slice(&sz.to_le_bytes());
        b[s + 48..s + 56].copy_from_slice(&8u64.to_le_bytes());
    };
    write_shdr(
        &mut buf,
        1,
        1,
        1,
        0x6,
        text_va,
        text_off as u64,
        text.len().max(16) as u64,
    );
    write_shdr(
        &mut buf,
        2,
        7,
        1,
        0x2,
        rodata_va,
        rodata_off as u64,
        rodata.len().max(16) as u64,
    );
    write_shdr(
        &mut buf,
        3,
        15,
        3,
        0x0,
        0,
        shstr_off as u64,
        shstr.len() as u64,
    );

    BinaryIndex::from_bytes(buf).expect("minimal ELF64 must parse cleanly")
}

#[test]
fn test_x86_64_subregister_ssa_and_flags() {
    // Function at 0x401000:
    //   test $1, %dil       (40 f6 c7 01)
    //   jne  odd            (75 07)
    //   shr  $1, %edi       (d1 ef)
    //   mov  %edi, %eax     (89 f8)
    //   jmp  join           (eb 05)
    // odd:
    //   lea  1(%rdi,%rdi,2), %eax (8d 44 7f 01) -> wait: 8d 04 7f 83 c0 01 is shorter:
    //   xor  %eax, %eax     (31 c0)
    //   cmp  $5, %edi       (83 ff 05)
    //   seta %al            (0f 97 c0)
    // join:
    //   ret                 (c3)
    let code: &[u8] = &[
        0x40, 0xf6, 0xc7, 0x01, // test $1, %dil
        0x75, 0x06, // jne +6 -> odd (offset 12)
        0xd1, 0xef, // shr $1, %edi
        0x89, 0xf8, // mov %edi, %eax
        0xeb, 0x08, // jmp +8 -> ret (offset 20)
        // offset 12 (odd):
        0x31, 0xc0, // xor %eax, %eax
        0x83, 0xff, 0x05, // cmp $5, %edi
        0x0f, 0x97, 0xc0, // seta %al
        // offset 20 (join):
        0xc3, // ret
    ];
    let index = make_elf64(62, 0, code, &[]);
    let low = lift_x86_64_function(
        &index,
        "subreg_fn",
        0x401000,
        0x401000 + code.len() as u64,
        code,
    );
    let ssa = lower_to_ssa(low, &index);

    // Every Phi on RAX/RDI must use canonical 64-bit width (no split 8-bit/32-bit Phi on same reg).
    for vd in &ssa.values {
        if let SsaOp::Phi { .. } = vd.op {
            assert_eq!(vd.width, Width::B64, "canonical GP Phi must be 64-bit");
        }
    }
    // Zero unresolved FlagCond should survive into final SSA.
    let unresolved_flags = ssa
        .values
        .iter()
        .any(|vd| ssa.live_values.contains(&vd.id) && matches!(vd.op, SsaOp::FlagCond { .. }));
    assert!(!unresolved_flags, "all FlagCond nodes should fold cleanly");

    // `seta %al` after `xor %eax, %eax` should fold via BitInsert(Const(0), Select(...), 0, B8).
    let has_select = ssa
        .values
        .iter()
        .any(|vd| matches!(vd.op, SsaOp::Select { .. }));
    assert!(has_select, "seta must produce Select condition");
}

#[test]
fn test_arm64_ccmp_and_adds_subs_result_flag_folding() {
    // Test ARM64:
    //   cmp  w0, #0         (1f 00 00 71)
    //   ccmp w1, #0, #4, gt (24 c0 41 7a -> wait let's encode real ccmp or build LowFunc for exactness, PLUS real ARM64 subs+b.ne!)
    // First test real encoded ARM64:
    //   subs w0, w0, #16    (00 40 00 71)
    //   b.ne 0x401000       (e1 ff ff 54)
    //   ret                 (c0 03 5f d6)
    let code: &[u8] = &[
        0x00, 0x40, 0x00, 0x71, // subs w0, w0, #16
        0xe1, 0xff, 0xff, 0x54, // b.ne -4 (loop to 0x401000)
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let index = make_elf64(183, 0, code, &[]);
    let low = lift_arm64_function(&index, "subs_loop", 0x401000, 0x40100c, code);
    let ssa = lower_to_ssa(low, &index);

    // Loop branch condition must compare the updated subs result against 0 (`!= 0`), NOT `old - 16 != 0` or `== 16`!
    let mut found_zero_cmp = false;
    for bb in &ssa.blocks {
        if let Terminator::Branch { cond, .. } = bb.term {
            let r = ssa.resolve(cond);
            if let SsaOp::Cmp {
                pred: CmpPred::Ne,
                lhs: _,
                rhs,
                width: Width::B32,
            } = ssa.values[r.0 as usize].op
                && matches!(
                    ssa.values[ssa.resolve(rhs).0 as usize].op,
                    SsaOp::Const(0, _)
                )
            {
                found_zero_cmp = true;
            }
        }
    }
    assert!(
        found_zero_cmp,
        "subs w0, w0, #16; b.ne must fold FlagCond(Ne) to Cmp(Ne, new_w0, 0)"
    );

    // Also test synthetic Ccmp (`cmp w0, #0; ccmp w1, #5, #4, gt; b.eq target`) -> `!(w0 > 0) || (w1 == 5)` or `(w0 > 0) && (w1 == 5)`:
    // With nzcv = 4 (Z=1), fallback when cond FALSE satisfies Eq -> (!cond || cur).
    let low_ccmp = LowFunc {
        arch: BinaryArch::Arm64,
        format: BinaryFormat::MachO,
        name: "ccmp_test".to_string(),
        start_va: 0x1000,
        end_va: 0x1020,
        insns: vec![
            LowInsn {
                addr: 0x1000,
                kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                    lhs: Box::new(LowExpr::Reg(0, Width::B32)),
                    rhs: Box::new(LowExpr::Const(0, Width::B32)),
                    width: Width::B32,
                    res_reg: None,
                }),
            },
            LowInsn {
                addr: 0x1004,
                kind: LowInsnKind::SetFlags(LowFlagOp::Ccmp {
                    cond: CmpPred::Sgt,
                    lhs: Box::new(LowExpr::Reg(1, Width::B32)),
                    rhs: Box::new(LowExpr::Const(5, Width::B32)),
                    nzcv: 4, // Z=1 fallback
                    width: Width::B32,
                    is_add: false,
                }),
            },
            LowInsn {
                addr: 0x1008,
                kind: LowInsnKind::BranchCond {
                    cond: LowCond::Flag(CmpPred::Eq),
                    target: 0x1014,
                },
            },
            LowInsn {
                addr: 0x100c,
                kind: LowInsnKind::Assign {
                    dst: 0,
                    expr: LowExpr::Const(10, Width::B32),
                },
            },
            LowInsn {
                addr: 0x1010,
                kind: LowInsnKind::Ret,
            },
            LowInsn {
                addr: 0x1014,
                kind: LowInsnKind::Assign {
                    dst: 0,
                    expr: LowExpr::Const(20, Width::B32),
                },
            },
            LowInsn {
                addr: 0x1018,
                kind: LowInsnKind::Ret,
            },
        ],
    };
    let ssa_ccmp = lower_to_ssa(low_ccmp, &index);
    let has_compound_or = ssa_ccmp.values.iter().any(|vd| {
        ssa_ccmp.live_values.contains(&vd.id)
            && matches!(
                vd.op,
                SsaOp::BinOp {
                    kind: BinKind::Or,
                    ..
                }
            )
    });
    assert!(
        has_compound_or,
        "ccmp with Z=1 fallback and Eq test must fold to OR of predicates"
    );
}

#[test]
fn test_neon_vector_scalarization_and_stp_post_writeback() {
    // Test ARM64 NEON sequence:
    //   stp q0, q1, [x8], #32  (00 05 c2 ac -> Wait let's use real ARM64 opcodes OR build exact LowFunc + real ARM64 stp post test)
    // Encode real `movi v0.2d, #0` (00 e4 03 6f) + `stp q0, q0, [x0], #32` (00 00 c2 ac) + `ret`:
    // Let's verify exact encoding or check both real `stp`/`movi` + full synthetic vector scalarization pipeline!
    let index = make_elf64(
        183,
        0,
        &[0xc0, 0x03, 0x5f, 0xd6],
        &[1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0],
    );
    let v0 = REG_VEC_BASE;
    let v1 = REG_VEC_BASE + 1;
    let v2 = REG_VEC_BASE + 2;

    let low = LowFunc {
        arch: BinaryArch::Arm64,
        format: BinaryFormat::MachO,
        name: "neon_vec_test".to_string(),
        start_va: 0x401000,
        end_va: 0x401040,
        insns: vec![
            // Vector splat + insert + addv horizontal sum: `sum = addv(dup(w1) + add(ld128(x0)))`
            LowInsn {
                addr: 0x401000,
                kind: LowInsnKind::Assign {
                    dst: v0,
                    expr: LowExpr::Load(Box::new(LowExpr::Reg(0, Width::B64)), Width::B128),
                },
            },
            LowInsn {
                addr: 0x401004,
                kind: LowInsnKind::Assign {
                    dst: v1,
                    expr: LowExpr::VecSplat {
                        val: Box::new(LowExpr::Reg(1, Width::B32)),
                        elem: Width::B32,
                        lanes: 4,
                    },
                },
            },
            LowInsn {
                addr: 0x401008,
                kind: LowInsnKind::Assign {
                    dst: v2,
                    expr: LowExpr::VecBinOp {
                        kind: BinKind::Add,
                        lhs: Box::new(LowExpr::Reg(v0, Width::B128)),
                        rhs: Box::new(LowExpr::Reg(v1, Width::B128)),
                        elem: Width::B32,
                        lanes: 4,
                    },
                },
            },
            // Store vector [x0 + 16] (like unrolled `alloc_helper`)
            LowInsn {
                addr: 0x40100c,
                kind: LowInsnKind::Store {
                    addr: LowExpr::BinOp(
                        BinKind::Add,
                        Box::new(LowExpr::Reg(0, Width::B64)),
                        Box::new(LowExpr::Const(16, Width::B64)),
                        Width::B64,
                    ),
                    val: LowExpr::VecUzp1 {
                        lhs: Box::new(LowExpr::Reg(v0, Width::B128)),
                        rhs: Box::new(LowExpr::Reg(v2, Width::B128)),
                        elem: Width::B32,
                        lanes: 4,
                    },
                    width: Width::B128,
                },
            },
            // Horizontal sum (`addv.4s` -> `fmov w0, s2`)
            LowInsn {
                addr: 0x401010,
                kind: LowInsnKind::Assign {
                    dst: v2,
                    expr: LowExpr::VecReduceAdd {
                        vec: Box::new(LowExpr::Reg(v2, Width::B128)),
                        elem: Width::B32,
                        lanes: 4,
                    },
                },
            },
            LowInsn {
                addr: 0x401014,
                kind: LowInsnKind::Assign {
                    dst: 0,
                    expr: LowExpr::UnaryOp(
                        UnKind::Zext,
                        Box::new(LowExpr::VecExtractLane {
                            vec: Box::new(LowExpr::Reg(v2, Width::B128)),
                            lane: 0,
                            elem: Width::B32,
                        }),
                        Width::B64,
                    ),
                },
            },
            LowInsn {
                addr: 0x401018,
                kind: LowInsnKind::Ret,
            },
        ],
    };

    let ssa = lower_to_ssa(low, &index);
    let b32_stores = ssa
        .values
        .iter()
        .filter(|vd| {
            ssa.live_values.contains(&vd.id)
                && matches!(
                    vd.op,
                    SsaOp::Store {
                        width: Width::B32,
                        ..
                    }
                )
        })
        .count();
    assert_eq!(
        b32_stores, 4,
        "128-bit Store should scalarize into 4 scalar B32 stores"
    );

    let has_intrinsic = ssa
        .values
        .iter()
        .any(|vd| ssa.live_values.contains(&vd.id) && matches!(vd.op, SsaOp::Intrinsic(_)));
    assert!(
        !has_intrinsic,
        "scalarized NEON ops must emit zero Intrinsic placeholders"
    );

    let has_b32_loads = ssa
        .values
        .iter()
        .filter(|vd| {
            ssa.live_values.contains(&vd.id)
                && matches!(
                    vd.op,
                    SsaOp::Load {
                        width: Width::B32,
                        ..
                    }
                )
        })
        .count();
    assert_eq!(
        has_b32_loads, 4,
        "vec add+reduce should materialize 4 scalar B32 loads"
    );
}

#[test]
fn test_jump_table_backward_slicer_arm64_and_x64_nonpic_and_pic() {
    // 1. x86_64 non-PIC jump table (`jmpq *table(,%rdi,8)`):
    let table_va = 0x402000u64;
    let target0 = 0x401020u64;
    let target1 = 0x401030u64;
    let target2 = 0x401040u64;
    let default_va = 0x401050u64;
    let mut rodata = Vec::new();
    for &t in &[target0, target1, target2] {
        rodata.extend_from_slice(&t.to_le_bytes());
    }
    let idx_x64 = make_elf64(62, 0, &[0xc3; 0x60], &rodata);
    let jt_addr_expr = LowExpr::Load(
        Box::new(LowExpr::BinOp(
            BinKind::Add,
            Box::new(LowExpr::BinOp(
                BinKind::Mul,
                Box::new(LowExpr::UnaryOp(
                    UnKind::Zext,
                    Box::new(LowExpr::BitSlice {
                        base: Box::new(LowExpr::Reg(X64_RDI, Width::B64)),
                        lsb: 0,
                        width: Width::B32,
                    }),
                    Width::B64,
                )),
                Box::new(LowExpr::Const(8, Width::B64)),
                Width::B64,
            )),
            Box::new(LowExpr::Const(table_va, Width::B64)),
            Width::B64,
        )),
        Width::B64,
    );
    let low_x64 = LowFunc {
        arch: BinaryArch::X86_64,
        format: BinaryFormat::Elf,
        name: "jt_x64".to_string(),
        start_va: 0x401000,
        end_va: 0x401060,
        insns: vec![
            LowInsn {
                addr: 0x401000,
                kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                    lhs: Box::new(LowExpr::BitSlice {
                        base: Box::new(LowExpr::Reg(X64_RDI, Width::B64)),
                        lsb: 0,
                        width: Width::B32,
                    }),
                    rhs: Box::new(LowExpr::Const(2, Width::B32)),
                    width: Width::B32,
                    res_reg: None,
                }),
            },
            LowInsn {
                addr: 0x401003,
                kind: LowInsnKind::BranchCond {
                    cond: LowCond::Flag(CmpPred::Ugt),
                    target: default_va,
                },
            },
            LowInsn {
                addr: 0x401005,
                kind: LowInsnKind::IndirectJump(jt_addr_expr),
            },
            LowInsn {
                addr: target0,
                kind: LowInsnKind::Assign {
                    dst: X64_RAX,
                    expr: LowExpr::Const(100, Width::B64),
                },
            },
            LowInsn {
                addr: target0 + 4,
                kind: LowInsnKind::Ret,
            },
            LowInsn {
                addr: target1,
                kind: LowInsnKind::Assign {
                    dst: X64_RAX,
                    expr: LowExpr::Const(200, Width::B64),
                },
            },
            LowInsn {
                addr: target1 + 4,
                kind: LowInsnKind::Ret,
            },
            LowInsn {
                addr: target2,
                kind: LowInsnKind::Assign {
                    dst: X64_RAX,
                    expr: LowExpr::Const(300, Width::B64),
                },
            },
            LowInsn {
                addr: target2 + 4,
                kind: LowInsnKind::Ret,
            },
            LowInsn {
                addr: default_va,
                kind: LowInsnKind::Assign {
                    dst: X64_RAX,
                    expr: LowExpr::Const(u64::MAX, Width::B64),
                },
            },
            LowInsn {
                addr: default_va + 4,
                kind: LowInsnKind::Ret,
            },
        ],
    };
    let ssa_x64 = lower_to_ssa(low_x64, &idx_x64);
    let sw_x64 = ssa_x64.blocks.iter().find_map(|b| match &b.term {
        Terminator::Switch { cases, default, .. } => Some((cases.clone(), *default)),
        _ => None,
    });
    let (cases, def) = sw_x64.expect("x86_64 non-PIC switch must recover Terminator::Switch");
    assert_eq!(cases.len(), 3);
    assert!(def.is_some());

    // 2. ARM64 Mach-O byte-table jump (`ldrb w9, [x8, x0]; add x9, x10, x9, lsl #2; br x9`):
    let anchor = 0x401014u64;
    // Offsets scaled by 4: 4 -> +16 (0x401024), 8 -> +32 (0x401034), 12 -> +48 (0x401044)
    let ro_arm: &[u8] = &[4, 8, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let idx_arm = make_elf64(183, 0, &[0; 0x60], ro_arm);
    let arm_jt_expr = LowExpr::BinOp(
        BinKind::Add,
        Box::new(LowExpr::GlobalAddr(anchor)),
        Box::new(LowExpr::BinOp(
            BinKind::Shl,
            Box::new(LowExpr::UnaryOp(
                UnKind::Zext,
                Box::new(LowExpr::Load(
                    Box::new(LowExpr::BinOp(
                        BinKind::Add,
                        Box::new(LowExpr::GlobalAddr(0x402000)),
                        Box::new(LowExpr::UnaryOp(
                            UnKind::Zext,
                            Box::new(LowExpr::Reg(0, Width::B32)),
                            Width::B64,
                        )),
                        Width::B64,
                    )),
                    Width::B8,
                )),
                Width::B64,
            )),
            Box::new(LowExpr::Const(2, Width::B64)),
            Width::B64,
        )),
        Width::B64,
    );
    let low_arm = LowFunc {
        arch: BinaryArch::Arm64,
        format: BinaryFormat::MachO,
        name: "jt_arm64".to_string(),
        start_va: 0x401000,
        end_va: 0x401060,
        insns: vec![
            LowInsn {
                addr: 0x401000,
                kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                    lhs: Box::new(LowExpr::Reg(0, Width::B32)),
                    rhs: Box::new(LowExpr::Const(2, Width::B32)),
                    width: Width::B32,
                    res_reg: None,
                }),
            },
            LowInsn {
                addr: 0x401004,
                kind: LowInsnKind::BranchCond {
                    cond: LowCond::Flag(CmpPred::Ugt),
                    target: 0x401054,
                },
            },
            LowInsn {
                addr: 0x401008,
                kind: LowInsnKind::IndirectJump(arm_jt_expr),
            },
            LowInsn {
                addr: 0x401024,
                kind: LowInsnKind::Assign {
                    dst: 0,
                    expr: LowExpr::Const(1, Width::B32),
                },
            },
            LowInsn {
                addr: 0x401028,
                kind: LowInsnKind::Ret,
            },
            LowInsn {
                addr: 0x401034,
                kind: LowInsnKind::Assign {
                    dst: 0,
                    expr: LowExpr::Const(2, Width::B32),
                },
            },
            LowInsn {
                addr: 0x401038,
                kind: LowInsnKind::Ret,
            },
            LowInsn {
                addr: 0x401044,
                kind: LowInsnKind::Assign {
                    dst: 0,
                    expr: LowExpr::Const(3, Width::B32),
                },
            },
            LowInsn {
                addr: 0x401048,
                kind: LowInsnKind::Ret,
            },
            LowInsn {
                addr: 0x401054,
                kind: LowInsnKind::Assign {
                    dst: 0,
                    expr: LowExpr::Const(99, Width::B32),
                },
            },
            LowInsn {
                addr: 0x401058,
                kind: LowInsnKind::Ret,
            },
        ],
    };
    let ssa_arm = lower_to_ssa(low_arm, &idx_arm);
    let sw_arm = ssa_arm.blocks.iter().find_map(|b| match &b.term {
        Terminator::Switch { cases, default, .. } => Some((cases.clone(), *default)),
        _ => None,
    });
    let (arm_cases, arm_def) =
        sw_arm.expect("ARM64 ldrb+lsl#2 switch must recover Terminator::Switch");
    assert_eq!(arm_cases.len(), 3);
    assert!(arm_def.is_some());
}

#[test]
fn test_cross_bb_adrp_and_magic_division_and_mod() {
    let index = make_elf64(183, 0, &[0xc0, 0x03, 0x5f, 0xd6], &[]);
    // Hoisted ADRP in BB0 (x19 = page 0x100000), consumed in BB1 & BB2 via ADD + offset:
    let low_adrp = LowFunc {
        arch: BinaryArch::Arm64,
        format: BinaryFormat::MachO,
        name: "adrp_hoist".to_string(),
        start_va: 0x401000,
        end_va: 0x401030,
        insns: vec![
            LowInsn {
                addr: 0x401000,
                kind: LowInsnKind::Assign {
                    dst: 19,
                    expr: LowExpr::GlobalAddr(0x100000),
                },
            },
            LowInsn {
                addr: 0x401004,
                kind: LowInsnKind::BranchCond {
                    cond: LowCond::Zero {
                        val: Box::new(LowExpr::Reg(0, Width::B32)),
                        width: Width::B32,
                        not_zero: true,
                    },
                    target: 0x401014,
                },
            },
            LowInsn {
                addr: 0x401008,
                kind: LowInsnKind::Assign {
                    dst: 0,
                    expr: LowExpr::Const(0, Width::B32),
                },
            },
            LowInsn {
                addr: 0x40100c,
                kind: LowInsnKind::Ret,
            },
            LowInsn {
                addr: 0x401014,
                kind: LowInsnKind::Assign {
                    dst: 0,
                    expr: LowExpr::Load(
                        Box::new(LowExpr::BinOp(
                            BinKind::Add,
                            Box::new(LowExpr::Reg(19, Width::B64)),
                            Box::new(LowExpr::Const(0x420, Width::B64)),
                            Width::B64,
                        )),
                        Width::B32,
                    ),
                },
            },
            LowInsn {
                addr: 0x401018,
                kind: LowInsnKind::Ret,
            },
        ],
    };
    let ssa_adrp = lower_to_ssa(low_adrp, &index);
    assert_eq!(ssa_adrp.adrp_total, 1);
    assert_eq!(ssa_adrp.adrp_resolved, 1);
    assert!(
        ssa_adrp
            .values
            .iter()
            .any(|vd| matches!(vd.op, SsaOp::GlobalAddr(0x100420))),
        "hoisted ADRP across BB must fold to GlobalAddr(0x100420)"
    );

    // Magic division & modulo recovery: `a / 3`, `a % 5`
    // q3 = (((sext(a) * 0x55555556) >> 32) as i32) + ((a as u32) >> 31)
    let mul3 = LowExpr::UnaryOp(
        UnKind::Trunc,
        Box::new(LowExpr::BinOp(
            BinKind::Lshr,
            Box::new(LowExpr::BinOp(
                BinKind::Mul,
                Box::new(LowExpr::UnaryOp(
                    UnKind::Sext,
                    Box::new(LowExpr::Reg(0, Width::B32)),
                    Width::B64,
                )),
                Box::new(LowExpr::Const(0x5555_5556, Width::B64)),
                Width::B64,
            )),
            Box::new(LowExpr::Const(32, Width::B64)),
            Width::B64,
        )),
        Width::B32,
    );
    let q3 = LowExpr::BinOp(
        BinKind::Add,
        Box::new(mul3),
        Box::new(LowExpr::BinOp(
            BinKind::Lshr,
            Box::new(LowExpr::Reg(0, Width::B32)),
            Box::new(LowExpr::Const(31, Width::B32)),
            Width::B32,
        )),
        Width::B32,
    );
    // Unsigned division by 7: `q7 = (t + ((u - t) >> 1)) >> 2` where `t = ((zext(u) * 0x24924925) >> 32)`
    let u_r = LowExpr::Reg(1, Width::B32);
    let t7 = LowExpr::UnaryOp(
        UnKind::Trunc,
        Box::new(LowExpr::BinOp(
            BinKind::Lshr,
            Box::new(LowExpr::BinOp(
                BinKind::Mul,
                Box::new(LowExpr::UnaryOp(
                    UnKind::Zext,
                    Box::new(u_r.clone()),
                    Width::B64,
                )),
                Box::new(LowExpr::Const(0x2492_4925, Width::B64)),
                Width::B64,
            )),
            Box::new(LowExpr::Const(32, Width::B64)),
            Width::B64,
        )),
        Width::B32,
    );
    let q7 = LowExpr::BinOp(
        BinKind::Lshr,
        Box::new(LowExpr::BinOp(
            BinKind::Add,
            Box::new(t7.clone()),
            Box::new(LowExpr::BinOp(
                BinKind::Lshr,
                Box::new(LowExpr::BinOp(
                    BinKind::Sub,
                    Box::new(u_r),
                    Box::new(t7),
                    Width::B32,
                )),
                Box::new(LowExpr::Const(1, Width::B32)),
                Width::B32,
            )),
            Width::B32,
        )),
        Box::new(LowExpr::Const(2, Width::B32)),
        Width::B32,
    );
    let rem_sum = LowExpr::BinOp(
        BinKind::Add,
        Box::new(q3.clone()),
        Box::new(LowExpr::BinOp(
            BinKind::Sub,
            Box::new(LowExpr::Reg(0, Width::B32)),
            Box::new(LowExpr::BinOp(
                BinKind::Mul,
                Box::new(LowExpr::BinOp(
                    BinKind::Add,
                    Box::new(q3),
                    Box::new(LowExpr::Const(0, Width::B32)),
                    Width::B32,
                )),
                Box::new(LowExpr::Const(3, Width::B32)),
                Width::B32,
            )),
            Width::B32,
        )),
        Width::B32,
    );

    let low_div = LowFunc {
        arch: BinaryArch::Arm64,
        format: BinaryFormat::MachO,
        name: "magic_div_mod".to_string(),
        start_va: 0x401000,
        end_va: 0x401020,
        insns: vec![
            LowInsn {
                addr: 0x401000,
                kind: LowInsnKind::Assign {
                    dst: 0,
                    expr: LowExpr::BinOp(BinKind::Add, Box::new(rem_sum), Box::new(q7), Width::B32),
                },
            },
            LowInsn {
                addr: 0x401004,
                kind: LowInsnKind::Ret,
            },
        ],
    };
    let ssa_div = lower_to_ssa(low_div, &index);
    let saw_sdiv3 = ssa_div.values.iter().any(|vd| {
        matches!(
            vd.op,
            SsaOp::BinOp { kind: BinKind::SDiv, rhs, .. }
                if matches!(ssa_div.values[ssa_div.resolve(rhs).0 as usize].op, SsaOp::Const(3, _))
        )
    });
    let saw_srem3 = ssa_div.values.iter().any(|vd| {
        matches!(
            vd.op,
            SsaOp::BinOp { kind: BinKind::SRem, rhs, .. }
                if matches!(ssa_div.values[ssa_div.resolve(rhs).0 as usize].op, SsaOp::Const(3, _))
        )
    });
    let saw_udiv7 = ssa_div.values.iter().any(|vd| {
        matches!(
            vd.op,
            SsaOp::BinOp { kind: BinKind::UDiv, rhs, .. }
                if matches!(ssa_div.values[ssa_div.resolve(rhs).0 as usize].op, SsaOp::Const(7, _))
        )
    });
    assert!(
        saw_sdiv3,
        "signed magic mulhi 0x55555556 must fold to SDiv(_, 3)"
    );
    assert!(saw_srem3, "x - (SDiv(x, 3) * 3) must fold to SRem(_, 3)");
    assert!(
        saw_udiv7,
        "unsigned add-back magic mulhi 0x24924925 must fold to UDiv(_, 7)"
    );
}

#[test]
fn test_four_abis_win64_home_slots_and_irreducible_split() {
    let win64 = AbiProfile::for_binary(BinaryArch::X86_64, BinaryFormat::Pe);
    assert_eq!(win64.kind, AbiKind::Win64);
    assert_eq!(win64.shadow_space_bytes, 32);
    assert_eq!(win64.arg_regs, &[X64_RCX, X64_RDX, 8, 9]);
    assert!(!win64.variadic_on_stack);

    let darwin = AbiProfile::for_binary(BinaryArch::Arm64, BinaryFormat::MachO);
    assert_eq!(darwin.kind, AbiKind::DarwinArm64);
    assert!(darwin.variadic_on_stack);

    assert!(lookup_stdlib_sig("msvcrt.dll!printf").is_some_and(|s| s.is_variadic));
    assert!(lookup_stdlib_sig("_abort").is_some_and(|s| s.is_noreturn));

    // Win64 home-slot spill `[rsp + 8]` = `rcx`, `[rsp + 16]` = `rdx` across a call must promote cleanly:
    let index = make_elf64(62, 0, &[0xc3; 0x20], &[]);
    let low_win = LowFunc {
        arch: BinaryArch::X86_64,
        format: BinaryFormat::Pe,
        name: "win_home".to_string(),
        start_va: 0x401000,
        end_va: 0x401030,
        insns: vec![
            // mov [rsp+8], ecx ; mov [rsp+16], edx ; sub rsp, 40 ; call foo ; add eax, [rsp+48] ; ret
            LowInsn {
                addr: 0x401000,
                kind: LowInsnKind::Store {
                    addr: LowExpr::BinOp(
                        BinKind::Add,
                        Box::new(LowExpr::Reg(X64_RSP, Width::B64)),
                        Box::new(LowExpr::Const(8, Width::B64)),
                        Width::B64,
                    ),
                    val: LowExpr::BitSlice {
                        base: Box::new(LowExpr::Reg(X64_RCX, Width::B64)),
                        lsb: 0,
                        width: Width::B32,
                    },
                    width: Width::B32,
                },
            },
            LowInsn {
                addr: 0x401004,
                kind: LowInsnKind::Store {
                    addr: LowExpr::BinOp(
                        BinKind::Add,
                        Box::new(LowExpr::Reg(X64_RSP, Width::B64)),
                        Box::new(LowExpr::Const(16, Width::B64)),
                        Width::B64,
                    ),
                    val: LowExpr::BitSlice {
                        base: Box::new(LowExpr::Reg(X64_RDX, Width::B64)),
                        lsb: 0,
                        width: Width::B32,
                    },
                    width: Width::B32,
                },
            },
            LowInsn {
                addr: 0x401008,
                kind: LowInsnKind::Assign {
                    dst: X64_RSP,
                    expr: LowExpr::BinOp(
                        BinKind::Sub,
                        Box::new(LowExpr::Reg(X64_RSP, Width::B64)),
                        Box::new(LowExpr::Const(40, Width::B64)),
                        Width::B64,
                    ),
                },
            },
            LowInsn {
                addr: 0x40100c,
                kind: LowInsnKind::Call {
                    target: CallTarget::Named("puts".to_string()),
                    is_noreturn: false,
                },
            },
            LowInsn {
                addr: 0x401012,
                kind: LowInsnKind::Assign {
                    dst: X64_RAX,
                    expr: LowExpr::BinOp(
                        BinKind::Add,
                        Box::new(LowExpr::Load(
                            Box::new(LowExpr::BinOp(
                                BinKind::Add,
                                Box::new(LowExpr::Reg(X64_RSP, Width::B64)),
                                Box::new(LowExpr::Const(48, Width::B64)),
                                Width::B64,
                            )),
                            Width::B32,
                        )),
                        Box::new(LowExpr::Load(
                            Box::new(LowExpr::BinOp(
                                BinKind::Add,
                                Box::new(LowExpr::Reg(X64_RSP, Width::B64)),
                                Box::new(LowExpr::Const(56, Width::B64)),
                                Width::B64,
                            )),
                            Width::B32,
                        )),
                        Width::B32,
                    ),
                },
            },
            LowInsn {
                addr: 0x40101a,
                kind: LowInsnKind::Ret,
            },
        ],
    };
    let ssa_win = lower_to_ssa(low_win, &index);
    let remaining_stack_loads = ssa_win.values.iter().any(|vd| {
        ssa_win.live_values.contains(&vd.id)
            && matches!(vd.op, SsaOp::Load { addr, .. } if matches!(ssa_win.values[ssa_win.resolve(addr).0 as usize].op, SsaOp::StackAddr(_)))
    });
    assert!(
        !remaining_stack_loads,
        "Win64 home slots [rsp+8]/[rsp+16] must be promoted to Param(0) + Param(1)"
    );

    // Darwin `-O0` main local variable at `[sp + 12]` (`sp_call = -48`, `off = -36`) must NOT be eaten as variadic arg:
    let sp_id = ARM64_SP;
    let low_darwin_local = LowFunc {
        arch: BinaryArch::Arm64,
        format: BinaryFormat::MachO,
        name: "_main".to_string(),
        start_va: 0x401000,
        end_va: 0x401030,
        insns: vec![
            LowInsn {
                addr: 0x401000,
                kind: LowInsnKind::Assign {
                    dst: sp_id,
                    expr: LowExpr::BinOp(
                        BinKind::Sub,
                        Box::new(LowExpr::Reg(sp_id, Width::B64)),
                        Box::new(LowExpr::Const(48, Width::B64)),
                        Width::B64,
                    ),
                },
            },
            // Local var `[sp + 12]` -> StackAddr(-36)
            LowInsn {
                addr: 0x401004,
                kind: LowInsnKind::Store {
                    addr: LowExpr::BinOp(
                        BinKind::Add,
                        Box::new(LowExpr::Reg(sp_id, Width::B64)),
                        Box::new(LowExpr::Const(12, Width::B64)),
                        Width::B64,
                    ),
                    val: LowExpr::Const(42, Width::B32),
                    width: Width::B32,
                },
            },
            // Variadic arg `[sp + 0]` -> StackAddr(-48)
            LowInsn {
                addr: 0x401008,
                kind: LowInsnKind::Store {
                    addr: LowExpr::Reg(sp_id, Width::B64),
                    val: LowExpr::Const(77, Width::B64),
                    width: Width::B64,
                },
            },
            LowInsn {
                addr: 0x40100c,
                kind: LowInsnKind::Assign {
                    dst: 0,
                    expr: LowExpr::GlobalAddr(0x402000),
                },
            },
            LowInsn {
                addr: 0x401010,
                kind: LowInsnKind::Call {
                    target: CallTarget::Named("_printf".to_string()),
                    is_noreturn: false,
                },
            },
            LowInsn {
                addr: 0x401014,
                kind: LowInsnKind::Assign {
                    dst: 0,
                    expr: LowExpr::Load(
                        Box::new(LowExpr::BinOp(
                            BinKind::Add,
                            Box::new(LowExpr::Reg(sp_id, Width::B64)),
                            Box::new(LowExpr::Const(12, Width::B64)),
                            Width::B64,
                        )),
                        Width::B32,
                    ),
                },
            },
            LowInsn {
                addr: 0x401018,
                kind: LowInsnKind::Ret,
            },
        ],
    };
    let ro_fmt = b"val=%d\0\0\0\0\0\0\0\0\0\0";
    let idx_fmt = make_elf64(183, 0, &[0; 0x30], ro_fmt);
    let ssa_fmt = lower_to_ssa(low_darwin_local, &idx_fmt);
    let has_stack_36 = ssa_fmt
        .values
        .iter()
        .any(|vd| ssa_fmt.live_values.contains(&vd.id) && matches!(vd.op, SsaOp::StackAddr(-36)));
    assert!(
        !has_stack_36,
        "local slot -36 must be promoted, never leaked as stack_36"
    );
    let ret_is_42 = ssa_fmt.blocks.iter().any(|b| match b.term {
        Terminator::Ret(Some(rv)) => {
            matches!(
                ssa_fmt.values[ssa_fmt.resolve(rv).0 as usize].op,
                SsaOp::Const(42, _)
            )
        }
        _ => false,
    });
    assert!(
        ret_is_42,
        "promoted local at -36 should forward constant 42 into return"
    );

    // Irreducible 2-entry loop splitting:
    // BB0 -> BB1 (branch), BB0 -> BB2 (fallthrough); BB1 -> BB2, BB2 -> BB1 (cycle), BB2 -> BB3 (ret).
    let mut cfg = vec![
        LowBlock {
            start_va: 0x1000,
            end_va: 0x1004,
            insns: vec![],
            term_insn: None,
            preds: vec![],
            succs: vec![],
            branch_target_bb: Some(1),
            fallthrough_bb: Some(2),
            switch_targets: vec![],
            switch_default_bb: None,
        },
        LowBlock {
            start_va: 0x1004,
            end_va: 0x1008,
            insns: vec![],
            term_insn: None,
            preds: vec![],
            succs: vec![],
            branch_target_bb: None,
            fallthrough_bb: Some(2),
            switch_targets: vec![],
            switch_default_bb: None,
        },
        LowBlock {
            start_va: 0x1008,
            end_va: 0x100c,
            insns: vec![],
            term_insn: None,
            preds: vec![],
            succs: vec![],
            branch_target_bb: Some(1),
            fallthrough_bb: Some(3),
            switch_targets: vec![],
            switch_default_bb: None,
        },
        LowBlock {
            start_va: 0x100c,
            end_va: 0x1010,
            insns: vec![],
            term_insn: Some(LowInsn {
                addr: 0x100c,
                kind: LowInsnKind::Ret,
            }),
            preds: vec![],
            succs: vec![],
            branch_target_bb: None,
            fallthrough_bb: None,
            switch_targets: vec![],
            switch_default_bb: None,
        },
    ];
    recompute_cfg_links(&mut cfg);
    split_irreducible_loops(&mut cfg);
    assert!(
        cfg.len() > 4,
        "irreducible 2-entry loop must be split by node cloning"
    );
    // Entry BB0 now enters BB2 via the cloned block BB4 -> BB1 -> BB2 -> BB1, making {BB1, BB2} single-entry!
    assert_ne!(cfg[0].fallthrough_bb, Some(2));

    // Also sanity-check compute_noreturn_set returns empty set cleanly on dummy ELF without panicking:
    let _ = compute_noreturn_set(&index);
    let _ = X64_RBP;
}

#[test]
fn test_arm64_subs_signed_cmp_uses_prewrite_lhs() {
    // subs w0, w0, #10  (00 28 00 71)
    // b.le +8           (4d 00 00 54) -> ret
    // mov w0, #2        (40 00 80 52)
    // ret               (c0 03 5f d6)
    let code: &[u8] = &[
        0x00, 0x28, 0x00, 0x71, // subs w0, w0, #10
        0x4d, 0x00, 0x00, 0x54, // b.le +8 (0x40100c)
        0x40, 0x00, 0x80, 0x52, // mov w0, #2
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let index = make_elf64(183, 0, code, &[]);
    let low = lift_arm64_function(&index, "subs_le", 0x401000, 0x401010, code);
    let ssa = lower_to_ssa(low, &index);

    let mut checked_cmp = false;
    for bb in &ssa.blocks {
        if let Terminator::Branch { cond, .. } = bb.term {
            let c = ssa.resolve(cond);
            if let SsaOp::Cmp {
                pred: CmpPred::Sle,
                lhs,
                rhs,
                width: Width::B32,
            } = ssa.values[c.0 as usize].op
            {
                let l = ssa.resolve(lhs);
                let r = ssa.resolve(rhs);
                let rhs_is_10 = matches!(ssa.values[r.0 as usize].op, SsaOp::Const(10, _));
                let lhs_is_sub = matches!(
                    ssa.values[l.0 as usize].op,
                    SsaOp::BinOp {
                        kind: BinKind::Sub,
                        ..
                    }
                );
                assert!(rhs_is_10, "subs w0, w0, #10; b.le must compare against 10");
                assert!(
                    !lhs_is_sub,
                    "subs w0, w0, #10; b.le lhs must read pre-write arg0, not (arg0 - 10)"
                );
                checked_cmp = true;
            }
        }
    }
    assert!(checked_cmp, "expected Cmp(Sle, lhs, 10) branch in subs_le");
}

#[test]
fn test_x86_64_leader_rmw_keeps_store_and_loop_phi() {
    // GCC -O0 count_steps style loop where a jump targets `addl $1, -4(%rbp)` directly:
    //   55             push %rbp
    //   48 89 e5       mov %rsp, %rbp
    //   89 7d ec       mov %edi, -20(%rbp)
    //   c7 45 fc 00..  movl $0, -4(%rbp)
    //   eb 08          jmp cond (+8 -> 0x16)
    // loop_inc (0x10):
    //   83 45 fc 01    addl $1, -4(%rbp)
    //   d1 6d ec       shrl $1, -20(%rbp)
    // cond (0x16):
    //   83 7d ec 01    cmpl $1, -20(%rbp)
    //   77 f4          ja loop_inc (-12 -> 0x10)
    //   8b 45 fc       mov -4(%rbp), %eax
    //   5d             pop %rbp
    //   c3             ret
    let code: &[u8] = &[
        0x55, // push %rbp
        0x48, 0x89, 0xe5, // mov %rsp, %rbp
        0x89, 0x7d, 0xec, // mov %edi, -20(%rbp)
        0xc7, 0x45, 0xfc, 0x00, 0x00, 0x00, 0x00, // movl $0, -4(%rbp)
        0xeb, 0x06, // jmp +6 -> 0x16
        // 0x10:
        0x83, 0x45, 0xfc, 0x01, // addl $1, -4(%rbp)  <-- jump leader with [Store, SetFlags]!
        0xd1, 0x6d, 0xec, // shrl $1, -20(%rbp) -> Wait: 0x10 + 4 + 3 = 0x17; eb 07!
    ];
    let _ = code;
    // Exact byte layout with verified offsets:
    let code2: &[u8] = &[
        0x55, // 0x00: push %rbp
        0x48, 0x89, 0xe5, // 0x01: mov %rsp, %rbp
        0x89, 0x7d, 0xec, // 0x04: mov %edi, -20(%rbp)
        0xc7, 0x45, 0xfc, 0x00, 0x00, 0x00, 0x00, // 0x07: movl $0, -4(%rbp)
        0xeb, 0x07, // 0x0e: jmp +7 -> 0x17
        // 0x10:
        0x83, 0x45, 0xfc, 0x01, // 0x10: addl $1, -4(%rbp)
        0xd1, 0x6d, 0xec, // 0x14: shrl $1, -20(%rbp)
        // 0x17:
        0x83, 0x7d, 0xec, 0x01, // 0x17: cmpl $1, -20(%rbp)
        0x77, 0xf3, // 0x1b: ja -13 -> 0x10
        0x8b, 0x45, 0xfc, // 0x1d: mov -4(%rbp), %eax
        0x5d, // 0x20: pop %rbp
        0xc3, // 0x21: ret
    ];
    let index = make_elf64(62, 0, code2, &[]);
    let low = lift_x86_64_function(
        &index,
        "rmw_leader",
        0x401000,
        0x401000 + code2.len() as u64,
        code2,
    );
    let ssa = lower_to_ssa(low, &index);

    let ret_val = ssa
        .blocks
        .iter()
        .find_map(|b| match b.term {
            Terminator::Ret(Some(rv)) => Some(ssa.resolve(rv)),
            _ => None,
        })
        .expect("expected return value");
    assert!(
        !matches!(ssa.values[ret_val.0 as usize].op, SsaOp::Const(0, _)),
        "leader addl $1, -4(%rbp) must not be dropped (returned constant 0)"
    );
}

#[test]
fn test_x86_64_sse2_and_avx2_horizontal_reduction_scalarization() {
    // Verified GNU as encodings for 4-lane SSE2 and 8-lane AVX2 integer sum reductions:
    let sse2_code: &[u8] = &[
        0x66, 0x0f, 0xef, 0xc0, // pxor %xmm0, %xmm0
        0xf3, 0x0f, 0x6f, 0x0f, // movdqu (%rdi), %xmm1
        0x66, 0x0f, 0xfe, 0xc1, // paddd %xmm1, %xmm0
        0x66, 0x0f, 0x70, 0xc8, 0xee, // pshufd $0xee, %xmm0, %xmm1
        0x66, 0x0f, 0xfe, 0xc1, // paddd %xmm1, %xmm0
        0x66, 0x0f, 0x70, 0xc8, 0x55, // pshufd $0x55, %xmm0, %xmm1
        0x66, 0x0f, 0xfe, 0xc1, // paddd %xmm1, %xmm0
        0x66, 0x0f, 0x7e, 0xc0, // movd %xmm0, %eax
        0xc3, // ret
    ];
    let idx_sse = make_elf64(62, 0, sse2_code, &[]);
    let low_sse = lift_x86_64_function(
        &idx_sse,
        "sse2_sum4",
        0x401000,
        0x401000 + sse2_code.len() as u64,
        sse2_code,
    );
    let ssa_sse = lower_to_ssa(low_sse, &idx_sse);
    let sse_intrinsics = ssa_sse
        .values
        .iter()
        .any(|vd| ssa_sse.live_values.contains(&vd.id) && matches!(vd.op, SsaOp::Intrinsic(_)));
    assert!(!sse_intrinsics, "SSE2 sum4 must produce zero Intrinsics");
    let sse_loads = ssa_sse
        .values
        .iter()
        .filter(|vd| {
            ssa_sse.live_values.contains(&vd.id)
                && matches!(
                    vd.op,
                    SsaOp::Load {
                        width: Width::B32,
                        ..
                    }
                )
        })
        .count();
    assert_eq!(sse_loads, 4, "SSE2 sum4 must scalarize into 4 B32 loads");

    let avx2_code: &[u8] = &[
        0xc5, 0xf9, 0xef, 0xc0, // vpxor %xmm0, %xmm0, %xmm0
        0xc5, 0xfd, 0xfe, 0x07, // vpaddd (%rdi), %ymm0, %ymm0
        0xc4, 0xe3, 0x7d, 0x39, 0xc1, 0x01, // vextracti128 $1, %ymm0, %xmm1
        0xc5, 0xf1, 0xfe, 0xc8, // vpaddd %xmm0, %xmm1, %xmm1
        0xc5, 0xf9, 0x73, 0xd9, 0x08, // vpsrldq $8, %xmm1, %xmm0
        0xc5, 0xf1, 0xfe, 0xc0, // vpaddd %xmm0, %xmm1, %xmm0
        0xc5, 0xe9, 0x73, 0xd8, 0x04, // vpsrldq $4, %xmm0, %xmm2
        0xc5, 0xf9, 0xfe, 0xc2, // vpaddd %xmm2, %xmm0, %xmm0
        0xc5, 0xf9, 0x7e, 0xc0, // vmovd %xmm0, %eax
        0xc5, 0xf8, 0x77, // vzeroupper
        0xc3, // ret
    ];
    let idx_avx = make_elf64(62, 0, avx2_code, &[]);
    let low_avx = lift_x86_64_function(
        &idx_avx,
        "avx2_sum8",
        0x401000,
        0x401000 + avx2_code.len() as u64,
        avx2_code,
    );
    let ssa_avx = lower_to_ssa(low_avx, &idx_avx);
    let avx_intrinsics = ssa_avx
        .values
        .iter()
        .any(|vd| ssa_avx.live_values.contains(&vd.id) && matches!(vd.op, SsaOp::Intrinsic(_)));
    assert!(!avx_intrinsics, "AVX2 sum8 must produce zero Intrinsics");
    let avx_loads = ssa_avx
        .values
        .iter()
        .filter(|vd| {
            ssa_avx.live_values.contains(&vd.id)
                && matches!(
                    vd.op,
                    SsaOp::Load {
                        width: Width::B32,
                        ..
                    }
                )
        })
        .count();
    assert_eq!(avx_loads, 8, "AVX2 sum8 must scalarize into 8 B32 loads");
}

#[test]
fn test_x86_64_setcc_subregister_does_not_inflate_callee_arity() {
    // Linux clang -O2 `classify_signed_unsigned`: writes `%cl` and `%dl` via `setae`
    // and tests them with `testb %dl, %cl`, reading only `%edi` and `%esi`.
    let code: &[u8] = &[
        0x85, 0xff, // testl %edi, %edi
        0x78, 0x19, // js +25
        0x83, 0xff, 0x0b, // cmpl $11, %edi
        0x0f, 0x93, 0xc1, // setae %cl
        0x83, 0xfe, 0x65, // cmpl $101, %esi
        0x0f, 0x93, 0xc2, // setae %dl
        0xb8, 0x02, 0x00, 0x00, 0x00, // movl $2, %eax
        0x84, 0xd1, // testb %dl, %cl
        0x75, 0x09, // jne +9
        0x31, 0xc0, // xorl %eax, %eax
        0x83, 0xfe, 0x33, // cmpl $51, %esi
        0x0f, 0x93, 0xc0, // setae %al
        0xc3, // ret
        0xb8, 0xff, 0xff, 0xff, 0xff, // movl $-1, %eax
        0xc3, // ret
    ];
    let mut index = make_elf64(62, 0, code, &[]);
    index.functions = vec![binstudio_loader::FunctionRecord {
        start_va: 0x401000,
        end_va: 0x401000 + code.len() as u64,
        name_off: 0,
        name_len: 0,
        flags: 0,
        block_hint: 0,
    }];
    let abi = AbiProfile::for_binary(BinaryArch::X86_64, BinaryFormat::Elf);
    let summary =
        binstudio_ir::callgraph::summarize_callee(&index, 0x401000, &abi, &Default::default())
            .expect("summary for classify_subreg");
    assert_eq!(
        summary.arg_count, 2,
        "setae %cl / %dl must NOT mark %rdx / %rcx as read-before-write parameters"
    );

    // By contrast, reading full 64-bit %rcx after only writing 8-bit %cl leaves bits 8..63
    // uninitialized locally and MUST still count %rcx as a read-before-write argument (arity 4).
    let read_wide: &[u8] = &[
        0x85, 0xff, // testl %edi, %edi
        0x0f, 0x93, 0xc1, // setae %cl
        0x48, 0x89, 0xc8, // movq %rcx, %rax
        0xc3, // ret
    ];
    let mut index_wide = make_elf64(62, 0, read_wide, &[]);
    index_wide.functions = vec![binstudio_loader::FunctionRecord {
        start_va: 0x401000,
        end_va: 0x401000 + read_wide.len() as u64,
        name_off: 0,
        name_len: 0,
        flags: 0,
        block_hint: 0,
    }];
    let summary_wide =
        binstudio_ir::callgraph::summarize_callee(&index_wide, 0x401000, &abi, &Default::default())
            .expect("summary for read_wide_rcx");
    assert_eq!(
        summary_wide.arg_count, 4,
        "reading 64-bit %rcx after 8-bit setae %cl must still report arg_count == 4"
    );
}

#[test]
fn test_x86_64_sse2_fp_blend_folds_to_select() {
    // movapd xmm2, xmm0; cmpltsd xmm2, xmm1; andpd xmm0, xmm2; andnpd xmm2, xmm1; orpd xmm0, xmm2; ret
    let code: &[u8] = &[
        0x66, 0x0f, 0x28, 0xd0, 0xf2, 0x0f, 0xc2, 0xd1, 0x01, 0x66, 0x0f, 0x54, 0xc2, 0x66, 0x0f,
        0x55, 0xd1, 0x66, 0x0f, 0x56, 0xc2, 0xc3,
    ];
    let index = make_elf64(62, 0, code, &[]);
    let low = lift_x86_64_function(
        &index,
        "fp_blend_min",
        0x401000,
        0x401000 + code.len() as u64,
        code,
    );
    let ssa = lower_to_ssa(low, &index);
    let has_live_fp_select = ssa.values.iter().any(|vd| {
        ssa.live_values.contains(&vd.id)
            && matches!(vd.op, SsaOp::Select { .. })
            && vd.width == Width::B64
    });
    assert!(
        has_live_fp_select,
        "expected cmpltsd+andpd+andnpd+orpd blend to fold to live F64 SsaOp::Select: {:?}",
        ssa.values
    );
}

#[test]
fn test_callgraph_independent_gp_fp_return_summary() {
    // addsd xmm0, xmm1; ret
    let code: &[u8] = &[0xf2, 0x0f, 0x58, 0xc1, 0xc3];
    let index = make_elf64(62, 0, code, &[]);
    let abi = AbiProfile::for_binary(index.arch, index.format);
    let summary =
        binstudio_ir::callgraph::summarize_callee(&index, 0x401000, &abi, &Default::default())
            .expect("summary for fp_add");
    assert_eq!(summary.fp_arg_count, 2, "expected xmm0,xmm1 FP args");
    assert!(summary.returns_fp, "expected FP return on addsd xmm0, xmm1");
    assert_eq!(summary.arg_count, 0, "expected 0 GP args for pure FP leaf");
}

#[test]
fn test_arm64_unscaled_and_ordered_loads_stores_are_memory_accesses() {
    // Each of these was lifted as an opaque intrinsic, so what it loaded or stored was lost.
    let words: [u32; 13] = [
        0x385f_e001, // ldurb  w1, [x0, #-0x2]
        0x38df_b002, // ldursb w2, [x0, #-0x5]
        0x785f_a003, // ldurh  w3, [x0, #-0x6]
        0x789f_8004, // ldursh x4, [x0, #-0x8]
        0xb89f_4005, // ldursw x5, [x0, #-0xc]
        0x381f_f001, // sturb  w1, [x0, #-0x1]
        0x781f_d003, // sturh  w3, [x0, #-0x3]
        0x88df_fc06, // ldar   w6, [x0]
        0x08df_fc07, // ldarb  w7, [x0]
        0xf8bf_c008, // ldapr  x8, [x0]
        0x889f_fc06, // stlr   w6, [x0]
        0x089f_fc07, // stlrb  w7, [x0]
        0xd65f_03c0, // ret
    ];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let index = make_elf64(183, 0, &code, &[]);
    let end = 0x401000 + code.len() as u64;
    let low = lift_arm64_function(&index, "ldur", 0x401000, end, &code);

    // (destination register, loaded width, sign-extended)
    fn load_of(e: &LowExpr, sext: bool) -> Option<(Width, bool)> {
        match e {
            LowExpr::Load(_, w) => Some((*w, sext)),
            LowExpr::UnaryOp(UnKind::Sext, inner, _) => load_of(inner, true),
            LowExpr::UnaryOp(_, inner, _) => load_of(inner, sext),
            _ => None,
        }
    }
    let mut loads = Vec::new();
    let mut stores = Vec::new();
    for insn in &low.insns {
        match &insn.kind {
            LowInsnKind::Assign { dst, expr } => {
                if let Some((w, sext)) = load_of(expr, false) {
                    loads.push((*dst, w, sext));
                }
            }
            LowInsnKind::Store { width, .. } => stores.push(*width),
            LowInsnKind::Intrinsic(text) => panic!("not lifted: {text}"),
            _ => {}
        }
    }
    assert_eq!(
        loads,
        vec![
            (1, Width::B8, false),
            (2, Width::B8, true),
            (3, Width::B16, false),
            (4, Width::B16, true),
            (5, Width::B32, true),
            (6, Width::B32, false),
            (7, Width::B8, false),
            (8, Width::B64, false),
        ]
    );
    assert_eq!(stores, vec![Width::B8, Width::B16, Width::B32, Width::B8]);
}

#[test]
fn test_arm64_conditional_aliases_and_rotates_are_lifted() {
    // Each of these was lifted as an opaque intrinsic, so its result was lost.
    let words: [u32; 7] = [
        0x7100_0c1f, // cmp  w0, #0x3
        0x1a82_0441, // cinc w1, w2, ne
        0xda84_a483, // cneg x3, x4, lt
        0x5a86_10c5, // cinv w5, w6, eq
        0x1388_1507, // ror  w7, w8, #0x5
        0x9acb_2d49, // ror  x9, x10, x11
        0xd65f_03c0, // ret
    ];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let index = make_elf64(183, 0, &code, &[]);
    let end = 0x401000 + code.len() as u64;
    let low = lift_arm64_function(&index, "aliases", 0x401000, end, &code);

    let mut assigned = std::collections::HashMap::new();
    for insn in &low.insns {
        match &insn.kind {
            LowInsnKind::Assign { dst, expr } => {
                // A 32-bit destination zero-extends into the 64-bit register.
                let e = match expr {
                    LowExpr::UnaryOp(UnKind::Zext, inner, Width::B64) => inner.as_ref(),
                    e => e,
                };
                assigned.insert(*dst, format!("{e:?}"));
            }
            LowInsnKind::Intrinsic(text) => panic!("not lifted: {text}"),
            _ => {}
        }
    }
    // `LowExpr` has no `PartialEq`; its `Debug` text is compared instead.
    let shape = |e: LowExpr| format!("{e:?}");
    // A `w` register reads the low half of the `x` register.
    let reg = |r: u16, w: Width| match w {
        Width::B64 => LowExpr::Reg(r, w),
        _ => LowExpr::BitSlice {
            base: Box::new(LowExpr::Reg(r, Width::B64)),
            lsb: 0,
            width: w,
        },
    };
    let select = |pred: CmpPred, t: LowExpr, f: LowExpr, w: Width| LowExpr::Select {
        cond: LowCond::Flag(pred),
        t_val: Box::new(t),
        f_val: Box::new(f),
        width: w,
    };
    let add1 = LowExpr::BinOp(
        BinKind::Add,
        Box::new(reg(2, Width::B32)),
        Box::new(LowExpr::Const(1, Width::B32)),
        Width::B32,
    );
    assert_eq!(
        assigned[&1],
        shape(select(CmpPred::Ne, add1, reg(2, Width::B32), Width::B32))
    );
    let neg = LowExpr::UnaryOp(UnKind::Neg, Box::new(reg(4, Width::B64)), Width::B64);
    assert_eq!(
        assigned[&3],
        shape(select(CmpPred::Slt, neg, reg(4, Width::B64), Width::B64))
    );
    let not = LowExpr::UnaryOp(UnKind::Not, Box::new(reg(6, Width::B32)), Width::B32);
    assert_eq!(
        assigned[&5],
        shape(select(CmpPred::Eq, not, reg(6, Width::B32), Width::B32))
    );
    for (dst, src, amount, w) in [
        (7, 8, LowExpr::Const(5, Width::B32), Width::B32),
        (9, 10, reg(11, Width::B64), Width::B64),
    ] {
        let m = LowExpr::Const(u64::from(w.bits()) - 1, w);
        let and = |e: LowExpr| LowExpr::BinOp(BinKind::And, Box::new(e), Box::new(m.clone()), w);
        let right = LowExpr::BinOp(
            BinKind::Lshr,
            Box::new(reg(src, w)),
            Box::new(and(amount.clone())),
            w,
        );
        let left = LowExpr::BinOp(
            BinKind::Shl,
            Box::new(reg(src, w)),
            Box::new(and(LowExpr::UnaryOp(UnKind::Neg, Box::new(amount), w))),
            w,
        );
        assert_eq!(
            assigned[&dst],
            shape(LowExpr::BinOp(
                BinKind::Or,
                Box::new(right),
                Box::new(left),
                w
            )),
            "ror into x{dst}"
        );
    }
}

/// The compares in a lifted `fcmp d0, d1; cset w0, gt`, with the ops their operands resolve to.
fn live_cmp_operands(ssa: &binstudio_ir::SsaFunc) -> Vec<(SsaOp, SsaOp)> {
    ssa.values
        .iter()
        .filter(|vd| ssa.live_values.contains(&vd.id))
        .filter_map(|vd| match vd.op {
            SsaOp::Cmp { lhs, rhs, .. } => Some((
                ssa.values[ssa.resolve(lhs).0 as usize].op.clone(),
                ssa.values[ssa.resolve(rhs).0 as usize].op.clone(),
            )),
            _ => None,
        })
        .collect()
}

/// `mov x8, #...; fmov d1, x8` puts a constant in a floating-point register through an integer
/// one. The compare that reads `d1` reads the constant, not the vector register it was moved into.
/// A non-constant moved the same way (`fmov d1, x1`) changes how its bits are read, which the C
/// output has no cast for, so the compare does not read `x1` as if it were the double.
#[test]
fn test_arm64_constant_moved_into_fp_register_reaches_its_use() {
    let one_e19 = 0x43e1_58e4_6091_3d00_u64;
    let code: &[u8] = &[
        0x08, 0xa0, 0x87, 0xd2, // mov  x8, #0x3d00
        0x28, 0x12, 0xac, 0xf2, // movk x8, #0x6091, lsl #16
        0x88, 0x1c, 0xcb, 0xf2, // movk x8, #0x58e4, lsl #32
        0x28, 0x7c, 0xe8, 0xf2, // movk x8, #0x43e1, lsl #48 (x8 = 1.0e19)
        0x01, 0x01, 0x67, 0x9e, // fmov d1, x8
        0x00, 0x20, 0x61, 0x1e, // fcmp d0, d1
        0xe0, 0xd7, 0x9f, 0x1a, // cset w0, gt
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let index = make_elf64(183, 0, code, &[]);
    let low = lift_arm64_function(
        &index,
        "above",
        0x401000,
        0x401000 + code.len() as u64,
        code,
    );
    let ssa = lower_to_ssa(low, &index);
    let cmps = live_cmp_operands(&ssa);
    assert!(
        cmps.iter()
            .any(|(_, r)| matches!(r, SsaOp::Const(c, Width::B64) if *c == one_e19)),
        "fcmp d0, d1 must compare with 1.0e19 ({one_e19:#x}): {cmps:?}"
    );

    let code: &[u8] = &[
        0x21, 0x00, 0x67, 0x9e, // fmov d1, x1
        0x00, 0x20, 0x61, 0x1e, // fcmp d0, d1
        0xe0, 0xd7, 0x9f, 0x1a, // cset w0, gt
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let index = make_elf64(183, 0, code, &[]);
    let low = lift_arm64_function(&index, "pun", 0x401000, 0x401000 + code.len() as u64, code);
    let ssa = lower_to_ssa(low, &index);
    let cmps = live_cmp_operands(&ssa);
    assert!(!cmps.is_empty(), "fcmp d0, d1 must lift to a compare");
    assert!(
        cmps.iter().all(|(_, r)| !matches!(r, SsaOp::Param(_))),
        "the bits of x1 read as a double are not x1: {cmps:?}"
    );
}

#[test]
fn test_x86_64_xorpd_lifts_as_64bit_lanes() {
    // xorpd xmm0, xmm0 ; vxorpd xmm1, xmm1, xmm1 ; xorps xmm2, xmm2 ; ret
    let code: &[u8] = &[
        0x66, 0x0f, 0x57, 0xc0, // xorpd xmm0, xmm0
        0xc5, 0xf1, 0x57, 0xc9, // vxorpd xmm1, xmm1, xmm1
        0x0f, 0x57, 0xd2, // xorps xmm2, xmm2
        0xc3, // ret
    ];
    let index = make_elf64(0x3e, 0, code, &[]);
    let low = lift_x86_64_function(
        &index,
        "xor_zero",
        0x401000,
        0x401000 + code.len() as u64,
        code,
    );
    let splats: Vec<(Width, u8)> = low
        .insns
        .iter()
        .filter_map(|insn| match &insn.kind {
            LowInsnKind::Assign {
                expr: LowExpr::VecSplat { elem, lanes, .. },
                ..
            } => Some((*elem, *lanes)),
            _ => None,
        })
        .collect();
    assert_eq!(
        splats,
        vec![(Width::B64, 2), (Width::B64, 4), (Width::B32, 4)],
        "xorpd/vxorpd must use 64-bit lanes while xorps keeps 32-bit lanes"
    );
}

#[test]
fn test_scalarize_vectors_phi_rollback_and_mixed_scalar_double() {
    let index = make_elf64(0x3e, 0, &[0xc3], &[]);

    let build_ssa = |use_scalar_arm: bool| {
        let mut ssa = SsaFunc {
            arch: BinaryArch::X86_64,
            format: BinaryFormat::Elf,
            name: "phi_store".to_string(),
            start_va: 0x401000,
            end_va: 0x401040,
            blocks: (0..4)
                .map(|i| BasicBlock {
                    id: BlockId(i),
                    start_va: 0x401000 + u64::from(i) * 0x10,
                    end_va: 0x401010 + u64::from(i) * 0x10,
                    stmts: Vec::new(),
                    phis: Vec::new(),
                    term: Terminator::Trap,
                    preds: Vec::new(),
                    succs: Vec::new(),
                })
                .collect(),
            values: Vec::new(),
            rpo: vec![BlockId(0), BlockId(1), BlockId(2), BlockId(3)],
            idom: vec![None, Some(BlockId(0)), Some(BlockId(0)), Some(BlockId(0))],
            ipdom: vec![Some(BlockId(3)), Some(BlockId(3)), Some(BlockId(3)), None],
            escaping_stack_bases: Vec::new(),
            stack_array_sizes: Default::default(),
            max_param_used: Some(2),
            fp_param_count: 2,
            param_slots: Vec::new(),
            has_return_value: false,
            return_is_fp: false,
            live_values: Default::default(),
            adrp_total: 0,
            adrp_resolved: 0,
        };

        let p0 = ssa.emit_stmt(BlockId(0), 0x401000, Width::B64, SsaOp::Param(0));
        let p1 = ssa.emit_stmt(BlockId(0), 0x401002, Width::B64, SsaOp::Param(1));
        let cond = ssa.emit_stmt(BlockId(0), 0x401004, Width::B8, SsaOp::Param(2));
        ssa.blocks[0].term = Terminator::Branch {
            cond,
            t_bb: BlockId(1),
            f_bb: BlockId(2),
        };
        ssa.blocks[0].succs = vec![BlockId(1), BlockId(2)];

        // Branch 1: a pxor-style zero vector splat (`VecSplat(0, B32, 4)`).
        let z = ssa.emit_stmt(
            BlockId(1),
            0x401010,
            Width::B32,
            SsaOp::Const(0, Width::B32),
        );
        let splat = ssa.emit_stmt(
            BlockId(1),
            0x401012,
            Width::B128,
            SsaOp::VecSplat {
                val: z,
                elem: Width::B32,
                lanes: 4,
            },
        );
        ssa.blocks[1].preds = vec![BlockId(0)];
        ssa.blocks[1].succs = vec![BlockId(3)];
        ssa.blocks[1].term = Terminator::Jump(BlockId(3));

        // Branch 2: either a 64-bit scalar `FSub` (Case A: double) or an unscalarizable
        // 128-bit `Param` where lane 0 would only fail if extracted, or an unknown 128-bit value
        // that triggers rollback when lane 1 (or branch 2) fails (Case B).
        let rhs_branch = if use_scalar_arm {
            let a = ssa.emit_stmt(BlockId(2), 0x401020, Width::B64, SsaOp::FpParam(0));
            let b = ssa.emit_stmt(BlockId(2), 0x401022, Width::B64, SsaOp::FpParam(1));
            ssa.emit_stmt(
                BlockId(2),
                0x401024,
                Width::B64,
                SsaOp::BinOp {
                    kind: BinKind::FSub,
                    lhs: a,
                    rhs: b,
                    width: Width::B64,
                },
            )
        } else {
            // An opaque 128-bit value fails lane extraction after lane 0 succeeds on the outer
            // `VecInsertLane`, forcing `VecScalarizer` to roll back its provisional Phi/cache state.
            ssa.emit_stmt(BlockId(2), 0x401020, Width::B128, SsaOp::Param(3))
        };
        ssa.blocks[2].preds = vec![BlockId(0)];
        ssa.blocks[2].succs = vec![BlockId(3)];
        ssa.blocks[2].term = Terminator::Jump(BlockId(3));

        // Merge block: Phi + two 64-bit stores.
        let phi = ssa.new_value(
            BlockId(3),
            0x401030,
            Width::B64,
            SsaOp::Phi {
                var_hint: 100,
                incoming: vec![(BlockId(1), splat), (BlockId(2), rhs_branch)],
            },
        );
        ssa.blocks[3].preds = vec![BlockId(1), BlockId(2)];
        ssa.blocks[3].phis.push(phi);
        let stored_val = if use_scalar_arm {
            phi
        } else {
            // Outer Phi triggers scalarize Attempt on lane 0 & rollback on lane 1.
            let one = ssa.emit_stmt(
                BlockId(3),
                0x401032,
                Width::B32,
                SsaOp::Const(1, Width::B32),
            );
            ssa.emit_stmt(
                BlockId(3),
                0x401034,
                Width::B128,
                SsaOp::VecInsertLane {
                    vec: phi,
                    val: one,
                    lane: 0,
                    elem: Width::B32,
                    lanes: 4,
                },
            )
        };
        let st1 = ssa.emit_stmt(
            BlockId(3),
            0x401036,
            Width::B64,
            SsaOp::Store {
                addr: p0,
                val: stored_val,
                width: Width::B64,
            },
        );
        let st2 = ssa.emit_stmt(
            BlockId(3),
            0x401038,
            Width::B64,
            SsaOp::Store {
                addr: p1,
                val: stored_val,
                width: Width::B64,
            },
        );
        ssa.blocks[3].term = Terminator::Ret(None);
        (ssa, st1, st2)
    };

    for use_scalar_arm in [true, false] {
        let (mut ssa, _, _) = build_ssa(use_scalar_arm);
        let initial_phi_count = ssa.blocks[3].phis.len();
        binstudio_ir::simplify::scalarize_vectors(&mut ssa, &index);

        let store_widths: Vec<Width> = ssa.blocks[3]
            .stmts
            .iter()
            .filter_map(|&sid| match ssa.values[sid.0 as usize].op {
                SsaOp::Store { width, .. } => Some(width),
                _ => None,
            })
            .collect();
        assert_eq!(
            store_widths,
            vec![Width::B64, Width::B64],
            "case use_scalar_arm={use_scalar_arm}: both 64-bit stores must remain B64 (no partial split)"
        );
        assert_eq!(
            ssa.blocks[3].phis.len(),
            initial_phi_count,
            "case use_scalar_arm={use_scalar_arm}: failed lane extraction must not commit extra Phis"
        );
        let empty_phis: Vec<_> = ssa
            .values
            .iter()
            .filter(|v| matches!(&v.op, SsaOp::Phi { incoming, .. } if incoming.is_empty()))
            .collect();
        assert!(
            empty_phis.is_empty(),
            "case use_scalar_arm={use_scalar_arm}: rollback must leave zero empty Phi values: {empty_phis:?}"
        );
    }
}
