//! x86_64 (`iced-x86`) to `LowIR` lifter with subregister bit-slices, explicit RFLAGS,
//! indirect jump capture, and frame-invariant tail-call detection.

use binstudio_loader::{BinaryArch, BinaryIndex};
use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};
use rustc_hash::FxHashSet;

use crate::abi::is_known_noreturn_symbol;
use crate::low::{LowCond, LowExpr, LowFlagOp, LowFunc, LowInsn, LowInsnKind};
use crate::types::{
    BinKind, CallTarget, CmpPred, REG_CALL_TARGET, REG_FLAGS, REG_TMP0, REG_TMP1, REG_VEC_BASE,
    UnKind, Width, X64_RAX, X64_RBP, X64_RCX, X64_RDI, X64_RDX, X64_RSI, X64_RSP,
};

/// Lifts an x86_64 function byte slice `[start_va, end_va)` into `LowFunc`.
pub fn lift_x86_64_function(
    index: &BinaryIndex,
    name: &str,
    start_va: u64,
    end_va: u64,
    bytes: &[u8],
) -> LowFunc {
    let mut insns = Vec::with_capacity(bytes.len() / 3 + 4);
    let mut dec = Decoder::with_ip(64, bytes, start_va, DecoderOptions::NONE);
    let mut frame = FrameTracker::default();

    while dec.can_decode() {
        let insn = dec.decode();
        if insn.is_invalid() {
            break;
        }
        lift_one_x64(index, name, start_va, end_va, &insn, &mut frame, &mut insns);
    }

    LowFunc {
        arch: BinaryArch::X86_64,
        format: index.format,
        name: name.to_string(),
        start_va,
        end_va,
        insns,
    }
}

/// Decodes and lifts missing basic blocks starting at `target_va` inside `[start_va, end_va)`
/// (used when jump-table targets uncover code past inline embedded data).
pub fn decode_x86_64_tail(
    index: &BinaryIndex,
    func_name: &str,
    start_va: u64,
    end_va: u64,
    target_va: u64,
    existing_vas: &FxHashSet<u64>,
) -> Vec<LowInsn> {
    if target_va < start_va || target_va >= end_va || existing_vas.contains(&target_va) {
        return Vec::new();
    }
    let len = (end_va - target_va) as usize;
    let Some(bytes) = index.read_bytes_at_va(target_va, len) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut dec = Decoder::with_ip(64, bytes, target_va, DecoderOptions::NONE);
    let mut frame = FrameTracker::default();

    while dec.can_decode() {
        let insn = dec.decode();
        if insn.is_invalid() {
            break;
        }
        let va = insn.ip();
        if existing_vas.contains(&va) {
            break;
        }
        lift_one_x64(
            index, func_name, start_va, end_va, &insn, &mut frame, &mut out,
        );
        if matches!(
            insn.flow_control(),
            FlowControl::Return
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
                | FlowControl::Interrupt
                | FlowControl::Exception
        ) {
            break;
        }
    }
    out
}

/// Lifts core SSE2/AVX2 integer vector mnemonics into `LowExpr::Vec*` nodes so
/// `scalarize_vectors` eliminates auto-vectorized intrinsics cleanly.
fn try_lift_x64_vector(
    insn: &Instruction,
    va: u64,
    op0_w: Width,
    insns: &mut Vec<LowInsn>,
) -> bool {
    let mn = insn.mnemonic();
    let is_vex = vec_move_zero_extend_vex(mn);
    let lanes_for = |w: Width, elem: Width| -> u8 { ((w.bits() / elem.bits()).max(1)) as u8 };

    match mn {
        Mnemonic::Movd | Mnemonic::Vmovd | Mnemonic::Movq | Mnemonic::Vmovq => {
            let elem = if matches!(mn, Mnemonic::Movd | Mnemonic::Vmovd) {
                Width::B32
            } else {
                Width::B64
            };
            let dst_is_vec = insn.op0_kind() == OpKind::Register
                && reg_to_id_width(insn.op0_register()).is_some_and(|x| x.0 >= REG_VEC_BASE);
            if dst_is_vec {
                let lanes = if elem == Width::B32 { 4 } else { 2 };
                let z = LowExpr::VecSplat {
                    val: Box::new(LowExpr::Const(0, elem)),
                    elem,
                    lanes,
                };
                let scalar = if insn.op1_kind() == OpKind::Register
                    && reg_to_id_width(insn.op1_register()).is_some_and(|x| x.0 >= REG_VEC_BASE)
                {
                    LowExpr::VecExtractLane {
                        vec: Box::new(read_op(insn, 1, Width::B128)),
                        lane: 0,
                        elem,
                    }
                } else {
                    read_op(insn, 1, elem)
                };
                let expr = LowExpr::VecInsertLane {
                    vec: Box::new(z),
                    val: Box::new(scalar),
                    lane: 0,
                    elem,
                    lanes,
                };
                write_op(insn, 0, expr, va, insns);
            } else {
                let src = read_op(insn, 1, Width::B128);
                let ext = LowExpr::VecExtractLane {
                    vec: Box::new(src),
                    lane: 0,
                    elem,
                };
                write_op(insn, 0, ext, va, insns);
            }
            true
        }
        Mnemonic::Pxor
        | Mnemonic::Vpxor
        | Mnemonic::Xorps
        | Mnemonic::Vxorps
        | Mnemonic::Xorpd
        | Mnemonic::Vxorpd
        | Mnemonic::Pcmpeqd
        | Mnemonic::Vpcmpeqd => {
            let is_all_ones = matches!(mn, Mnemonic::Pcmpeqd | Mnemonic::Vpcmpeqd);
            let same_reg = if insn.op_count() == 2 {
                insn.op0_kind() == OpKind::Register
                    && insn.op1_kind() == OpKind::Register
                    && insn.op0_register() == insn.op1_register()
            } else {
                insn.op_count() == 3
                    && insn.op1_kind() == OpKind::Register
                    && insn.op2_kind() == OpKind::Register
                    && insn.op1_register() == insn.op2_register()
            };
            if same_reg {
                let c = if is_all_ones { 0xffff_ffff } else { 0 };
                let elem = if matches!(mn, Mnemonic::Xorpd | Mnemonic::Vxorpd) {
                    Width::B64
                } else {
                    Width::B32
                };
                let lanes = if !is_all_ones && is_vex {
                    if elem == Width::B64 { 4 } else { 8 }
                } else {
                    lanes_for(op0_w, elem)
                };
                let splat = LowExpr::VecSplat {
                    val: Box::new(LowExpr::Const(c, elem)),
                    elem,
                    lanes,
                };
                if let Some((id, _, _)) = reg_to_id_width(insn.op0_register()) {
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::Assign {
                            dst: id,
                            expr: splat,
                        },
                    });
                }
                return true;
            }
            if !is_all_ones {
                let (l, r) = if insn.op_count() >= 3 {
                    (read_op(insn, 1, op0_w), read_op(insn, 2, op0_w))
                } else {
                    (read_op(insn, 0, op0_w), read_op(insn, 1, op0_w))
                };
                let expr = LowExpr::VecBinOp {
                    kind: BinKind::Xor,
                    lhs: Box::new(l),
                    rhs: Box::new(r),
                    elem: Width::B32,
                    lanes: lanes_for(op0_w, Width::B32),
                };
                write_op(insn, 0, expr, va, insns);
                return true;
            }
            false
        }
        Mnemonic::Paddd
        | Mnemonic::Vpaddd
        | Mnemonic::Psubd
        | Mnemonic::Vpsubd
        | Mnemonic::Pmulld
        | Mnemonic::Vpmulld
        | Mnemonic::Pand
        | Mnemonic::Vpand
        | Mnemonic::Por
        | Mnemonic::Vpor
        | Mnemonic::Paddq
        | Mnemonic::Vpaddq
        | Mnemonic::Psubq
        | Mnemonic::Vpsubq => {
            let elem = if matches!(
                mn,
                Mnemonic::Paddq | Mnemonic::Vpaddq | Mnemonic::Psubq | Mnemonic::Vpsubq
            ) {
                Width::B64
            } else {
                Width::B32
            };
            let kind = match mn {
                Mnemonic::Paddd | Mnemonic::Vpaddd | Mnemonic::Paddq | Mnemonic::Vpaddq => {
                    BinKind::Add
                }
                Mnemonic::Psubd | Mnemonic::Vpsubd | Mnemonic::Psubq | Mnemonic::Vpsubq => {
                    BinKind::Sub
                }
                Mnemonic::Pmulld | Mnemonic::Vpmulld => BinKind::Mul,
                Mnemonic::Pand | Mnemonic::Vpand => BinKind::And,
                Mnemonic::Por | Mnemonic::Vpor => BinKind::Or,
                _ => unreachable!(),
            };
            let (l, r) = if insn.op_count() >= 3 {
                (read_op(insn, 1, op0_w), read_op(insn, 2, op0_w))
            } else {
                (read_op(insn, 0, op0_w), read_op(insn, 1, op0_w))
            };
            let expr = LowExpr::VecBinOp {
                kind,
                lhs: Box::new(l),
                rhs: Box::new(r),
                elem,
                lanes: lanes_for(op0_w, elem),
            };
            write_op(insn, 0, expr, va, insns);
            true
        }
        Mnemonic::Psrld
        | Mnemonic::Vpsrld
        | Mnemonic::Pslld
        | Mnemonic::Vpslld
        | Mnemonic::Psrad
        | Mnemonic::Vpsrad => {
            let kind = match mn {
                Mnemonic::Psrld | Mnemonic::Vpsrld => BinKind::Lshr,
                Mnemonic::Pslld | Mnemonic::Vpslld => BinKind::Shl,
                Mnemonic::Psrad | Mnemonic::Vpsrad => BinKind::Ashr,
                _ => unreachable!(),
            };
            let (src_idx, amt_idx) = if insn.op_count() >= 3 { (1, 2) } else { (0, 1) };
            let lhs = read_op(insn, src_idx, op0_w);
            let amt_scalar = if matches!(insn.op_kind(amt_idx), OpKind::Immediate8) {
                LowExpr::Const(insn.immediate8() as u64, Width::B32)
            } else if insn.op_kind(amt_idx) == OpKind::Register {
                LowExpr::VecExtractLane {
                    vec: Box::new(read_op(insn, amt_idx, Width::B128)),
                    lane: 0,
                    elem: Width::B32,
                }
            } else {
                read_op(insn, amt_idx, Width::B32)
            };
            let lanes = lanes_for(op0_w, Width::B32);
            let rhs = LowExpr::VecSplat {
                val: Box::new(amt_scalar),
                elem: Width::B32,
                lanes,
            };
            let expr = LowExpr::VecBinOp {
                kind,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                elem: Width::B32,
                lanes,
            };
            write_op(insn, 0, expr, va, insns);
            true
        }
        Mnemonic::Pshufd | Mnemonic::Vpshufd => {
            let lanes = lanes_for(op0_w, Width::B32);
            let imm = insn.immediate8();
            let lhs = read_op(insn, 1, op0_w);
            let mut perm = [0xffu8; 8];
            for i in 0..lanes.min(8) {
                let half_base = (i / 4) * 4;
                let idx = (imm >> ((i % 4) * 2)) & 3;
                perm[i as usize] = half_base + idx;
            }
            let expr = LowExpr::VecShuffle {
                lhs: Box::new(lhs),
                rhs: None,
                elem: Width::B32,
                perm,
                lanes,
            };
            write_op(insn, 0, expr, va, insns);
            true
        }
        Mnemonic::Psrldq | Mnemonic::Vpsrldq => {
            let shift_bytes = insn.immediate8();
            if !shift_bytes.is_multiple_of(4) {
                return false;
            }
            let shift_dwords = shift_bytes / 4;
            let src_idx = if insn.op_count() >= 3 { 1 } else { 0 };
            let lhs = read_op(insn, src_idx, op0_w);
            let lanes = lanes_for(op0_w, Width::B32);
            let mut perm = [0xffu8; 8];
            for i in 0..lanes.min(8) {
                let half_base = (i / 4) * 4;
                let within = i % 4;
                perm[i as usize] = if within + shift_dwords < 4 {
                    half_base + within + shift_dwords
                } else {
                    0xff
                };
            }
            let expr = LowExpr::VecShuffle {
                lhs: Box::new(lhs),
                rhs: None,
                elem: Width::B32,
                perm,
                lanes,
            };
            write_op(insn, 0, expr, va, insns);
            true
        }
        Mnemonic::Shufps | Mnemonic::Vshufps => {
            let (l_idx, r_idx) = if insn.op_count() >= 4 { (1, 2) } else { (0, 1) };
            let imm = insn.immediate8();
            let lhs = read_op(insn, l_idx, op0_w);
            let rhs = read_op(insn, r_idx, op0_w);
            let lanes = lanes_for(op0_w, Width::B32);
            let mut perm = [0xffu8; 8];
            for i in 0..lanes.min(8) {
                let half_base = (i / 4) * 4;
                let slot = i % 4;
                let sel = (imm >> (slot * 2)) & 3;
                perm[i as usize] = if slot < 2 {
                    half_base + sel
                } else {
                    16 + half_base + sel
                };
            }
            let expr = LowExpr::VecShuffle {
                lhs: Box::new(lhs),
                rhs: Some(Box::new(rhs)),
                elem: Width::B32,
                perm,
                lanes,
            };
            write_op(insn, 0, expr, va, insns);
            true
        }
        Mnemonic::Vextracti128 | Mnemonic::Vextractf128 => {
            let base = if (insn.immediate8() & 1) != 0 { 4 } else { 0 };
            let lhs = read_op(insn, 1, Width::B256);
            let perm = [base, base + 1, base + 2, base + 3, 0xff, 0xff, 0xff, 0xff];
            let expr = LowExpr::VecShuffle {
                lhs: Box::new(lhs),
                rhs: None,
                elem: Width::B32,
                perm,
                lanes: 4,
            };
            write_op(insn, 0, expr, va, insns);
            true
        }
        Mnemonic::Vpbroadcastd => {
            let scalar = if insn.op1_kind() == OpKind::Register {
                LowExpr::VecExtractLane {
                    vec: Box::new(read_op(insn, 1, Width::B128)),
                    lane: 0,
                    elem: Width::B32,
                }
            } else {
                read_op(insn, 1, Width::B32)
            };
            let expr = LowExpr::VecSplat {
                val: Box::new(scalar),
                elem: Width::B32,
                lanes: lanes_for(op0_w, Width::B32),
            };
            write_op(insn, 0, expr, va, insns);
            true
        }
        Mnemonic::Punpckldq | Mnemonic::Vpunpckldq | Mnemonic::Punpckhdq | Mnemonic::Vpunpckhdq => {
            let hi = matches!(mn, Mnemonic::Punpckhdq | Mnemonic::Vpunpckhdq);
            let (l_idx, r_idx) = if insn.op_count() >= 3 { (1, 2) } else { (0, 1) };
            let lhs = read_op(insn, l_idx, op0_w);
            let rhs = read_op(insn, r_idx, op0_w);
            let lanes = lanes_for(op0_w, Width::B32);
            let off = if hi { 2 } else { 0 };
            let perm = [
                off,
                16 + off,
                off + 1,
                17 + off,
                4 + off,
                20 + off,
                5 + off,
                21 + off,
            ];
            let expr = LowExpr::VecShuffle {
                lhs: Box::new(lhs),
                rhs: Some(Box::new(rhs)),
                elem: Width::B32,
                perm,
                lanes,
            };
            write_op(insn, 0, expr, va, insns);
            true
        }
        Mnemonic::Punpcklqdq
        | Mnemonic::Vpunpcklqdq
        | Mnemonic::Punpckhqdq
        | Mnemonic::Vpunpckhqdq => {
            let hi = matches!(mn, Mnemonic::Punpckhqdq | Mnemonic::Vpunpckhqdq);
            let (l_idx, r_idx) = if insn.op_count() >= 3 { (1, 2) } else { (0, 1) };
            let lhs = read_op(insn, l_idx, op0_w);
            let rhs = read_op(insn, r_idx, op0_w);
            let lanes = lanes_for(op0_w, Width::B64);
            let off = if hi { 1 } else { 0 };
            let perm = [off, 16 + off, 2 + off, 18 + off, 0xff, 0xff, 0xff, 0xff];
            let expr = LowExpr::VecShuffle {
                lhs: Box::new(lhs),
                rhs: Some(Box::new(rhs)),
                elem: Width::B64,
                perm,
                lanes,
            };
            write_op(insn, 0, expr, va, insns);
            true
        }
        _ => false,
    }
}

#[derive(Default)]
struct FrameTracker {
    sp_delta: i64,
    saw_alloc: bool,
}

impl FrameTracker {
    fn at_entry_state(&self) -> bool {
        self.saw_alloc && self.sp_delta == 0
    }
}

/// Maps an x86_64 register to `(canonical_id, access_width, bit_offset_lsb)`.
fn reg_to_id_width(reg: Register) -> Option<(u16, Width, u8)> {
    let full = reg.full_register();
    let raw_w = match reg.size() {
        1 => Width::B8,
        2 => Width::B16,
        4 => Width::B32,
        8 => Width::B64,
        _ => Width::B128,
    };
    let lsb = match reg {
        Register::AH | Register::BH | Register::CH | Register::DH => 8,
        _ => 0,
    };
    let id = match full {
        Register::RAX => X64_RAX,
        Register::RCX => X64_RCX,
        Register::RDX => X64_RDX,
        Register::RBX => 3,
        Register::RSP => X64_RSP,
        Register::RBP => X64_RBP,
        Register::RSI => X64_RSI,
        Register::RDI => X64_RDI,
        Register::R8 => 8,
        Register::R9 => 9,
        Register::R10 => 10,
        Register::R11 => 11,
        Register::R12 => 12,
        Register::R13 => 13,
        Register::R14 => 14,
        Register::R15 => 15,
        _ if (Register::ZMM0..=Register::ZMM15).contains(&full) => {
            REG_VEC_BASE + (full as u16 - Register::ZMM0 as u16)
        }
        _ if (Register::YMM0..=Register::YMM15).contains(&full) => {
            REG_VEC_BASE + (full as u16 - Register::YMM0 as u16)
        }
        _ if (Register::XMM0..=Register::XMM15).contains(&full) => {
            REG_VEC_BASE + (full as u16 - Register::XMM0 as u16)
        }
        _ => return None,
    };
    let w = match reg.size() {
        1 => Width::B8,
        2 => Width::B16,
        4 => Width::B32,
        8 => Width::B64,
        16 => Width::B128,
        32 | 64 => Width::B256,
        _ => Width::B128,
    };
    let _ = raw_w;
    Some((id, w, lsb))
}

fn vec_move_zero_extend_vex(mn: Mnemonic) -> bool {
    matches!(
        mn,
        Mnemonic::Vmovdqu
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovups
            | Mnemonic::Vmovaps
            | Mnemonic::Vmovd
            | Mnemonic::Vmovq
            | Mnemonic::Vpxor
            | Mnemonic::Vxorps
            | Mnemonic::Vxorpd
            | Mnemonic::Vpcmpeqd
            | Mnemonic::Vpaddd
            | Mnemonic::Vpsubd
            | Mnemonic::Vpmulld
            | Mnemonic::Vpaddq
            | Mnemonic::Vpsubq
            | Mnemonic::Vpand
            | Mnemonic::Vpor
            | Mnemonic::Vpsrld
            | Mnemonic::Vpslld
            | Mnemonic::Vpsrad
            | Mnemonic::Vpshufd
            | Mnemonic::Vpsrldq
            | Mnemonic::Vpslldq
            | Mnemonic::Vshufps
            | Mnemonic::Vextracti128
            | Mnemonic::Vextractf128
            | Mnemonic::Vpbroadcastd
            | Mnemonic::Vpunpckldq
            | Mnemonic::Vpunpckhdq
    ) || matches!(
        mn,
        Mnemonic::Vmovupd
            | Mnemonic::Vmovapd
            | Mnemonic::Vmovss
            | Mnemonic::Vmovsd
            | Mnemonic::Vaddss
            | Mnemonic::Vaddsd
            | Mnemonic::Vsubss
            | Mnemonic::Vsubsd
            | Mnemonic::Vmulss
            | Mnemonic::Vmulsd
            | Mnemonic::Vdivss
            | Mnemonic::Vdivsd
            | Mnemonic::Vcvtsi2ss
            | Mnemonic::Vcvtsi2sd
            | Mnemonic::Vcvtss2sd
            | Mnemonic::Vcvtsd2ss
            | Mnemonic::Vminss
            | Mnemonic::Vminsd
            | Mnemonic::Vmaxss
            | Mnemonic::Vmaxsd
            | Mnemonic::Vandps
            | Mnemonic::Vandpd
    )
}

fn read_reg_expr(reg: Register) -> LowExpr {
    let Some((id, w, lsb)) = reg_to_id_width(reg) else {
        return LowExpr::Intrinsic(format!("{reg:?}"));
    };
    if id >= REG_VEC_BASE || w == Width::B64 {
        LowExpr::Reg(id, w)
    } else {
        LowExpr::BitSlice {
            base: Box::new(LowExpr::Reg(id, Width::B64)),
            lsb,
            width: w,
        }
    }
}

fn read_reg_as_width(reg: Register, target_w: Width) -> LowExpr {
    let Some((id, rw, lsb)) = reg_to_id_width(reg) else {
        return LowExpr::Intrinsic(format!("{reg:?}"));
    };
    if id >= REG_VEC_BASE {
        let w = if matches!(target_w, Width::B32 | Width::B64) {
            target_w
        } else {
            rw
        };
        return LowExpr::Reg(id, w);
    }
    let raw = if rw == Width::B64 {
        LowExpr::Reg(id, Width::B64)
    } else {
        LowExpr::BitSlice {
            base: Box::new(LowExpr::Reg(id, Width::B64)),
            lsb,
            width: rw,
        }
    };
    if rw == target_w {
        raw
    } else if target_w.bits() > rw.bits() {
        LowExpr::UnaryOp(UnKind::Zext, Box::new(raw), target_w)
    } else {
        LowExpr::BitSlice {
            base: Box::new(raw),
            lsb: 0,
            width: target_w,
        }
    }
}

fn mem_width(insn: &Instruction) -> Width {
    match insn.memory_size().size() {
        1 => Width::B8,
        2 => Width::B16,
        4 => Width::B32,
        8 => Width::B64,
        16 => Width::B128,
        32 | 64 => Width::B256,
        _ => Width::B64,
    }
}

fn mem_addr_expr(insn: &Instruction) -> LowExpr {
    if insn.is_ip_rel_memory_operand() {
        return LowExpr::GlobalAddr(insn.ip_rel_memory_address());
    }
    let mut parts: Vec<LowExpr> = Vec::new();
    let base_reg = insn.memory_base();
    let idx_reg = insn.memory_index();
    let base_expr = (base_reg != Register::None).then(|| read_reg_as_width(base_reg, Width::B64));
    let idx_expr = (idx_reg != Register::None).then(|| read_reg_as_width(idx_reg, Width::B64));
    let scale = insn.memory_index_scale() as u64;

    if let (Some(b), Some(_i)) = (&base_expr, &idx_expr)
        && base_reg.full_register() == idx_reg.full_register()
        && base_reg == idx_reg
    {
        parts.push(LowExpr::BinOp(
            BinKind::Mul,
            Box::new(b.clone()),
            Box::new(LowExpr::Const(1 + scale, Width::B64)),
            Width::B64,
        ));
    } else {
        if let Some(b) = base_expr {
            parts.push(b);
        }
        if let Some(i) = idx_expr {
            let scaled = if scale > 1 {
                LowExpr::BinOp(
                    BinKind::Mul,
                    Box::new(i),
                    Box::new(LowExpr::Const(scale, Width::B64)),
                    Width::B64,
                )
            } else {
                i
            };
            parts.push(scaled);
        }
    }
    let disp = insn.memory_displacement64() as i64;
    if disp != 0 || parts.is_empty() {
        parts.push(LowExpr::Const(disp as u64, Width::B64));
    }
    let mut acc = parts.remove(0);
    for p in parts {
        acc = LowExpr::BinOp(BinKind::Add, Box::new(acc), Box::new(p), Width::B64);
    }
    acc
}

fn read_op(insn: &Instruction, op_idx: u32, w: Width) -> LowExpr {
    match insn.op_kind(op_idx) {
        OpKind::Register => read_reg_as_width(insn.op_register(op_idx), w),
        OpKind::Immediate8 => LowExpr::Const(insn.immediate8() as u64, w),
        OpKind::Immediate8to16 => {
            LowExpr::Const((insn.immediate8to16() as i64 as u64) & w.mask(), w)
        }
        OpKind::Immediate8to32 => {
            LowExpr::Const((insn.immediate8to32() as i64 as u64) & w.mask(), w)
        }
        OpKind::Immediate8to64 => LowExpr::Const((insn.immediate8to64() as u64) & w.mask(), w),
        OpKind::Immediate16 => LowExpr::Const(insn.immediate16() as u64, w),
        OpKind::Immediate32 => LowExpr::Const(insn.immediate32() as u64, w),
        OpKind::Immediate32to64 => LowExpr::Const((insn.immediate32to64() as u64) & w.mask(), w),
        OpKind::Immediate64 => LowExpr::Const(insn.immediate64() & w.mask(), w),
        OpKind::Memory => {
            let mw = mem_width(insn);
            LowExpr::Load(Box::new(mem_addr_expr(insn)), mw)
        }
        other => LowExpr::Intrinsic(format!("{other:?}")),
    }
}

fn cc_to_pred(cc: ConditionCode) -> CmpPred {
    match cc {
        ConditionCode::e => CmpPred::Eq,
        ConditionCode::ne => CmpPred::Ne,
        ConditionCode::b => CmpPred::Ult,
        ConditionCode::be => CmpPred::Ule,
        ConditionCode::a => CmpPred::Ugt,
        ConditionCode::ae => CmpPred::Uge,
        ConditionCode::l => CmpPred::Slt,
        ConditionCode::le => CmpPred::Sle,
        ConditionCode::g => CmpPred::Sgt,
        ConditionCode::ge => CmpPred::Sge,
        ConditionCode::s => CmpPred::Negative,
        ConditionCode::ns => CmpPred::NonNegative,
        ConditionCode::o => CmpPred::Overflow,
        ConditionCode::no => CmpPred::NoOverflow,
        ConditionCode::p => CmpPred::Parity,
        ConditionCode::np => CmpPred::NoParity,
        // `ConditionCode::None`: callers only ask for an instruction that has a condition.
        _ => CmpPred::Ne,
    }
}

/// Writes `val` to operand `op_idx` using architectural x86_64 subregister semantics:
/// - 64-bit GP / vector writes replace the canonical register.
/// - 32-bit GP writes zero-extend to the canonical 64-bit register.
/// - 8-bit / 16-bit GP writes perform a masked `BitInsert` preserving the upper bits.
fn write_op(
    insn: &Instruction,
    op_idx: u32,
    val: LowExpr,
    va: u64,
    insns: &mut Vec<LowInsn>,
) -> Option<u16> {
    match insn.op_kind(op_idx) {
        OpKind::Register => {
            if let Some((id, rw, lsb)) = reg_to_id_width(insn.op_register(op_idx)) {
                let expr = if id >= REG_VEC_BASE {
                    if rw == Width::B128 && vec_move_zero_extend_vex(insn.mnemonic()) {
                        LowExpr::UnaryOp(UnKind::Zext, Box::new(val), Width::B256)
                    } else {
                        val
                    }
                } else if rw == Width::B64 {
                    val
                } else if rw == Width::B32 {
                    LowExpr::UnaryOp(UnKind::Zext, Box::new(val), Width::B64)
                } else {
                    LowExpr::BitInsert {
                        base: Box::new(LowExpr::Reg(id, Width::B64)),
                        val: Box::new(val),
                        lsb,
                        width: rw,
                    }
                };
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign { dst: id, expr },
                });
                return Some(id);
            }
            None
        }
        OpKind::Memory => {
            let mw = mem_width(insn);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Store {
                    addr: mem_addr_expr(insn),
                    val,
                    width: mw,
                },
            });
            None
        }
        _ => None,
    }
}

fn assign(dst: u16, expr: LowExpr, va: u64, insns: &mut Vec<LowInsn>) {
    insns.push(LowInsn {
        addr: va,
        kind: LowInsnKind::Assign { dst, expr },
    });
}

/// Writes `val` to the general-purpose register `reg` the way an instruction does: a 32-bit write
/// clears the upper half, an 8- or 16-bit write keeps the other bits.
fn write_gpr(reg: Register, val: LowExpr, va: u64, insns: &mut Vec<LowInsn>) {
    let Some((id, rw, lsb)) = reg_to_id_width(reg) else {
        return;
    };
    let expr = match rw {
        Width::B64 => val,
        Width::B32 => LowExpr::UnaryOp(UnKind::Zext, Box::new(val), Width::B64),
        _ => LowExpr::BitInsert {
            base: Box::new(LowExpr::Reg(id, Width::B64)),
            val: Box::new(val),
            lsb,
            width: rw,
        },
    };
    assign(id, expr, va, insns);
}

/// The accumulator of a one-operand `mul`, `imul`, `div` or `idiv` of width `w`, and the register
/// that gets the second result (`None` for 8 bits, where both results share `ax`).
fn x64_acc_regs(w: Width) -> (Register, Option<Register>) {
    match w {
        Width::B8 => (Register::AL, None),
        Width::B16 => (Register::AX, Some(Register::DX)),
        Width::B32 => (Register::EAX, Some(Register::EDX)),
        _ => (Register::RAX, Some(Register::RDX)),
    }
}

/// One-operand `mul`/`imul`: `rdx:rax = rax * src` (`ax = al * src` for 8 bits). Both halves
/// come from one product, which is computed before either register is written.
fn lift_x64_widening_mul(
    signed: bool,
    insn: &Instruction,
    w: Width,
    va: u64,
    insns: &mut Vec<LowInsn>,
) {
    let (acc, hi_reg) = x64_acc_regs(w);
    let a = read_reg_expr(acc);
    let b = read_op(insn, 0, w);
    match hi_reg {
        Some(hi_reg) => {
            let lo = LowExpr::BinOp(BinKind::Mul, Box::new(a.clone()), Box::new(b.clone()), w);
            assign(REG_TMP0, lo, va, insns);
            assign(REG_TMP1, mul_hi(signed, a, b, w), va, insns);
            write_gpr(acc, LowExpr::Reg(REG_TMP0, w), va, insns);
            write_gpr(hi_reg, LowExpr::Reg(REG_TMP1, w), va, insns);
            let (hi, lo) = (LowExpr::Reg(REG_TMP1, w), LowExpr::Reg(REG_TMP0, w));
            insns.push(mul_flags(signed, hi, lo, w, va));
        }
        // `ax = al * src`: one result.
        None => {
            let ext = if signed { UnKind::Sext } else { UnKind::Zext };
            let wide = |v| Box::new(LowExpr::UnaryOp(ext, Box::new(v), Width::B16));
            let prod = LowExpr::BinOp(BinKind::Mul, wide(a), wide(b), Width::B16);
            assign(REG_TMP0, prod, va, insns);
            write_gpr(Register::AX, LowExpr::Reg(REG_TMP0, Width::B16), va, insns);
            let half = |lsb: u8| LowExpr::BitSlice {
                base: Box::new(LowExpr::Reg(REG_TMP0, Width::B16)),
                lsb,
                width: w,
            };
            insns.push(mul_flags(signed, half(8), half(0), w, va));
        }
    }
}

/// The high half of the full product of two `w`-bit values.
fn mul_hi(signed: bool, a: LowExpr, b: LowExpr, w: Width) -> LowExpr {
    let kind = if signed {
        BinKind::SMulHi
    } else {
        BinKind::UMulHi
    };
    LowExpr::BinOp(kind, Box::new(a), Box::new(b), w)
}

/// The flags of a multiply whose product has the high half `hi` and the low half `lo`: the carry
/// and overflow flags are set when the low half does not hold the whole product.
fn mul_flags(signed: bool, hi: LowExpr, lo: LowExpr, w: Width, va: u64) -> LowInsn {
    let ext = if signed {
        let sign = LowExpr::Const(u64::from(w.bits()) - 1, w);
        LowExpr::BinOp(BinKind::Ashr, Box::new(lo), Box::new(sign), w)
    } else {
        LowExpr::Const(0, w)
    };
    LowInsn {
        addr: va,
        kind: LowInsnKind::SetFlags(LowFlagOp::MulOverflow {
            lhs: Box::new(hi),
            rhs: Box::new(ext),
            width: w,
        }),
    }
}

/// `div`/`idiv`: the quotient goes to `rax` and the remainder to `rdx` (`al` and `ah` for 8 bits).
/// Both are computed before either register is written. The dividend is the low register; the
/// high one (`rdx`, `dx`, `ah`) is taken to be its extension, which is what compilers put there
/// (`xor edx, edx`, `cqo`, `cdq`) before they divide.
fn lift_x64_div(signed: bool, insn: &Instruction, w: Width, va: u64, insns: &mut Vec<LowInsn>) {
    let (dkind, rkind) = if signed {
        (BinKind::SDiv, BinKind::SRem)
    } else {
        (BinKind::UDiv, BinKind::URem)
    };
    let (acc, hi_reg) = x64_acc_regs(w);
    let a = read_reg_expr(acc);
    let b = read_op(insn, 0, w);
    let q = LowExpr::BinOp(dkind, Box::new(a.clone()), Box::new(b.clone()), w);
    let r = LowExpr::BinOp(rkind, Box::new(a), Box::new(b), w);
    assign(REG_TMP0, q, va, insns);
    assign(REG_TMP1, r, va, insns);
    write_gpr(acc, LowExpr::Reg(REG_TMP0, w), va, insns);
    write_gpr(
        hi_reg.unwrap_or(Register::AH),
        LowExpr::Reg(REG_TMP1, w),
        va,
        insns,
    );
}

fn op_is_vec(insn: &Instruction, op_idx: u32) -> bool {
    insn.op_kind(op_idx) == OpKind::Register
        && reg_to_id_width(insn.op_register(op_idx)).is_some_and(|x| x.0 >= REG_VEC_BASE)
}

fn write_scalar_fp_op(
    insn: &Instruction,
    op_idx: u32,
    val: LowExpr,
    fw: Width,
    va: u64,
    insns: &mut Vec<LowInsn>,
) {
    match insn.op_kind(op_idx) {
        OpKind::Register => {
            if let Some((id, _, _)) = reg_to_id_width(insn.op_register(op_idx)) {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign { dst: id, expr: val },
                });
            }
        }
        OpKind::Memory => {
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Store {
                    addr: mem_addr_expr(insn),
                    val,
                    width: fw,
                },
            });
        }
        _ => {}
    }
}

fn is_fp_neg_mem_op(index: &BinaryIndex, insn: &Instruction) -> bool {
    let mem_idx = if insn.op_count() >= 3 { 2 } else { 1 };
    if insn.op_kind(mem_idx) != OpKind::Memory || !insn.is_ip_rel_memory_operand() {
        return false;
    }
    let va = insn.ip_rel_memory_address();
    let Some(bytes) = index.read_bytes_at_va(va, 8) else {
        return false;
    };
    if bytes.len() >= 8
        && u64::from_le_bytes(bytes[..8].try_into().unwrap()) == 0x8000_0000_0000_0000
    {
        return true;
    }
    bytes.len() >= 4 && u32::from_le_bytes(bytes[..4].try_into().unwrap()) == 0x8000_0000
}

fn is_fp_abs_mem_op(index: &BinaryIndex, insn: &Instruction) -> bool {
    let mem_idx = if insn.op_count() >= 3 { 2 } else { 1 };
    if insn.op_kind(mem_idx) != OpKind::Memory || !insn.is_ip_rel_memory_operand() {
        return false;
    }
    let va = insn.ip_rel_memory_address();
    let Some(bytes) = index.read_bytes_at_va(va, 8) else {
        return false;
    };
    if bytes.len() >= 8
        && u64::from_le_bytes(bytes[..8].try_into().unwrap()) == 0x7fff_ffff_ffff_ffff
    {
        return true;
    }
    bytes.len() >= 4 && u32::from_le_bytes(bytes[..4].try_into().unwrap()) == 0x7fff_ffff
}

fn is_cold_split_of(index: &BinaryIndex, parent_name: &str, target: u64) -> bool {
    if let Some((fid, _)) = index.function_by_va(target) {
        let tname = index.raw_function_name(fid);
        let p_raw = parent_name.strip_prefix("[swift] ").unwrap_or(parent_name);
        let p_clean = p_raw.strip_prefix('_').unwrap_or(p_raw);
        let t_clean = tname.strip_prefix('_').unwrap_or(tname);
        return t_clean.contains(".cold")
            || t_clean.contains(".unlikely")
            || (t_clean.starts_with(p_clean) && t_clean.len() > p_clean.len());
    }
    false
}

fn x64_target_looks_like_prologue(index: &BinaryIndex, target: u64) -> bool {
    let Some(bytes) = index.read_bytes_at_va(target, 16) else {
        return false;
    };
    let mut dec = Decoder::with_ip(64, bytes, target, DecoderOptions::NONE);
    if !dec.can_decode() {
        return false;
    }
    let insn = dec.decode();
    matches!(insn.mnemonic(), Mnemonic::Endbr64 | Mnemonic::Push)
        || (insn.mnemonic() == Mnemonic::Sub
            && insn.op0_kind() == OpKind::Register
            && insn.op0_register() == Register::RSP)
}

fn classify_x64_tail_call(
    index: &BinaryIndex,
    func_name: &str,
    start_va: u64,
    end_va: u64,
    target: u64,
    frame: &FrameTracker,
) -> bool {
    if index.import_stubs.contains_key(&target) || index.imports_by_got_va.contains_key(&target) {
        return true;
    }
    if is_cold_split_of(index, func_name, target) {
        return false;
    }
    if target != start_va && index.function_by_va(target).is_some() {
        return true;
    }
    if target == start_va {
        return frame.at_entry_state();
    }
    if target < start_va || target >= end_va {
        return true;
    }
    frame.at_entry_state() && x64_target_looks_like_prologue(index, target)
}

fn check_noreturn(index: &BinaryIndex, target: u64) -> bool {
    index
        .resolve_symbol(target)
        .map(|s| is_known_noreturn_symbol(&s))
        .unwrap_or(false)
}

fn lift_one_x64(
    index: &BinaryIndex,
    func_name: &str,
    start_va: u64,
    end_va: u64,
    insn: &Instruction,
    frame: &mut FrameTracker,
    insns: &mut Vec<LowInsn>,
) {
    let first = insns.len();
    lift_x64_insn(index, func_name, start_va, end_va, insn, frame, insns);
    // An instruction that changes the flags in a way the lifter does not model leaves them
    // unknown: a condition read after it is then marked, instead of reading the flags of an
    // earlier instruction.
    let sets_flags = insns[first..].iter().any(|i| {
        matches!(
            i.kind,
            LowInsnKind::SetFlags(_) | LowInsnKind::Assign { dst: REG_FLAGS, .. }
        )
    });
    if insn.rflags_modified() != 0 && !sets_flags {
        let text = format!("{:?}", insn.mnemonic());
        assign(REG_FLAGS, LowExpr::Intrinsic(text), insn.ip(), insns);
    }
}

fn lift_x64_insn(
    index: &BinaryIndex,
    func_name: &str,
    start_va: u64,
    end_va: u64,
    insn: &Instruction,
    frame: &mut FrameTracker,
    insns: &mut Vec<LowInsn>,
) {
    let va = insn.ip();
    let mn = insn.mnemonic();

    match insn.flow_control() {
        FlowControl::Call => {
            let target = insn.near_branch_target();
            let is_nr = check_noreturn(index, target);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Call {
                    target: CallTarget::Direct(target),
                    is_noreturn: is_nr,
                },
            });
            return;
        }
        FlowControl::IndirectCall => {
            let (target, is_nr) = if insn.is_ip_rel_memory_operand() {
                let got_va = insn.ip_rel_memory_address();
                (CallTarget::Direct(got_va), check_noreturn(index, got_va))
            } else {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: REG_CALL_TARGET,
                        expr: read_op(insn, 0, Width::B64),
                    },
                });
                (CallTarget::Indirect, false)
            };
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Call {
                    target,
                    is_noreturn: is_nr,
                },
            });
            return;
        }
        FlowControl::Return => {
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Ret,
            });
            return;
        }
        FlowControl::UnconditionalBranch => {
            let target = insn.near_branch_target();
            if target != 0 {
                if classify_x64_tail_call(index, func_name, start_va, end_va, target, frame) {
                    let is_nr = check_noreturn(index, target);
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::TailCall {
                            target: CallTarget::Direct(target),
                            is_noreturn: is_nr,
                        },
                    });
                } else {
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::Jump(target),
                    });
                }
            } else {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Trap,
                });
            }
            return;
        }
        FlowControl::IndirectBranch => {
            if insn.op0_kind() == OpKind::Memory && insn.is_ip_rel_memory_operand() {
                let got_va = insn.ip_rel_memory_address();
                if index.imports_by_got_va.contains_key(&got_va)
                    || index.import_stubs.contains_key(&got_va)
                {
                    let is_nr = check_noreturn(index, got_va);
                    insns.push(LowInsn {
                        addr: va,
                        kind: LowInsnKind::TailCall {
                            target: CallTarget::Direct(got_va),
                            is_noreturn: is_nr,
                        },
                    });
                    return;
                }
            }
            let target_expr = read_op(insn, 0, Width::B64);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::IndirectJump(target_expr),
            });
            return;
        }
        FlowControl::ConditionalBranch => {
            let target = insn.near_branch_target();
            let pred = cc_to_pred(insn.condition_code());
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::BranchCond {
                    cond: LowCond::Flag(pred),
                    target,
                },
            });
            return;
        }
        FlowControl::Interrupt | FlowControl::Exception => {
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Trap,
            });
            return;
        }
        _ => {}
    }

    let op0_w = match insn.op0_kind() {
        OpKind::Register => reg_to_id_width(insn.op0_register())
            .map(|x| x.1)
            .unwrap_or(Width::B64),
        OpKind::Memory => mem_width(insn),
        _ => Width::B64,
    };

    match mn {
        Mnemonic::Nop | Mnemonic::Endbr64 => {}
        Mnemonic::Leave => {
            frame.sp_delta = 0;
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RSP,
                    expr: LowExpr::Reg(X64_RBP, Width::B64),
                },
            });
            let loaded_bp = LowExpr::Load(Box::new(LowExpr::Reg(X64_RSP, Width::B64)), Width::B64);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RBP,
                    expr: loaded_bp,
                },
            });
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RSP,
                    expr: LowExpr::BinOp(
                        BinKind::Add,
                        Box::new(LowExpr::Reg(X64_RSP, Width::B64)),
                        Box::new(LowExpr::Const(8, Width::B64)),
                        Width::B64,
                    ),
                },
            });
        }
        Mnemonic::Push => {
            frame.sp_delta -= 8;
            frame.saw_alloc = true;
            let new_rsp = LowExpr::BinOp(
                BinKind::Sub,
                Box::new(LowExpr::Reg(X64_RSP, Width::B64)),
                Box::new(LowExpr::Const(8, Width::B64)),
                Width::B64,
            );
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RSP,
                    expr: new_rsp,
                },
            });
            let val = read_op(insn, 0, Width::B64);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Store {
                    addr: LowExpr::Reg(X64_RSP, Width::B64),
                    val,
                    width: Width::B64,
                },
            });
        }
        Mnemonic::Pop => {
            frame.sp_delta += 8;
            let loaded_v = LowExpr::Load(Box::new(LowExpr::Reg(X64_RSP, Width::B64)), Width::B64);
            write_op(insn, 0, loaded_v, va, insns);
            let new_rsp = LowExpr::BinOp(
                BinKind::Add,
                Box::new(LowExpr::Reg(X64_RSP, Width::B64)),
                Box::new(LowExpr::Const(8, Width::B64)),
                Width::B64,
            );
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RSP,
                    expr: new_rsp,
                },
            });
        }
        Mnemonic::Mov
        | Mnemonic::Movdqu
        | Mnemonic::Movdqa
        | Mnemonic::Movups
        | Mnemonic::Movaps
        | Mnemonic::Movupd
        | Mnemonic::Movapd
        | Mnemonic::Vmovdqu
        | Mnemonic::Vmovdqa
        | Mnemonic::Vmovups
        | Mnemonic::Vmovaps
        | Mnemonic::Vmovupd
        | Mnemonic::Vmovapd => {
            let rhs = read_op(insn, 1, op0_w);
            write_op(insn, 0, rhs, va, insns);
        }
        Mnemonic::Movss | Mnemonic::Vmovss | Mnemonic::Movsd | Mnemonic::Vmovsd
            if insn.op_count() >= 2 && (op_is_vec(insn, 0) || op_is_vec(insn, 1)) =>
        {
            let fw = if matches!(mn, Mnemonic::Movss | Mnemonic::Vmovss) {
                Width::B32
            } else {
                Width::B64
            };
            let src_idx = if insn.op_count() >= 3 { 2 } else { 1 };
            let rhs = read_op(insn, src_idx, fw);
            write_scalar_fp_op(insn, 0, rhs, fw, va, insns);
        }
        Mnemonic::Addss
        | Mnemonic::Vaddss
        | Mnemonic::Addsd
        | Mnemonic::Vaddsd
        | Mnemonic::Subss
        | Mnemonic::Vsubss
        | Mnemonic::Subsd
        | Mnemonic::Vsubsd
        | Mnemonic::Mulss
        | Mnemonic::Vmulss
        | Mnemonic::Mulsd
        | Mnemonic::Vmulsd
        | Mnemonic::Divss
        | Mnemonic::Vdivss
        | Mnemonic::Divsd
        | Mnemonic::Vdivsd => {
            let is_ss = matches!(
                mn,
                Mnemonic::Addss
                    | Mnemonic::Vaddss
                    | Mnemonic::Subss
                    | Mnemonic::Vsubss
                    | Mnemonic::Mulss
                    | Mnemonic::Vmulss
                    | Mnemonic::Divss
                    | Mnemonic::Vdivss
            );
            let fw = if is_ss { Width::B32 } else { Width::B64 };
            let kind = match mn {
                Mnemonic::Addss | Mnemonic::Vaddss | Mnemonic::Addsd | Mnemonic::Vaddsd => {
                    BinKind::FAdd
                }
                Mnemonic::Subss | Mnemonic::Vsubss | Mnemonic::Subsd | Mnemonic::Vsubsd => {
                    BinKind::FSub
                }
                Mnemonic::Mulss | Mnemonic::Vmulss | Mnemonic::Mulsd | Mnemonic::Vmulsd => {
                    BinKind::FMul
                }
                _ => BinKind::FDiv,
            };
            let (l_idx, r_idx) = if insn.op_count() >= 3 { (1, 2) } else { (0, 1) };
            let lhs = read_op(insn, l_idx, fw);
            let rhs = read_op(insn, r_idx, fw);
            let expr = LowExpr::BinOp(kind, Box::new(lhs), Box::new(rhs), fw);
            write_scalar_fp_op(insn, 0, expr, fw, va, insns);
        }
        Mnemonic::Ucomiss
        | Mnemonic::Vucomiss
        | Mnemonic::Ucomisd
        | Mnemonic::Vucomisd
        | Mnemonic::Comiss
        | Mnemonic::Vcomiss
        | Mnemonic::Comisd
        | Mnemonic::Vcomisd => {
            let fw = if matches!(
                mn,
                Mnemonic::Ucomiss | Mnemonic::Vucomiss | Mnemonic::Comiss | Mnemonic::Vcomiss
            ) {
                Width::B32
            } else {
                Width::B64
            };
            let lhs = read_op(insn, 0, fw);
            let rhs = read_op(insn, 1, fw);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::SetFlags(LowFlagOp::FloatCmp {
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                    width: fw,
                }),
            });
        }
        Mnemonic::Cvtsi2ss | Mnemonic::Vcvtsi2ss | Mnemonic::Cvtsi2sd | Mnemonic::Vcvtsi2sd => {
            let dst_w = if matches!(mn, Mnemonic::Cvtsi2ss | Mnemonic::Vcvtsi2ss) {
                Width::B32
            } else {
                Width::B64
            };
            let src_idx = if insn.op_count() >= 3 { 2 } else { 1 };
            let src_w = match insn.op_kind(src_idx) {
                OpKind::Register => reg_to_id_width(insn.op_register(src_idx))
                    .map(|x| x.1)
                    .unwrap_or(Width::B32),
                OpKind::Memory => mem_width(insn),
                _ => Width::B32,
            };
            let rhs = read_op(insn, src_idx, src_w);
            let expr = LowExpr::UnaryOp(UnKind::IntToFloat, Box::new(rhs), dst_w);
            write_scalar_fp_op(insn, 0, expr, dst_w, va, insns);
        }
        Mnemonic::Cvttss2si
        | Mnemonic::Vcvttss2si
        | Mnemonic::Cvtss2si
        | Mnemonic::Vcvtss2si
        | Mnemonic::Cvttsd2si
        | Mnemonic::Vcvttsd2si
        | Mnemonic::Cvtsd2si
        | Mnemonic::Vcvtsd2si => {
            let src_w = if matches!(
                mn,
                Mnemonic::Cvttss2si
                    | Mnemonic::Vcvttss2si
                    | Mnemonic::Cvtss2si
                    | Mnemonic::Vcvtss2si
            ) {
                Width::B32
            } else {
                Width::B64
            };
            let rhs = read_op(insn, 1, src_w);
            let expr = LowExpr::UnaryOp(UnKind::FloatToInt, Box::new(rhs), op0_w);
            write_op(insn, 0, expr, va, insns);
        }
        Mnemonic::Cvtss2sd | Mnemonic::Vcvtss2sd | Mnemonic::Cvtsd2ss | Mnemonic::Vcvtsd2ss => {
            let dst_w = if matches!(mn, Mnemonic::Cvtss2sd | Mnemonic::Vcvtss2sd) {
                Width::B64
            } else {
                Width::B32
            };
            let src_w = if dst_w == Width::B64 {
                Width::B32
            } else {
                Width::B64
            };
            let src_idx = if insn.op_count() >= 3 { 2 } else { 1 };
            let rhs = read_op(insn, src_idx, src_w);
            let expr = LowExpr::UnaryOp(UnKind::FloatCast, Box::new(rhs), dst_w);
            write_scalar_fp_op(insn, 0, expr, dst_w, va, insns);
        }
        Mnemonic::Minss
        | Mnemonic::Vminss
        | Mnemonic::Minsd
        | Mnemonic::Vminsd
        | Mnemonic::Maxss
        | Mnemonic::Vmaxss
        | Mnemonic::Maxsd
        | Mnemonic::Vmaxsd => {
            let fw = if matches!(
                mn,
                Mnemonic::Minss | Mnemonic::Vminss | Mnemonic::Maxss | Mnemonic::Vmaxss
            ) {
                Width::B32
            } else {
                Width::B64
            };
            let pred = if matches!(
                mn,
                Mnemonic::Minss | Mnemonic::Vminss | Mnemonic::Minsd | Mnemonic::Vminsd
            ) {
                CmpPred::Slt
            } else {
                CmpPred::Sgt
            };
            let (l_idx, r_idx) = if insn.op_count() >= 3 { (1, 2) } else { (0, 1) };
            let lhs = read_op(insn, l_idx, fw);
            let rhs = read_op(insn, r_idx, fw);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::SetFlags(LowFlagOp::FloatCmp {
                    lhs: Box::new(lhs.clone()),
                    rhs: Box::new(rhs.clone()),
                    width: fw,
                }),
            });
            let expr = LowExpr::Select {
                cond: LowCond::Flag(pred),
                t_val: Box::new(lhs),
                f_val: Box::new(rhs),
                width: fw,
            };
            write_scalar_fp_op(insn, 0, expr, fw, va, insns);
        }
        Mnemonic::Rol | Mnemonic::Ror => {
            let lhs = read_op(insn, 0, op0_w);
            let w_bits = op0_w.bits() as u64;
            let cnt_raw = read_op(insn, 1, op0_w);
            let mask_c = LowExpr::Const(w_bits - 1, op0_w);
            let sh = LowExpr::BinOp(
                BinKind::And,
                Box::new(cnt_raw),
                Box::new(mask_c.clone()),
                op0_w,
            );
            let inv_sh = LowExpr::BinOp(
                BinKind::And,
                Box::new(LowExpr::BinOp(
                    BinKind::Sub,
                    Box::new(LowExpr::Const(w_bits, op0_w)),
                    Box::new(sh.clone()),
                    op0_w,
                )),
                Box::new(mask_c),
                op0_w,
            );
            let (l_sh, r_sh) = if mn == Mnemonic::Rol {
                (sh, inv_sh)
            } else {
                (inv_sh, sh)
            };
            let expr = LowExpr::BinOp(
                BinKind::Or,
                Box::new(LowExpr::BinOp(
                    BinKind::Shl,
                    Box::new(lhs.clone()),
                    Box::new(l_sh),
                    op0_w,
                )),
                Box::new(LowExpr::BinOp(
                    BinKind::Lshr,
                    Box::new(lhs),
                    Box::new(r_sh),
                    op0_w,
                )),
                op0_w,
            );
            write_op(insn, 0, expr, va, insns);
        }
        Mnemonic::Popcnt => {
            let src_w = op0_w;
            let rhs = read_op(insn, 1, src_w);
            let expr = LowExpr::UnaryOp(UnKind::Popcount, Box::new(rhs), src_w);
            write_op(insn, 0, expr, va, insns);
        }
        Mnemonic::Andps | Mnemonic::Andpd | Mnemonic::Vandps | Mnemonic::Vandpd
            if is_fp_abs_mem_op(index, insn) =>
        {
            let fw = if matches!(mn, Mnemonic::Andps | Mnemonic::Vandps) {
                Width::B32
            } else {
                Width::B64
            };
            let src_idx = if insn.op_count() >= 3 { 1 } else { 0 };
            let expr = LowExpr::UnaryOp(UnKind::FAbs, Box::new(read_op(insn, src_idx, fw)), fw);
            write_scalar_fp_op(insn, 0, expr, fw, va, insns);
        }
        Mnemonic::Andps | Mnemonic::Andpd | Mnemonic::Vandps | Mnemonic::Vandpd => {
            let fw = if matches!(mn, Mnemonic::Andps | Mnemonic::Vandps) {
                Width::B32
            } else {
                Width::B64
            };
            let (l_idx, r_idx) = if insn.op_count() >= 3 { (1, 2) } else { (0, 1) };
            let lhs = read_op(insn, l_idx, fw);
            let rhs = read_op(insn, r_idx, fw);
            let expr = LowExpr::BinOp(BinKind::And, Box::new(lhs), Box::new(rhs), fw);
            write_scalar_fp_op(insn, 0, expr, fw, va, insns);
        }
        Mnemonic::Andnps | Mnemonic::Andnpd | Mnemonic::Vandnps | Mnemonic::Vandnpd => {
            let fw = if matches!(mn, Mnemonic::Andnps | Mnemonic::Vandnps) {
                Width::B32
            } else {
                Width::B64
            };
            let (l_idx, r_idx) = if insn.op_count() >= 3 { (1, 2) } else { (0, 1) };
            let lhs = read_op(insn, l_idx, fw);
            let rhs = read_op(insn, r_idx, fw);
            let expr = LowExpr::BinOp(
                BinKind::And,
                Box::new(LowExpr::UnaryOp(UnKind::Not, Box::new(lhs), fw)),
                Box::new(rhs),
                fw,
            );
            write_scalar_fp_op(insn, 0, expr, fw, va, insns);
        }
        Mnemonic::Orps | Mnemonic::Orpd | Mnemonic::Vorps | Mnemonic::Vorpd => {
            let fw = if matches!(mn, Mnemonic::Orps | Mnemonic::Vorps) {
                Width::B32
            } else {
                Width::B64
            };
            let (l_idx, r_idx) = if insn.op_count() >= 3 { (1, 2) } else { (0, 1) };
            let lhs = read_op(insn, l_idx, fw);
            let rhs = read_op(insn, r_idx, fw);
            let expr = LowExpr::BinOp(BinKind::Or, Box::new(lhs), Box::new(rhs), fw);
            write_scalar_fp_op(insn, 0, expr, fw, va, insns);
        }
        Mnemonic::Cmpss | Mnemonic::Vcmpss | Mnemonic::Cmpsd | Mnemonic::Vcmpsd
            if insn.op_count() >= 3 =>
        {
            let fw = if matches!(mn, Mnemonic::Cmpss | Mnemonic::Vcmpss) {
                Width::B32
            } else {
                Width::B64
            };
            let (l_idx, r_idx) = if insn.op_count() >= 4 { (1, 2) } else { (0, 1) };
            let pred = match insn.immediate8() & 0x7 {
                0 => CmpPred::Eq,
                1 => CmpPred::Slt,
                2 => CmpPred::Sle,
                4 => CmpPred::Ne,
                5 => CmpPred::Sge,
                6 => CmpPred::Sgt,
                _ => CmpPred::Eq,
            };
            let lhs = read_op(insn, l_idx, fw);
            let rhs = read_op(insn, r_idx, fw);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::SetFlags(LowFlagOp::FloatCmp {
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                    width: fw,
                }),
            });
            let expr = LowExpr::Select {
                cond: LowCond::Flag(pred),
                t_val: Box::new(LowExpr::Const(fw.mask(), fw)),
                f_val: Box::new(LowExpr::Const(0, fw)),
                width: fw,
            };
            write_scalar_fp_op(insn, 0, expr, fw, va, insns);
        }
        Mnemonic::Xorps | Mnemonic::Xorpd | Mnemonic::Vxorps | Mnemonic::Vxorpd
            if is_fp_neg_mem_op(index, insn) =>
        {
            let fw = if matches!(mn, Mnemonic::Xorps | Mnemonic::Vxorps) {
                Width::B32
            } else {
                Width::B64
            };
            let src_idx = if insn.op_count() >= 3 { 1 } else { 0 };
            let expr = LowExpr::UnaryOp(UnKind::FNeg, Box::new(read_op(insn, src_idx, fw)), fw);
            write_scalar_fp_op(insn, 0, expr, fw, va, insns);
        }
        Mnemonic::Movzx => {
            let src_w = match insn.op1_kind() {
                OpKind::Register => reg_to_id_width(insn.op1_register())
                    .map(|x| x.1)
                    .unwrap_or(Width::B8),
                OpKind::Memory => mem_width(insn),
                _ => Width::B8,
            };
            let rhs = LowExpr::UnaryOp(UnKind::Zext, Box::new(read_op(insn, 1, src_w)), op0_w);
            write_op(insn, 0, rhs, va, insns);
        }
        Mnemonic::Movsx | Mnemonic::Movsxd => {
            let src_w = match insn.op1_kind() {
                OpKind::Register => reg_to_id_width(insn.op1_register())
                    .map(|x| x.1)
                    .unwrap_or(Width::B32),
                OpKind::Memory => mem_width(insn),
                _ => Width::B32,
            };
            let rhs = LowExpr::UnaryOp(UnKind::Sext, Box::new(read_op(insn, 1, src_w)), op0_w);
            write_op(insn, 0, rhs, va, insns);
        }
        Mnemonic::Cbw => {
            let rhs = LowExpr::UnaryOp(
                UnKind::Sext,
                Box::new(read_reg_expr(Register::AL)),
                Width::B16,
            );
            let ins = LowExpr::BitInsert {
                base: Box::new(LowExpr::Reg(X64_RAX, Width::B64)),
                val: Box::new(rhs),
                lsb: 0,
                width: Width::B16,
            };
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RAX,
                    expr: ins,
                },
            });
        }
        Mnemonic::Cwde => {
            let rhs = LowExpr::UnaryOp(
                UnKind::Sext,
                Box::new(read_reg_expr(Register::AX)),
                Width::B32,
            );
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RAX,
                    expr: LowExpr::UnaryOp(UnKind::Zext, Box::new(rhs), Width::B64),
                },
            });
        }
        Mnemonic::Cdqe => {
            let rhs = LowExpr::UnaryOp(
                UnKind::Sext,
                Box::new(read_reg_expr(Register::EAX)),
                Width::B64,
            );
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign {
                    dst: X64_RAX,
                    expr: rhs,
                },
            });
        }
        Mnemonic::Cdq | Mnemonic::Cqo => {
            let w = if mn == Mnemonic::Cdq {
                Width::B32
            } else {
                Width::B64
            };
            let shift = (w.bits() - 1) as u64;
            let rax = read_reg_as_width(
                if w == Width::B32 {
                    Register::EAX
                } else {
                    Register::RAX
                },
                w,
            );
            let sign = LowExpr::BinOp(
                BinKind::Ashr,
                Box::new(rax),
                Box::new(LowExpr::Const(shift, w)),
                w,
            );
            let expr = if w == Width::B32 {
                LowExpr::UnaryOp(UnKind::Zext, Box::new(sign), Width::B64)
            } else {
                sign
            };
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Assign { dst: X64_RDX, expr },
            });
        }
        Mnemonic::Lea => {
            let mut addr = mem_addr_expr(insn);
            if op0_w == Width::B32 {
                addr = LowExpr::UnaryOp(UnKind::Trunc, Box::new(addr), Width::B32);
            }
            write_op(insn, 0, addr, va, insns);
        }
        Mnemonic::Xchg => {
            // The first operand is kept before it is overwritten: otherwise the second would get
            // the value just written (`xchg [m], eax` would leave `eax` as it was).
            let a = read_op(insn, 0, op0_w);
            let b = read_op(insn, 1, op0_w);
            assign(REG_TMP0, a, va, insns);
            write_op(insn, 0, b, va, insns);
            write_op(insn, 1, LowExpr::Reg(REG_TMP0, op0_w), va, insns);
        }
        Mnemonic::Bswap => {
            let v = read_op(insn, 0, op0_w);
            write_op(
                insn,
                0,
                LowExpr::Intrinsic(format!("bswap({})", op0_w.bits())),
                va,
                insns,
            );
            let _ = v;
        }
        Mnemonic::Add
        | Mnemonic::Sub
        | Mnemonic::And
        | Mnemonic::Or
        | Mnemonic::Xor
        | Mnemonic::Shl
        | Mnemonic::Sal
        | Mnemonic::Shr
        | Mnemonic::Sar => {
            if matches!(mn, Mnemonic::Add | Mnemonic::Sub)
                && insn.op0_kind() == OpKind::Register
                && insn.op0_register() == Register::RSP
                && matches!(
                    insn.op1_kind(),
                    OpKind::Immediate8to64 | OpKind::Immediate32to64 | OpKind::Immediate8
                )
                && let LowExpr::Const(imm, _) = read_op(insn, 1, Width::B64)
            {
                let d = imm as i64;
                if mn == Mnemonic::Sub {
                    frame.sp_delta -= d;
                    frame.saw_alloc = true;
                } else {
                    frame.sp_delta += d;
                }
            }

            let kind = match mn {
                Mnemonic::Add => BinKind::Add,
                Mnemonic::Sub => BinKind::Sub,
                Mnemonic::And => BinKind::And,
                Mnemonic::Or => BinKind::Or,
                Mnemonic::Xor => BinKind::Xor,
                Mnemonic::Shl | Mnemonic::Sal => BinKind::Shl,
                Mnemonic::Shr => BinKind::Lshr,
                Mnemonic::Sar => BinKind::Ashr,
                _ => unreachable!(),
            };
            if mn == Mnemonic::Xor
                && insn.op0_kind() == OpKind::Register
                && insn.op1_kind() == OpKind::Register
                && insn.op0_register() == insn.op1_register()
            {
                let z = LowExpr::Const(0, op0_w);
                let dst = write_op(insn, 0, z.clone(), va, insns);
                let _ = dst;
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::Result {
                        val: Box::new(LowExpr::Const(0, op0_w)),
                        width: op0_w,
                    }),
                });
                return;
            }
            let lhs = read_op(insn, 0, op0_w);
            let rhs = read_op(insn, 1, op0_w);
            let expr = LowExpr::BinOp(kind, Box::new(lhs.clone()), Box::new(rhs.clone()), op0_w);
            let res_reg = write_op(insn, 0, expr, va, insns);
            match mn {
                Mnemonic::Add => insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::Add {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: op0_w,
                        res_reg,
                    }),
                }),
                Mnemonic::Sub => insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: op0_w,
                        res_reg,
                    }),
                }),
                Mnemonic::And => insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::And {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        width: op0_w,
                        res_reg,
                    }),
                }),
                Mnemonic::Or
                | Mnemonic::Xor
                | Mnemonic::Shl
                | Mnemonic::Sal
                | Mnemonic::Shr
                | Mnemonic::Sar => {
                    if let Some(id) = res_reg {
                        let res_val = if id >= REG_VEC_BASE || op0_w == Width::B64 {
                            LowExpr::Reg(id, op0_w)
                        } else {
                            LowExpr::BitSlice {
                                base: Box::new(LowExpr::Reg(id, Width::B64)),
                                lsb: 0,
                                width: op0_w,
                            }
                        };
                        insns.push(LowInsn {
                            addr: va,
                            kind: LowInsnKind::SetFlags(LowFlagOp::Result {
                                val: Box::new(res_val),
                                width: op0_w,
                            }),
                        });
                    }
                }
                _ => {}
            }
        }
        Mnemonic::Mul | Mnemonic::Imul if insn.op_count() == 1 => {
            lift_x64_widening_mul(mn == Mnemonic::Imul, insn, op0_w, va, insns);
        }
        Mnemonic::Imul => {
            // `imul r, r/m` and `imul r, r/m, imm`: the low half of the signed product.
            let (a_idx, b_idx) = if insn.op_count() == 3 { (1, 2) } else { (0, 1) };
            let a = read_op(insn, a_idx, op0_w);
            let b = read_op(insn, b_idx, op0_w);
            let lo = LowExpr::BinOp(
                BinKind::Mul,
                Box::new(a.clone()),
                Box::new(b.clone()),
                op0_w,
            );
            write_op(insn, 0, lo.clone(), va, insns);
            insns.push(mul_flags(true, mul_hi(true, a, b, op0_w), lo, op0_w, va));
        }
        Mnemonic::Div | Mnemonic::Idiv => {
            lift_x64_div(mn == Mnemonic::Idiv, insn, op0_w, va, insns);
        }
        Mnemonic::Neg | Mnemonic::Not => {
            let uk = if mn == Mnemonic::Neg {
                UnKind::Neg
            } else {
                UnKind::Not
            };
            let lhs = read_op(insn, 0, op0_w);
            let expr = LowExpr::UnaryOp(uk, Box::new(lhs.clone()), op0_w);
            let res_reg = write_op(insn, 0, expr, va, insns);
            if mn == Mnemonic::Neg {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                        lhs: Box::new(LowExpr::Const(0, op0_w)),
                        rhs: Box::new(lhs),
                        width: op0_w,
                        res_reg,
                    }),
                });
            }
        }
        Mnemonic::Inc | Mnemonic::Dec => {
            let bk = if mn == Mnemonic::Inc {
                BinKind::Add
            } else {
                BinKind::Sub
            };
            let lhs = read_op(insn, 0, op0_w);
            let one = LowExpr::Const(1, op0_w);
            let expr = LowExpr::BinOp(bk, Box::new(lhs.clone()), Box::new(one.clone()), op0_w);
            let res_reg = write_op(insn, 0, expr, va, insns);
            let fop = if mn == Mnemonic::Inc {
                LowFlagOp::Add {
                    lhs: Box::new(lhs),
                    rhs: Box::new(one),
                    width: op0_w,
                    res_reg,
                }
            } else {
                LowFlagOp::Sub {
                    lhs: Box::new(lhs),
                    rhs: Box::new(one),
                    width: op0_w,
                    res_reg,
                }
            };
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::SetFlags(fop),
            });
        }
        Mnemonic::Cmp => {
            let lhs = read_op(insn, 0, op0_w);
            let rhs = read_op(insn, 1, op0_w);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::SetFlags(LowFlagOp::Sub {
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                    width: op0_w,
                    res_reg: None,
                }),
            });
        }
        Mnemonic::Test => {
            let lhs = read_op(insn, 0, op0_w);
            let rhs = read_op(insn, 1, op0_w);
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::SetFlags(LowFlagOp::And {
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                    width: op0_w,
                    res_reg: None,
                }),
            });
        }
        Mnemonic::Bt => {
            let val = read_op(insn, 0, op0_w);
            // A register bit index counts modulo the operand size: test bit 0 of the value shifted
            // right by it. With a memory operand it can reach past the operand, which is not
            // modeled; the flags are then left unknown.
            let (val, bit) = match insn.op1_kind() {
                OpKind::Immediate8 => (val, insn.immediate8() % op0_w.bits() as u8),
                OpKind::Register if insn.op0_kind() == OpKind::Register => {
                    let idx = LowExpr::BinOp(
                        BinKind::And,
                        Box::new(read_op(insn, 1, op0_w)),
                        Box::new(LowExpr::Const(u64::from(op0_w.bits()) - 1, op0_w)),
                        op0_w,
                    );
                    let shifted =
                        LowExpr::BinOp(BinKind::Lshr, Box::new(val), Box::new(idx), op0_w);
                    (shifted, 0)
                }
                _ => return,
            };
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::SetFlags(LowFlagOp::BitTest {
                    val: Box::new(val),
                    bit,
                    width: op0_w,
                }),
            });
        }
        _ if insn.condition_code() != ConditionCode::None => {
            let pred = cc_to_pred(insn.condition_code());
            if insn.op_count() == 1 {
                let expr = LowExpr::Select {
                    cond: LowCond::Flag(pred),
                    t_val: Box::new(LowExpr::Const(1, op0_w)),
                    f_val: Box::new(LowExpr::Const(0, op0_w)),
                    width: op0_w,
                };
                write_op(insn, 0, expr, va, insns);
            } else if insn.op_count() == 2 {
                let t_val = read_op(insn, 1, op0_w);
                let f_val = read_op(insn, 0, op0_w);
                let expr = LowExpr::Select {
                    cond: LowCond::Flag(pred),
                    t_val: Box::new(t_val),
                    f_val: Box::new(f_val),
                    width: op0_w,
                };
                write_op(insn, 0, expr, va, insns);
            }
        }
        Mnemonic::Vzeroupper | Mnemonic::Vzeroall => {}
        _ if try_lift_x64_vector(insn, va, op0_w, insns) => {}
        _ => {
            let text = format!("{mn:?}");
            if insn.op0_kind() == OpKind::Register
                && let Some((id, _, _)) = reg_to_id_width(insn.op0_register())
            {
                insns.push(LowInsn {
                    addr: va,
                    kind: LowInsnKind::Assign {
                        dst: id,
                        expr: LowExpr::Intrinsic(text),
                    },
                });
                return;
            }
            insns.push(LowInsn {
                addr: va,
                kind: LowInsnKind::Intrinsic(text),
            });
        }
    }
}
