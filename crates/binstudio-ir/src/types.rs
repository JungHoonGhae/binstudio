//! Core `BinIR` scalar/vector types, operators, and 4-ABI definitions.

use binstudio_loader::{BinaryArch, BinaryFormat};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ValueId(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlockId(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VarId(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Width {
    B8,
    B16,
    B32,
    B64,
    B128,
    B256,
}

impl Width {
    #[inline]
    pub fn bits(self) -> u32 {
        match self {
            Width::B8 => 8,
            Width::B16 => 16,
            Width::B32 => 32,
            Width::B64 => 64,
            Width::B128 => 128,
            Width::B256 => 256,
        }
    }

    #[inline]
    pub fn bytes(self) -> u32 {
        self.bits() / 8
    }

    #[inline]
    pub fn mask(self) -> u64 {
        match self {
            Width::B8 => 0xff,
            Width::B16 => 0xffff,
            Width::B32 => 0xffff_ffff,
            Width::B64 | Width::B128 | Width::B256 => u64::MAX,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BinKind {
    Add,
    Sub,
    Mul,
    UDiv,
    SDiv,
    URem,
    SRem,
    And,
    Or,
    Xor,
    Shl,
    Lshr,
    Ashr,
    FAdd,
    FSub,
    FMul,
    FDiv,
    /// The high half of the full product of two unsigned values: `umulh`, or the `rdx` (`edx`,
    /// `dx`) of an x86 `mul`.
    UMulHi,
    /// The high half of the full product of two signed values: `smulh`, or the `rdx` (`edx`,
    /// `dx`) of an x86 one-operand `imul`.
    SMulHi,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnKind {
    Neg,
    Not,
    Zext,
    Sext,
    Trunc,
    FNeg,
    FAbs,
    IntToFloat,
    UintToFloat,
    FloatToInt,
    FloatToUint,
    FloatCast,
    Popcount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CmpPred {
    Eq,
    Ne,
    Ult,
    Ule,
    Ugt,
    Uge,
    Slt,
    Sle,
    Sgt,
    Sge,
    /// The sign flag (x86 `s`, arm64 `mi`) is set, or clear. This and the two pairs below name a
    /// flag rather than a comparison: only a `FlagCond` reads them, and `simplify` replaces it
    /// with what the instruction that set the flags makes of that flag (`is_flag_only`).
    Negative,
    NonNegative,
    /// The overflow flag (x86 `o`, arm64 `vs`) is set, or clear.
    Overflow,
    NoOverflow,
    /// The x86 parity flag (`p`) is set, or clear.
    Parity,
    NoParity,
}

impl CmpPred {
    pub fn invert(self) -> Self {
        match self {
            CmpPred::Eq => CmpPred::Ne,
            CmpPred::Ne => CmpPred::Eq,
            CmpPred::Ult => CmpPred::Uge,
            CmpPred::Ule => CmpPred::Ugt,
            CmpPred::Ugt => CmpPred::Ule,
            CmpPred::Uge => CmpPred::Ult,
            CmpPred::Slt => CmpPred::Sge,
            CmpPred::Sle => CmpPred::Sgt,
            CmpPred::Sgt => CmpPred::Sle,
            CmpPred::Sge => CmpPred::Slt,
            CmpPred::Negative => CmpPred::NonNegative,
            CmpPred::NonNegative => CmpPred::Negative,
            CmpPred::Overflow => CmpPred::NoOverflow,
            CmpPred::NoOverflow => CmpPred::Overflow,
            CmpPred::Parity => CmpPred::NoParity,
            CmpPred::NoParity => CmpPred::Parity,
        }
    }

    /// Whether this names a flag, not a comparison of two values: a `Cmp` never has one.
    pub fn is_flag_only(self) -> bool {
        matches!(
            self,
            CmpPred::Negative
                | CmpPred::NonNegative
                | CmpPred::Overflow
                | CmpPred::NoOverflow
                | CmpPred::Parity
                | CmpPred::NoParity
        )
    }

    pub fn is_signed(self) -> bool {
        matches!(
            self,
            CmpPred::Slt | CmpPred::Sle | CmpPred::Sgt | CmpPred::Sge
        )
    }

    pub fn is_unsigned(self) -> bool {
        matches!(
            self,
            CmpPred::Ult | CmpPred::Ule | CmpPred::Ugt | CmpPred::Uge
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlagOpKind {
    Sub,
    Add,
    And,
    Result,
    BitTest,
    Ccmp,
    FloatCmp,
    /// x86 `mul` and `imul`: the carry and overflow flags are set when `lhs`, the high half of the
    /// product, differs from `rhs`, what it would be if the low half held the whole product.
    MulOverflow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallTarget {
    Direct(u64),
    Indirect,
    Named(String),
}

/// Supported v0.1 calling convention profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiKind {
    Aapcs64,
    DarwinArm64,
    SysVAmd64,
    Win64,
}

/// Calling convention metadata used during SSA lifting and argument recovery.
#[derive(Clone, Copy, Debug)]
pub struct AbiProfile {
    pub kind: AbiKind,
    pub sp_reg: u16,
    pub fp_reg: u16,
    pub ret_reg: u16,
    pub fp_ret_reg: u16,
    pub arg_regs: &'static [u16],
    pub fp_arg_regs: &'static [u16],
    pub callee_saved: &'static [u16],
    pub callee_saved_vec: &'static [u16],
    pub variadic_on_stack: bool,
    pub shadow_space_bytes: u16,
    pub red_zone_bytes: u16,
    pub reserved_reg: Option<u16>,
    pub positional_fp_slots: bool,
}

pub const ARM64_SP: u16 = 31;
pub const ARM64_FP: u16 = 29;
pub const ARM64_LR: u16 = 30;
pub const ARM64_RESERVED_DARWIN: u16 = 18;
pub const ARM64_ARG_REGS: &[u16] = &[0, 1, 2, 3, 4, 5, 6, 7];
pub const ARM64_CALLEE_SAVED: &[u16] = &[19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30];

pub const X64_RAX: u16 = 0;
pub const X64_RCX: u16 = 1;
pub const X64_RDX: u16 = 2;
pub const X64_RBX: u16 = 3;
pub const X64_RSP: u16 = 4;
pub const X64_RBP: u16 = 5;
pub const X64_RSI: u16 = 6;
pub const X64_RDI: u16 = 7;
pub const X64_R8: u16 = 8;
pub const X64_R9: u16 = 9;
pub const X64_R10: u16 = 10;
pub const X64_R11: u16 = 11;
pub const X64_R12: u16 = 12;
pub const X64_R13: u16 = 13;
pub const X64_R14: u16 = 14;
pub const X64_R15: u16 = 15;
pub const X64_SYSV_ARG_REGS: &[u16] = &[X64_RDI, X64_RSI, X64_RDX, X64_RCX, X64_R8, X64_R9];
pub const X64_SYSV_CALLEE_SAVED: &[u16] = &[X64_RBX, X64_RBP, 12, 13, 14, 15];
pub const X64_WIN64_ARG_REGS: &[u16] = &[X64_RCX, X64_RDX, X64_R8, X64_R9];
pub const X64_WIN64_CALLEE_SAVED: &[u16] = &[X64_RBX, X64_RBP, X64_RDI, X64_RSI, 12, 13, 14, 15];

pub const REG_FLAGS: u16 = 64;
/// Pseudo-register the lifters write with an indirect call's target expression just before the
/// `Call { target: CallTarget::Indirect }`, so SSA lowering keeps what is called (a register, a
/// function-pointer field, or a vtable slot) instead of only the fact that a call happened.
pub const REG_CALL_TARGET: u16 = 65;
/// Pseudo-register the jump-table pass assigns, at the start of the block that ends in a recovered
/// jump table, with the `switch` index. The index is computed from the registers as they are at
/// that point; by the jump itself the code has usually overwritten them with the table entry.
pub const REG_SWITCH_INDEX: u16 = 66;
/// Pseudo-registers a lifter writes with the results of an instruction that has two outputs
/// (`div` writes a quotient and a remainder, `xchg` both operands) before it writes the
/// destinations, so that neither result is computed from a register the instruction has already
/// overwritten.
pub const REG_TMP0: u16 = 67;
pub const REG_TMP1: u16 = 68;
pub const REG_VEC_BASE: u16 = 128;

pub const ARM64_FP_ARG_REGS: &[u16] = &[
    REG_VEC_BASE,
    REG_VEC_BASE + 1,
    REG_VEC_BASE + 2,
    REG_VEC_BASE + 3,
    REG_VEC_BASE + 4,
    REG_VEC_BASE + 5,
    REG_VEC_BASE + 6,
    REG_VEC_BASE + 7,
];
pub const ARM64_CALLEE_SAVED_VEC: &[u16] = &[
    REG_VEC_BASE + 8,
    REG_VEC_BASE + 9,
    REG_VEC_BASE + 10,
    REG_VEC_BASE + 11,
    REG_VEC_BASE + 12,
    REG_VEC_BASE + 13,
    REG_VEC_BASE + 14,
    REG_VEC_BASE + 15,
];
pub const X64_SYSV_FP_ARG_REGS: &[u16] = &[
    REG_VEC_BASE,
    REG_VEC_BASE + 1,
    REG_VEC_BASE + 2,
    REG_VEC_BASE + 3,
    REG_VEC_BASE + 4,
    REG_VEC_BASE + 5,
    REG_VEC_BASE + 6,
    REG_VEC_BASE + 7,
];
pub const X64_WIN64_FP_ARG_REGS: &[u16] = &[
    REG_VEC_BASE,
    REG_VEC_BASE + 1,
    REG_VEC_BASE + 2,
    REG_VEC_BASE + 3,
];
pub const X64_WIN64_CALLEE_SAVED_VEC: &[u16] = &[
    REG_VEC_BASE + 6,
    REG_VEC_BASE + 7,
    REG_VEC_BASE + 8,
    REG_VEC_BASE + 9,
    REG_VEC_BASE + 10,
    REG_VEC_BASE + 11,
    REG_VEC_BASE + 12,
    REG_VEC_BASE + 13,
    REG_VEC_BASE + 14,
    REG_VEC_BASE + 15,
];

impl AbiProfile {
    pub fn for_binary(arch: BinaryArch, format: BinaryFormat) -> Self {
        match (arch, format) {
            (BinaryArch::Arm64, BinaryFormat::MachO) => AbiProfile {
                kind: AbiKind::DarwinArm64,
                sp_reg: ARM64_SP,
                fp_reg: ARM64_FP,
                ret_reg: 0,
                fp_ret_reg: REG_VEC_BASE,
                arg_regs: ARM64_ARG_REGS,
                fp_arg_regs: ARM64_FP_ARG_REGS,
                callee_saved: ARM64_CALLEE_SAVED,
                callee_saved_vec: ARM64_CALLEE_SAVED_VEC,
                variadic_on_stack: true,
                shadow_space_bytes: 0,
                red_zone_bytes: 0,
                reserved_reg: Some(ARM64_RESERVED_DARWIN),
                positional_fp_slots: false,
            },
            (BinaryArch::Arm64, _) => AbiProfile {
                kind: AbiKind::Aapcs64,
                sp_reg: ARM64_SP,
                fp_reg: ARM64_FP,
                ret_reg: 0,
                fp_ret_reg: REG_VEC_BASE,
                arg_regs: ARM64_ARG_REGS,
                fp_arg_regs: ARM64_FP_ARG_REGS,
                callee_saved: ARM64_CALLEE_SAVED,
                callee_saved_vec: ARM64_CALLEE_SAVED_VEC,
                variadic_on_stack: false,
                shadow_space_bytes: 0,
                red_zone_bytes: 0,
                reserved_reg: None,
                positional_fp_slots: false,
            },
            (BinaryArch::X86_64, BinaryFormat::Pe) => AbiProfile {
                kind: AbiKind::Win64,
                sp_reg: X64_RSP,
                fp_reg: X64_RBP,
                ret_reg: X64_RAX,
                fp_ret_reg: REG_VEC_BASE,
                arg_regs: X64_WIN64_ARG_REGS,
                fp_arg_regs: X64_WIN64_FP_ARG_REGS,
                callee_saved: X64_WIN64_CALLEE_SAVED,
                callee_saved_vec: X64_WIN64_CALLEE_SAVED_VEC,
                variadic_on_stack: false,
                shadow_space_bytes: 32,
                red_zone_bytes: 0,
                reserved_reg: None,
                positional_fp_slots: true,
            },
            (BinaryArch::X86_64, _) => AbiProfile {
                kind: AbiKind::SysVAmd64,
                sp_reg: X64_RSP,
                fp_reg: X64_RBP,
                ret_reg: X64_RAX,
                fp_ret_reg: REG_VEC_BASE,
                arg_regs: X64_SYSV_ARG_REGS,
                fp_arg_regs: X64_SYSV_FP_ARG_REGS,
                callee_saved: X64_SYSV_CALLEE_SAVED,
                callee_saved_vec: &[],
                variadic_on_stack: false,
                shadow_space_bytes: 0,
                red_zone_bytes: 128,
                reserved_reg: None,
                positional_fp_slots: false,
            },
        }
    }

    #[inline]
    pub fn is_callee_saved(&self, reg: u16) -> bool {
        self.callee_saved.contains(&reg) || self.callee_saved_vec.contains(&reg)
    }

    #[inline]
    pub fn is_reserved(&self, reg: u16) -> bool {
        self.reserved_reg == Some(reg)
    }

    /// The parameter index of the argument the caller passed on the stack at `off` bytes above the
    /// stack pointer on entry, when `off` starts one of the first 32 eight-byte argument slots.
    /// Stack arguments follow the register arguments; on x86-64 they sit above the return address
    /// and, on Win64, the four-slot home area. Darwin packs arguments smaller than eight bytes
    /// more tightly than this; those are not mapped.
    pub fn stack_param_index(&self, off: i64) -> Option<u16> {
        let base = match self.kind {
            AbiKind::SysVAmd64 | AbiKind::Win64 => 8 + i64::from(self.shadow_space_bytes),
            AbiKind::Aapcs64 | AbiKind::DarwinArm64 => 0,
        };
        let rel = off.checked_sub(base)?;
        if rel < 0 || rel % 8 != 0 || rel / 8 >= 32 {
            return None;
        }
        Some(self.arg_regs.len() as u16 + (rel / 8) as u16)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_four_abi_profiles() {
        let darwin = AbiProfile::for_binary(BinaryArch::Arm64, BinaryFormat::MachO);
        assert_eq!(darwin.kind, AbiKind::DarwinArm64);
        assert_eq!(darwin.stack_param_index(0), Some(8));
        assert_eq!(darwin.stack_param_index(4), None);
        assert!(darwin.variadic_on_stack);
        assert_eq!(darwin.reserved_reg, Some(18));
        assert_eq!(darwin.fp_arg_regs.len(), 8);
        assert_eq!(darwin.callee_saved_vec.len(), 8);

        let aapcs = AbiProfile::for_binary(BinaryArch::Arm64, BinaryFormat::Elf);
        assert_eq!(aapcs.kind, AbiKind::Aapcs64);
        assert!(!aapcs.variadic_on_stack);
        assert_eq!(aapcs.reserved_reg, None);

        let sysv = AbiProfile::for_binary(BinaryArch::X86_64, BinaryFormat::Elf);
        assert_eq!(sysv.kind, AbiKind::SysVAmd64);
        assert_eq!(sysv.arg_regs[0], X64_RDI);
        assert_eq!(sysv.shadow_space_bytes, 0);
        assert_eq!(sysv.red_zone_bytes, 128);
        assert!(!sysv.positional_fp_slots);

        let win64 = AbiProfile::for_binary(BinaryArch::X86_64, BinaryFormat::Pe);
        assert_eq!(win64.kind, AbiKind::Win64);
        assert_eq!(win64.arg_regs[0], X64_RCX);
        assert_eq!(win64.shadow_space_bytes, 32);
        assert!(win64.positional_fp_slots);
        assert_eq!(win64.callee_saved_vec.len(), 10);
    }
}
