//! Unified ARM64 (`exarmo-aarch64 0.4.0`) and x86_64 (`iced-x86 1.22.0`) disassembler.

use crate::format::BinaryArch;
use exarmo_aarch64::{BranchKind, decode_word};
use iced_x86::{
    Decoder as X64Decoder, DecoderOptions as X64Opts, FlowControl, Formatter, IntelFormatter,
};
use smallvec::SmallVec;

/// A single decoded machine instruction for display and CFG construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedInsn {
    pub va: u64,
    pub bytes: SmallVec<[u8; 16]>,
    pub mnemonic: String,
    pub operands: String,
    pub call_target: Option<u64>,
    pub branch_target: Option<u64>,
    pub is_return: bool,
}

impl DecodedInsn {
    /// Lowercase hexadecimal representation of the raw instruction bytes.
    pub fn bytes_hex(&self) -> String {
        let mut out = String::with_capacity(self.bytes.len() * 2);
        for &b in &self.bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
}

/// Disassembles up to `max_insns` instructions from `bytes` starting at `start_va`.
pub fn disassemble_slice(
    arch: BinaryArch,
    start_va: u64,
    bytes: &[u8],
    max_insns: usize,
) -> Vec<DecodedInsn> {
    if max_insns == 0 || bytes.is_empty() {
        return Vec::new();
    }
    match arch {
        BinaryArch::Arm64 => disassemble_arm64(start_va, bytes, max_insns),
        BinaryArch::X86_64 => disassemble_x86_64(start_va, bytes, max_insns),
    }
}

fn disassemble_arm64(start_va: u64, bytes: &[u8], max_insns: usize) -> Vec<DecodedInsn> {
    let total = (bytes.len() / 4).min(max_insns);
    let mut out = Vec::with_capacity(total);

    for (idx, w) in bytes.chunks_exact(4).take(max_insns).enumerate() {
        let va = start_va + (idx * 4) as u64;
        let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        let raw_bytes = SmallVec::from_slice(w);

        match decode_word(word) {
            Ok(insn) => {
                let at = insn.at(va);
                let br = at.branch();
                let formatted = format!("{at}");
                let (mnemonic, operands) = split_mnemonic_operands(&formatted);

                let (call_target, branch_target, is_return) = match br.kind {
                    BranchKind::DirectCall => (br.target, None, false),
                    BranchKind::Direct => (None, br.target, false),
                    BranchKind::Return => (None, None, true),
                    BranchKind::Indirect | BranchKind::IndirectCall | BranchKind::None => {
                        (None, None, false)
                    }
                    _ => (None, br.target, false),
                };

                out.push(DecodedInsn {
                    va,
                    bytes: raw_bytes,
                    mnemonic,
                    operands,
                    call_target,
                    branch_target,
                    is_return,
                });
            }
            Err(_) => {
                out.push(DecodedInsn {
                    va,
                    bytes: raw_bytes,
                    mnemonic: ".word".to_string(),
                    operands: format!("{word:#010x}"),
                    call_target: None,
                    branch_target: None,
                    is_return: false,
                });
            }
        }
    }
    out
}

fn disassemble_x86_64(start_va: u64, bytes: &[u8], max_insns: usize) -> Vec<DecodedInsn> {
    let mut dec = X64Decoder::with_ip(64, bytes, start_va, X64Opts::NONE);
    let mut fmt = IntelFormatter::new();
    let mut out = Vec::with_capacity((bytes.len() / 4).min(max_insns));
    let mut text = String::new();

    while dec.can_decode() && out.len() < max_insns {
        let off = dec.position();
        let insn = dec.decode();
        let len = insn.len().min(bytes.len().saturating_sub(off));
        let raw_bytes = SmallVec::from_slice(&bytes[off..off + len]);

        if insn.is_invalid() {
            let b = raw_bytes.first().copied().unwrap_or(0);
            out.push(DecodedInsn {
                va: insn.ip(),
                bytes: raw_bytes,
                mnemonic: ".byte".to_string(),
                operands: format!("{b:#04x}"),
                call_target: None,
                branch_target: None,
                is_return: false,
            });
            continue;
        }

        text.clear();
        fmt.format(&insn, &mut text);
        let (mnemonic, operands) = split_mnemonic_operands(&text);

        let (call_target, branch_target, is_return) = match insn.flow_control() {
            FlowControl::Call => {
                let t = insn.near_branch_target();
                ((t != 0).then_some(t), None, false)
            }
            FlowControl::IndirectCall => {
                let t = insn
                    .is_ip_rel_memory_operand()
                    .then(|| insn.ip_rel_memory_address());
                (t, None, false)
            }
            FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
                let t = insn.near_branch_target();
                (None, (t != 0).then_some(t), false)
            }
            FlowControl::Return => (None, None, true),
            _ => (None, None, false),
        };

        out.push(DecodedInsn {
            va: insn.ip(),
            bytes: raw_bytes,
            mnemonic,
            operands,
            call_target,
            branch_target,
            is_return,
        });
    }

    out
}

fn split_mnemonic_operands(formatted: &str) -> (String, String) {
    let trimmed = formatted.trim();
    match trimmed.find(char::is_whitespace) {
        Some(pos) => {
            let mn = trimmed[..pos].trim();
            let ops = trimmed[pos..].trim();
            (mn.to_string(), ops.to_string())
        }
        None => (trimmed.to_string(), String::new()),
    }
}
