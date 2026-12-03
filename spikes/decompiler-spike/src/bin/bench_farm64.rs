use decompiler_spike::ab_common::{load_arm64_text, median};
use farm64::format::{BufSink, FmtFormatter, Formatter};
use farm64::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, Operand, Register};
use rayon::prelude::*;
use std::hint::black_box;
use std::time::Instant;

const CHUNK_WORDS: usize = 65536; // 256 KB

fn run_decode_only(text: &[u8], base_va: u64) -> (usize, usize, u64) {
    let total_words = text.len() / 4;
    text[..total_words * 4]
        .par_chunks(CHUNK_WORDS * 4)
        .enumerate()
        .map(|(chunk_idx, chunk)| {
            let chunk_va = base_va + (chunk_idx * CHUNK_WORDS * 4) as u64;
            let mut dec = Decoder::new(chunk, chunk_va, DecoderOptions::NONE);
            let mut insn = Instruction::default();
            let mut ok = 0usize;
            let mut err = 0usize;
            let mut sum = 0u64;
            let count = chunk.len() / 4;
            for _ in 0..count {
                dec.decode_into(&mut insn);
                if insn.is_invalid() {
                    err += 1;
                } else {
                    ok += 1;
                    sum = sum.wrapping_add(insn.mnemonic() as u64);
                }
            }
            (ok, err, sum)
        })
        .reduce(
            || (0, 0, 0),
            |a, b| (a.0 + b.0, a.1 + b.1, a.2.wrapping_add(b.2)),
        )
}

fn run_decode_classify(text: &[u8], base_va: u64) -> (usize, usize, usize, u64) {
    let total_words = text.len() / 4;
    text[..total_words * 4]
        .par_chunks(CHUNK_WORDS * 4)
        .enumerate()
        .map(|(chunk_idx, chunk)| {
            let chunk_va = base_va + (chunk_idx * CHUNK_WORDS * 4) as u64;
            let mut dec = Decoder::new(chunk, chunk_va, DecoderOptions::NONE);
            let mut insn = Instruction::default();
            let mut branches = 0usize;
            let mut adrps = 0usize;
            let mut pairs = 0usize;
            let mut sum = 0u64;
            let mut pages = [None::<u64>; 32];
            let count = chunk.len() / 4;
            for _ in 0..count {
                dec.decode_into(&mut insn);
                if insn.is_invalid() {
                    continue;
                }
                let fc = insn.flow_control();
                if fc != FlowControl::Next {
                    branches += 1;
                    sum = sum.wrapping_add(insn.near_branch_target());
                    if fc == FlowControl::Return || fc == FlowControl::UnconditionalBranch {
                        pages = [None; 32];
                    }
                }
                match insn.mnemonic() {
                    Mnemonic::Adrp => {
                        if let (Operand::Reg { reg, .. }, Operand::Label(target)) =
                            (insn.op(0), insn.op(1))
                        {
                            let idx = reg.number() as usize;
                            if idx < 31 {
                                pages[idx] = Some(target);
                            }
                            adrps += 1;
                        }
                    }
                    Mnemonic::Add => {
                        if let (
                            Operand::Reg { reg: rd, .. },
                            Operand::Reg { reg: rn, .. },
                            Operand::ImmUnsigned(imm),
                        ) = (insn.op(0), insn.op(1), insn.op(2))
                        {
                            let rni = rn.number() as usize;
                            if rni < 31 && !matches!(rn, Register::Sp | Register::Wsp) {
                                if let Some(p) = pages[rni] {
                                    sum = sum.wrapping_add(p.wrapping_add(imm));
                                    pairs += 1;
                                }
                            }
                            let rdi = rd.number() as usize;
                            if rdi < 31 && !matches!(rd, Register::Sp | Register::Wsp) {
                                pages[rdi] = None;
                            }
                        }
                    }
                    Mnemonic::Ldr | Mnemonic::Ldrb | Mnemonic::Ldrh | Mnemonic::Ldrsw => {
                        if let (
                            Operand::Reg { reg: rd, .. },
                            Operand::MemImm { base, imm, .. },
                        ) = (insn.op(0), insn.op(1))
                        {
                            let bi = base.number() as usize;
                            if bi < 31 && !matches!(base, Register::Sp | Register::Wsp) {
                                if let Some(p) = pages[bi] {
                                    sum = sum.wrapping_add(p.wrapping_add_signed(imm));
                                    pairs += 1;
                                }
                            }
                            let rdi = rd.number() as usize;
                            if rdi < 31 {
                                pages[rdi] = None;
                            }
                        }
                    }
                    _ => {}
                }
            }
            (branches, adrps, pairs, sum)
        })
        .reduce(
            || (0, 0, 0, 0),
            |a, b| (a.0 + b.0, a.1 + b.1, a.2 + b.2, a.3.wrapping_add(b.3)),
        )
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("usage: bench_farm64 <macho-path> [--dump-first N]");
    let dump_first: usize = args
        .windows(2)
        .find(|w| w[0] == "--dump-first")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(0);

    let loaded = load_arm64_text(path).expect("failed to load arm64 text");
    let text = loaded.text_bytes();
    let text_mb = text.len() as f64 / (1024.0 * 1024.0);
    let words = text.len() / 4;

    if dump_first > 0 {
        let mut dec = Decoder::new(text, loaded.text_va, DecoderOptions::NONE);
        let fmt = FmtFormatter::new();
        let mut insn = Instruction::default();
        let mut buf = [0u8; 128];
        for _ in 0..dump_first.min(words) {
            dec.decode_into(&mut insn);
            let mut sink = BufSink::new(&mut buf);
            fmt.format(&insn, &mut sink);
            println!("{:#010x}: {}", insn.ip(), sink.as_str());
        }
        return;
    }

    // Warmup
    let (ok, err, csum) = black_box(run_decode_only(text, loaded.text_va));
    black_box(run_decode_classify(text, loaded.text_va));

    let mut decode_ms = Vec::with_capacity(5);
    for _ in 0..5 {
        let t0 = Instant::now();
        let res = black_box(run_decode_only(text, loaded.text_va));
        black_box(res);
        decode_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let mut classify_ms = Vec::with_capacity(5);
    let mut cls_res = (0, 0, 0, 0);
    for _ in 0..5 {
        let t0 = Instant::now();
        cls_res = black_box(run_decode_classify(text, loaded.text_va));
        classify_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let dec_med = median(&mut decode_ms);
    let cls_med = median(&mut classify_ms);
    let dec_mbs = text_mb / (dec_med / 1000.0);
    let dec_mips = (words as f64 / 1e6) / (dec_med / 1000.0);
    let cls_mbs = text_mb / (cls_med / 1000.0);
    let cls_mips = (words as f64 / 1e6) / (cls_med / 1000.0);

    println!(
        "fARM64: threads={} bytes={} ({:.2} MiB) words={} ok={} err={} decode_med_ms={:.3} ({:.1} MiB/s, {:.2} M insn/s) classify_med_ms={:.3} ({:.1} MiB/s, {:.2} M insn/s) branches={} adrps={} pairs={} csum={}",
        rayon::current_num_threads(),
        text.len(),
        text_mb,
        words,
        ok,
        err,
        dec_med,
        dec_mbs,
        dec_mips,
        cls_med,
        cls_mbs,
        cls_mips,
        cls_res.0,
        cls_res.1,
        cls_res.2,
        csum
    );
}
