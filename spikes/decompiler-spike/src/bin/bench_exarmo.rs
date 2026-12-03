use decompiler_spike::ab_common::{load_arm64_text, median};
use exarmo_aarch64::{BranchKind, Mnemonic, Offset, Operand, decode_word};
use rayon::prelude::*;
use std::hint::black_box;
use std::time::Instant;

const CHUNK_WORDS: usize = 65536; // 256 KB

fn run_decode_only(text: &[u8]) -> (usize, usize, u64) {
    let total_words = text.len() / 4;
    let (ok_count, err_count, checksum) = text[..total_words * 4]
        .par_chunks(CHUNK_WORDS * 4)
        .map(|chunk| {
            let mut ok = 0usize;
            let mut err = 0usize;
            let mut sum = 0u64;
            for w in chunk.chunks_exact(4) {
                let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                match decode_word(word) {
                    Ok(insn) => {
                        ok += 1;
                        sum = sum.wrapping_add(insn.mnemonic() as u64);
                    }
                    Err(_) => {
                        err += 1;
                    }
                }
            }
            (ok, err, sum)
        })
        .reduce(
            || (0, 0, 0),
            |a, b| (a.0 + b.0, a.1 + b.1, a.2.wrapping_add(b.2)),
        );
    (ok_count, err_count, checksum)
}

fn run_decode_classify(text: &[u8], base_va: u64) -> (usize, usize, usize, u64) {
    let total_words = text.len() / 4;
    text[..total_words * 4]
        .par_chunks(CHUNK_WORDS * 4)
        .enumerate()
        .map(|(chunk_idx, chunk)| {
            let chunk_va = base_va + (chunk_idx * CHUNK_WORDS * 4) as u64;
            let mut branches = 0usize;
            let mut adrps = 0usize;
            let mut pairs = 0usize;
            let mut sum = 0u64;
            let mut pages = [None::<u64>; 32];
            for (i, w) in chunk.chunks_exact(4).enumerate() {
                let va = chunk_va + (i * 4) as u64;
                let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                if let Ok(insn) = decode_word(word) {
                    let br = insn.at(va).branch();
                    if br.kind != BranchKind::None {
                        branches += 1;
                        sum = sum.wrapping_add(br.target.unwrap_or(0));
                        if br.kind == BranchKind::Return || !br.conditional {
                            pages = [None; 32];
                        }
                    }
                    let mn = insn.mnemonic();
                    match mn {
                        Mnemonic::Adrp => {
                            let ops = insn.operands();
                            if let (
                                Some(Operand::Reg(r)),
                                Some(Operand::Label { offset, pc }),
                            ) = (ops.first(), ops.get(1))
                            {
                                let page = pc.target(va, *offset, 64);
                                let idx = r.reg.num() as usize;
                                if idx < 31 {
                                    pages[idx] = Some(page);
                                }
                                adrps += 1;
                            }
                        }
                        Mnemonic::Add => {
                            let ops = insn.operands();
                            if let (
                                Some(Operand::Reg(rd)),
                                Some(Operand::Reg(rn)),
                                Some(Operand::Imm { value, .. }),
                            ) = (ops.first(), ops.get(1), ops.get(2))
                            {
                                let rni = rn.reg.num() as usize;
                                if rni < 31 {
                                    if let Some(p) = pages[rni] {
                                        sum = sum.wrapping_add(p.wrapping_add(*value as u64));
                                        pairs += 1;
                                    }
                                }
                                let rdi = rd.reg.num() as usize;
                                if rdi < 31 {
                                    pages[rdi] = None;
                                }
                            }
                        }
                        Mnemonic::Ldr | Mnemonic::Ldrb | Mnemonic::Ldrh | Mnemonic::Ldrsw => {
                            let ops = insn.operands();
                            if let (Some(Operand::Reg(rd)), Some(Operand::Mem(m))) =
                                (ops.first(), ops.get(1))
                            {
                                let bi = m.base.num() as usize;
                                if bi < 31 {
                                    if let (Some(p), Offset::Imm { value, .. }) =
                                        (pages[bi], m.offset)
                                    {
                                        sum = sum.wrapping_add(p.wrapping_add_signed(value));
                                        pairs += 1;
                                    }
                                }
                                let rdi = rd.reg.num() as usize;
                                if rdi < 31 {
                                    pages[rdi] = None;
                                }
                            }
                        }
                        _ => {}
                    }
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
    let path = args.get(1).expect("usage: bench_exarmo <macho-path> [--dump-first N]");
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
        for (i, w) in text.chunks_exact(4).take(dump_first).enumerate() {
            let va = loaded.text_va + (i * 4) as u64;
            let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
            match decode_word(word) {
                Ok(insn) => println!("{va:#010x}: {}", insn.at(va)),
                Err(e) => println!("{va:#010x}: <err {e:?} {word:#010x}>"),
            }
        }
        return;
    }

    // Warmup
    let (ok, err, csum) = black_box(run_decode_only(text));
    black_box(run_decode_classify(text, loaded.text_va));

    let mut decode_ms = Vec::with_capacity(5);
    for _ in 0..5 {
        let t0 = Instant::now();
        let res = black_box(run_decode_only(text));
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
        "exarmo-aarch64: threads={} bytes={} ({:.2} MiB) words={} ok={} err={} decode_med_ms={:.3} ({:.1} MiB/s, {:.2} M insn/s) classify_med_ms={:.3} ({:.1} MiB/s, {:.2} M insn/s) branches={} adrps={} pairs={} csum={}",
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
