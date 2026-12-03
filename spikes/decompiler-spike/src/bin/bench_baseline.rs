use decompiler_spike::ab_common::load_arm64_text;
use rayon::prelude::*;
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("usage: bench_baseline <macho-path>");
    let t0 = Instant::now();
    let loaded = load_arm64_text(path).expect("failed to load arm64 text");
    let text = loaded.text_bytes();
    let word_count = text.len() / 4;
    let sum: u64 = text
        .par_chunks_exact(4096 * 64)
        .map(|chunk| {
            let mut acc = 0u64;
            for w in chunk.chunks_exact(4) {
                acc = acc.wrapping_add(u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as u64);
            }
            acc
        })
        .sum();
    black_box(sum);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "baseline: text_bytes={} words={} arm64e={} elapsed_ms={:.3} checksum={}",
        text.len(),
        word_count,
        loaded.is_arm64e,
        elapsed_ms,
        sum
    );
}
