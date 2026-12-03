//! Zero-Java, pure-Rust parallel binary loader and flat CSR indexer (`<1s` cold load).
//!
//! Supports ARM64 Mach-O (including FAT Universal and `arm64e` PAC `LC_DYLD_CHAINED_FIXUPS`),
//! x86_64/ARM64 ELF (`.eh_frame` + `.plt`/GOT), and x86_64 PE (`.pdata` + IAT/EAT + PDB).

pub mod demangle;
pub mod disasm;
pub mod format;
pub mod index;
pub mod pdb;

use std::path::PathBuf;

use thiserror::Error;

pub use demangle::{
    DemangledSymbol, SymbolLang, demangle_symbol, demangle_symbol_detailed, detect_symbol_lang,
};
pub use disasm::{DecodedInsn, disassemble_slice};
pub use format::{
    BinaryArch, BinaryFormat, FatSliceInfo, ImportStub, LoaderMetrics, SectionRecord, SeedSource,
};
pub use index::{
    BinaryIndex, FUNC_FLAG_HAS_STRINGS, FUNC_FLAG_SOURCE_MASK, FuncId, FunctionRecord, IndexStats,
    IndexTimings, Rva, StringRef, Xref, XrefKind,
};
pub use pdb::{PdbSymbol, load_pdb_symbols};

/// Options controlling how a binary file is mapped and parsed.
#[derive(Clone, Debug, Default)]
pub struct LoadOptions {
    /// Disable `memmap2` and read the entire file via `std::fs::read` instead.
    pub no_mmap: bool,
    /// Optional sidecar `.pdb` file for PE symbol enrichment.
    pub pdb_path: Option<PathBuf>,
}

/// Errors emitted while mapping, parsing, or indexing a binary.
#[derive(Debug, Error)]
pub enum LoaderError {
    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("unsupported or invalid binary format: {0}")]
    UnsupportedFormat(String),

    #[error("binary parse error: {0}")]
    Parse(String),

    #[error("PDB parse error: {0}")]
    Pdb(String),
}
