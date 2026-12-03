//! Sidecar Windows PDB symbol loading via `pdb2 0.11.0`.

use std::fs::File;
use std::path::Path;

use pdb2::FallibleIterator;

use crate::LoaderError;

/// Function or public symbol resolved from a `.pdb` debug file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdbSymbol {
    pub va: u64,
    pub name: String,
}

/// Loads function symbols from a sidecar `.pdb` file mapped relative to `image_base`.
pub fn load_pdb_symbols(pdb_path: &Path, image_base: u64) -> Result<Vec<PdbSymbol>, LoaderError> {
    let file = File::open(pdb_path).map_err(|source| LoaderError::Io {
        path: pdb_path.to_path_buf(),
        source,
    })?;
    let mut pdb = pdb2::PDB::open(file).map_err(|e| LoaderError::Pdb(e.to_string()))?;
    let symbol_table = pdb
        .global_symbols()
        .map_err(|e| LoaderError::Pdb(e.to_string()))?;
    let address_map = pdb
        .address_map()
        .map_err(|e| LoaderError::Pdb(e.to_string()))?;

    let mut out = Vec::new();
    let mut iter = symbol_table.iter();
    while let Some(sym) = iter.next().map_err(|e| LoaderError::Pdb(e.to_string()))? {
        match sym.parse() {
            Ok(pdb2::SymbolData::Public(data)) if data.function => {
                if let Some(rva) = data.offset.to_rva(&address_map) {
                    let name = data.name.to_string().into_owned();
                    if !name.is_empty() {
                        out.push(PdbSymbol {
                            va: image_base.wrapping_add(u64::from(rva.0)),
                            name,
                        });
                    }
                }
            }
            Ok(pdb2::SymbolData::Procedure(data)) => {
                if let Some(rva) = data.offset.to_rva(&address_map) {
                    let name = data.name.to_string().into_owned();
                    if !name.is_empty() {
                        out.push(PdbSymbol {
                            va: image_base.wrapping_add(u64::from(rva.0)),
                            name,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    Ok(out)
}
