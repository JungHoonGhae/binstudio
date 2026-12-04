//! Lazy symbol language detection and multi-toolchain demangling.
//!
//! Cold Stage 1 indexing only stores raw symbol names in `BinaryIndex::string_arena`
//! and defers full `cpp_demangle` / `rustc-demangle` / `msvc-demangler` work until
//! a symbol is inspected.

/// Mangling scheme detected for a symbol name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolLang {
    Plain,
    ItaniumCpp,
    Rust,
    Msvc,
    Swift,
}

/// Result of lazy symbol demangling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DemangledSymbol {
    pub raw: String,
    pub display: String,
    pub lang: SymbolLang,
}

/// Classifies a raw symbol's mangling scheme without allocating or demangling.
#[inline]
pub fn detect_symbol_lang(raw: &str) -> SymbolLang {
    if raw.starts_with("$s")
        || raw.starts_with("_$s")
        || raw.starts_with("$S")
        || raw.starts_with("_$S")
        || raw.starts_with("$e")
        || raw.starts_with("_$e")
        || raw.starts_with("_T0")
        || raw.starts_with("__T0")
    {
        return SymbolLang::Swift;
    }
    let trimmed = raw.strip_prefix('_').unwrap_or(raw);
    if raw.starts_with("_R")
        || trimmed.starts_with("_R")
        || ((raw.starts_with("_ZN") || trimmed.starts_with("_ZN")) && raw.contains("17h"))
    {
        return SymbolLang::Rust;
    }
    if raw.starts_with("_Z") || trimmed.starts_with("_Z") {
        return SymbolLang::ItaniumCpp;
    }
    if raw.starts_with('?') {
        return SymbolLang::Msvc;
    }
    SymbolLang::Plain
}

/// Demangles a raw symbol into its display representation and detected language.
///
/// Swift symbols preserve their raw mangled form with a `[swift]` prefix tag in v0.1.
pub fn demangle_symbol_detailed(raw: &str) -> DemangledSymbol {
    let lang = detect_symbol_lang(raw);
    let display = match lang {
        SymbolLang::Swift => format!("[swift] {raw}"),
        SymbolLang::Rust => {
            let trimmed = raw.strip_prefix('_').unwrap_or(raw);
            if let Ok(d) = rustc_demangle::try_demangle(raw) {
                format!("{d:#}")
            } else if let Ok(d) = rustc_demangle::try_demangle(trimmed) {
                format!("{d:#}")
            } else {
                raw.to_string()
            }
        }
        SymbolLang::ItaniumCpp => {
            let trimmed = raw.strip_prefix('_').unwrap_or(raw);
            cpp_demangle::Symbol::new(trimmed)
                .ok()
                .and_then(|sym| sym.demangle().ok())
                .unwrap_or_else(|| raw.to_string())
        }
        SymbolLang::Msvc => msvc_demangler::demangle(raw, msvc_demangler::DemangleFlags::COMPLETE)
            .unwrap_or_else(|_| raw.to_string()),
        SymbolLang::Plain => raw.to_string(),
    };
    DemangledSymbol {
        raw: raw.to_string(),
        display,
        lang,
    }
}

/// Demangles a raw symbol string on demand.
pub fn demangle_symbol(raw: &str) -> String {
    demangle_symbol_detailed(raw).display
}
