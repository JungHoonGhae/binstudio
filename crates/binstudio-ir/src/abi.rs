//! Embedded standard library, runtime, and noreturn symbol signature database.

use std::sync::LazyLock;

use rustc_hash::FxHashMap;

/// Coarse C type hint carried by standard library signatures for TIE seeding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StdlibTypeHint {
    Void,
    Bool,
    Int32,
    UInt32,
    Int64,
    UInt64,
    SizeT,
    PtrVoid,
    CStr,
    PtrChar,
    PtrInt32,
}

/// Calling signature metadata for a known libc, POSIX, C++, Rust, or Win32 function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StdlibSig {
    pub name: &'static str,
    pub fixed_arity: usize,
    pub is_variadic: bool,
    pub fmt_arg_idx: Option<usize>,
    pub ret_type: StdlibTypeHint,
    pub arg_types: &'static [StdlibTypeHint],
    pub is_noreturn: bool,
}

const fn sig(
    name: &'static str,
    arg_types: &'static [StdlibTypeHint],
    ret_type: StdlibTypeHint,
) -> StdlibSig {
    StdlibSig {
        name,
        fixed_arity: arg_types.len(),
        is_variadic: false,
        fmt_arg_idx: None,
        ret_type,
        arg_types,
        is_noreturn: false,
    }
}

const fn variadic_sig(
    name: &'static str,
    arg_types: &'static [StdlibTypeHint],
    fmt_arg_idx: Option<usize>,
    ret_type: StdlibTypeHint,
) -> StdlibSig {
    StdlibSig {
        name,
        fixed_arity: arg_types.len(),
        is_variadic: true,
        fmt_arg_idx,
        ret_type,
        arg_types,
        is_noreturn: false,
    }
}

const fn noreturn_sig(name: &'static str, arg_types: &'static [StdlibTypeHint]) -> StdlibSig {
    StdlibSig {
        name,
        fixed_arity: arg_types.len(),
        is_variadic: false,
        fmt_arg_idx: None,
        ret_type: StdlibTypeHint::Void,
        arg_types,
        is_noreturn: true,
    }
}

const fn variadic_noreturn_sig(
    name: &'static str,
    arg_types: &'static [StdlibTypeHint],
    fmt_arg_idx: Option<usize>,
) -> StdlibSig {
    StdlibSig {
        name,
        fixed_arity: arg_types.len(),
        is_variadic: true,
        fmt_arg_idx,
        ret_type: StdlibTypeHint::Void,
        arg_types,
        is_noreturn: true,
    }
}

static RUST_PANIC_SIG: StdlibSig = noreturn_sig("panic", &[StdlibTypeHint::PtrVoid]);

const STDLIB_SIGS: &[StdlibSig] = &[
    // Memory allocation
    sig("malloc", &[StdlibTypeHint::SizeT], StdlibTypeHint::PtrVoid),
    sig(
        "calloc",
        &[StdlibTypeHint::SizeT, StdlibTypeHint::SizeT],
        StdlibTypeHint::PtrVoid,
    ),
    sig(
        "realloc",
        &[StdlibTypeHint::PtrVoid, StdlibTypeHint::SizeT],
        StdlibTypeHint::PtrVoid,
    ),
    sig("free", &[StdlibTypeHint::PtrVoid], StdlibTypeHint::Void),
    sig(
        "aligned_alloc",
        &[StdlibTypeHint::SizeT, StdlibTypeHint::SizeT],
        StdlibTypeHint::PtrVoid,
    ),
    sig(
        "posix_memalign",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::Int32,
    ),
    // Memory & string operations
    sig(
        "memcpy",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::PtrVoid,
    ),
    sig(
        "memmove",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::PtrVoid,
    ),
    sig(
        "memset",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::Int32,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::PtrVoid,
    ),
    sig(
        "memcmp",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::Int32,
    ),
    sig(
        "memchr",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::Int32,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::PtrVoid,
    ),
    sig(
        "__memcpy_chk",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::PtrVoid,
    ),
    sig(
        "__memset_chk",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::Int32,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::PtrVoid,
    ),
    sig(
        "__memmove_chk",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::PtrVoid,
    ),
    sig("strlen", &[StdlibTypeHint::CStr], StdlibTypeHint::SizeT),
    sig(
        "strnlen",
        &[StdlibTypeHint::CStr, StdlibTypeHint::SizeT],
        StdlibTypeHint::SizeT,
    ),
    sig(
        "strcmp",
        &[StdlibTypeHint::CStr, StdlibTypeHint::CStr],
        StdlibTypeHint::Int32,
    ),
    sig(
        "strncmp",
        &[
            StdlibTypeHint::CStr,
            StdlibTypeHint::CStr,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::Int32,
    ),
    sig(
        "strcasecmp",
        &[StdlibTypeHint::CStr, StdlibTypeHint::CStr],
        StdlibTypeHint::Int32,
    ),
    sig(
        "strcpy",
        &[StdlibTypeHint::PtrChar, StdlibTypeHint::CStr],
        StdlibTypeHint::PtrChar,
    ),
    sig(
        "strncpy",
        &[
            StdlibTypeHint::PtrChar,
            StdlibTypeHint::CStr,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::PtrChar,
    ),
    sig(
        "__strcpy_chk",
        &[
            StdlibTypeHint::PtrChar,
            StdlibTypeHint::CStr,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::PtrChar,
    ),
    sig(
        "strcat",
        &[StdlibTypeHint::PtrChar, StdlibTypeHint::CStr],
        StdlibTypeHint::PtrChar,
    ),
    sig(
        "strchr",
        &[StdlibTypeHint::CStr, StdlibTypeHint::Int32],
        StdlibTypeHint::PtrChar,
    ),
    sig(
        "strrchr",
        &[StdlibTypeHint::CStr, StdlibTypeHint::Int32],
        StdlibTypeHint::PtrChar,
    ),
    sig(
        "strstr",
        &[StdlibTypeHint::CStr, StdlibTypeHint::CStr],
        StdlibTypeHint::PtrChar,
    ),
    sig("strdup", &[StdlibTypeHint::CStr], StdlibTypeHint::PtrChar),
    sig(
        "strndup",
        &[StdlibTypeHint::CStr, StdlibTypeHint::SizeT],
        StdlibTypeHint::PtrChar,
    ),
    // Formatted I/O
    variadic_sig(
        "printf",
        &[StdlibTypeHint::CStr],
        Some(0),
        StdlibTypeHint::Int32,
    ),
    variadic_sig(
        "fprintf",
        &[StdlibTypeHint::PtrVoid, StdlibTypeHint::CStr],
        Some(1),
        StdlibTypeHint::Int32,
    ),
    variadic_sig(
        "dprintf",
        &[StdlibTypeHint::Int32, StdlibTypeHint::CStr],
        Some(1),
        StdlibTypeHint::Int32,
    ),
    variadic_sig(
        "sprintf",
        &[StdlibTypeHint::PtrChar, StdlibTypeHint::CStr],
        Some(1),
        StdlibTypeHint::Int32,
    ),
    variadic_sig(
        "snprintf",
        &[
            StdlibTypeHint::PtrChar,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::CStr,
        ],
        Some(2),
        StdlibTypeHint::Int32,
    ),
    variadic_sig(
        "__printf_chk",
        &[StdlibTypeHint::Int32, StdlibTypeHint::CStr],
        Some(1),
        StdlibTypeHint::Int32,
    ),
    variadic_sig(
        "__fprintf_chk",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::Int32,
            StdlibTypeHint::CStr,
        ],
        Some(2),
        StdlibTypeHint::Int32,
    ),
    variadic_sig(
        "__snprintf_chk",
        &[
            StdlibTypeHint::PtrChar,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::Int32,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::CStr,
        ],
        Some(4),
        StdlibTypeHint::Int32,
    ),
    variadic_sig(
        "__sprintf_chk",
        &[
            StdlibTypeHint::PtrChar,
            StdlibTypeHint::Int32,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::CStr,
        ],
        Some(3),
        StdlibTypeHint::Int32,
    ),
    variadic_sig(
        "scanf",
        &[StdlibTypeHint::CStr],
        Some(0),
        StdlibTypeHint::Int32,
    ),
    variadic_sig(
        "sscanf",
        &[StdlibTypeHint::CStr, StdlibTypeHint::CStr],
        Some(1),
        StdlibTypeHint::Int32,
    ),
    variadic_sig(
        "__isoc99_scanf",
        &[StdlibTypeHint::CStr],
        Some(0),
        StdlibTypeHint::Int32,
    ),
    variadic_sig(
        "__isoc99_sscanf",
        &[StdlibTypeHint::CStr, StdlibTypeHint::CStr],
        Some(1),
        StdlibTypeHint::Int32,
    ),
    sig("puts", &[StdlibTypeHint::CStr], StdlibTypeHint::Int32),
    sig(
        "fputs",
        &[StdlibTypeHint::CStr, StdlibTypeHint::PtrVoid],
        StdlibTypeHint::Int32,
    ),
    sig("putchar", &[StdlibTypeHint::Int32], StdlibTypeHint::Int32),
    sig("getchar", &[], StdlibTypeHint::Int32),
    sig(
        "vprintf",
        &[StdlibTypeHint::CStr, StdlibTypeHint::PtrVoid],
        StdlibTypeHint::Int32,
    ),
    sig(
        "vfprintf",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::CStr,
            StdlibTypeHint::PtrVoid,
        ],
        StdlibTypeHint::Int32,
    ),
    sig(
        "vsnprintf",
        &[
            StdlibTypeHint::PtrChar,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::CStr,
            StdlibTypeHint::PtrVoid,
        ],
        StdlibTypeHint::Int32,
    ),
    sig("perror", &[StdlibTypeHint::CStr], StdlibTypeHint::Void),
    // File & POSIX I/O
    sig(
        "fopen",
        &[StdlibTypeHint::CStr, StdlibTypeHint::CStr],
        StdlibTypeHint::PtrVoid,
    ),
    sig("fclose", &[StdlibTypeHint::PtrVoid], StdlibTypeHint::Int32),
    sig(
        "fread",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::PtrVoid,
        ],
        StdlibTypeHint::SizeT,
    ),
    sig(
        "fwrite",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::PtrVoid,
        ],
        StdlibTypeHint::SizeT,
    ),
    sig(
        "fseek",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::Int64,
            StdlibTypeHint::Int32,
        ],
        StdlibTypeHint::Int32,
    ),
    sig("ftell", &[StdlibTypeHint::PtrVoid], StdlibTypeHint::Int64),
    sig("fflush", &[StdlibTypeHint::PtrVoid], StdlibTypeHint::Int32),
    variadic_sig(
        "open",
        &[StdlibTypeHint::CStr, StdlibTypeHint::Int32],
        None,
        StdlibTypeHint::Int32,
    ),
    sig("close", &[StdlibTypeHint::Int32], StdlibTypeHint::Int32),
    sig(
        "read",
        &[
            StdlibTypeHint::Int32,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::Int64,
    ),
    sig(
        "write",
        &[
            StdlibTypeHint::Int32,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::Int64,
    ),
    sig(
        "lseek",
        &[
            StdlibTypeHint::Int32,
            StdlibTypeHint::Int64,
            StdlibTypeHint::Int32,
        ],
        StdlibTypeHint::Int64,
    ),
    sig("getenv", &[StdlibTypeHint::CStr], StdlibTypeHint::CStr),
    // Conversion, sorting, math helpers, threads
    sig("atoi", &[StdlibTypeHint::CStr], StdlibTypeHint::Int32),
    sig("atol", &[StdlibTypeHint::CStr], StdlibTypeHint::Int64),
    sig(
        "strtol",
        &[
            StdlibTypeHint::CStr,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::Int32,
        ],
        StdlibTypeHint::Int64,
    ),
    sig(
        "strtoul",
        &[
            StdlibTypeHint::CStr,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::Int32,
        ],
        StdlibTypeHint::UInt64,
    ),
    sig("abs", &[StdlibTypeHint::Int32], StdlibTypeHint::Int32),
    sig("labs", &[StdlibTypeHint::Int64], StdlibTypeHint::Int64),
    sig("rand", &[], StdlibTypeHint::Int32),
    sig("srand", &[StdlibTypeHint::UInt32], StdlibTypeHint::Void),
    sig(
        "qsort",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::PtrVoid,
        ],
        StdlibTypeHint::Void,
    ),
    sig(
        "bsearch",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::PtrVoid,
        ],
        StdlibTypeHint::PtrVoid,
    ),
    sig(
        "pthread_create",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::PtrVoid,
        ],
        StdlibTypeHint::Int32,
    ),
    sig(
        "pthread_join",
        &[StdlibTypeHint::PtrVoid, StdlibTypeHint::PtrVoid],
        StdlibTypeHint::Int32,
    ),
    sig("sleep", &[StdlibTypeHint::UInt32], StdlibTypeHint::UInt32),
    sig("usleep", &[StdlibTypeHint::UInt32], StdlibTypeHint::Int32),
    // Win32 common APIs
    sig(
        "VirtualAlloc",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::UInt32,
            StdlibTypeHint::UInt32,
        ],
        StdlibTypeHint::PtrVoid,
    ),
    sig(
        "VirtualFree",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::SizeT,
            StdlibTypeHint::UInt32,
        ],
        StdlibTypeHint::Int32,
    ),
    sig(
        "HeapAlloc",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::UInt32,
            StdlibTypeHint::SizeT,
        ],
        StdlibTypeHint::PtrVoid,
    ),
    sig(
        "HeapFree",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::UInt32,
            StdlibTypeHint::PtrVoid,
        ],
        StdlibTypeHint::Int32,
    ),
    sig("GetProcessHeap", &[], StdlibTypeHint::PtrVoid),
    sig("GetLastError", &[], StdlibTypeHint::UInt32),
    sig(
        "CloseHandle",
        &[StdlibTypeHint::PtrVoid],
        StdlibTypeHint::Int32,
    ),
    sig(
        "CreateFileW",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::UInt32,
            StdlibTypeHint::UInt32,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::UInt32,
            StdlibTypeHint::UInt32,
            StdlibTypeHint::PtrVoid,
        ],
        StdlibTypeHint::PtrVoid,
    ),
    // Noreturn functions (C / POSIX / C++ / Rust / Windows)
    noreturn_sig("abort", &[]),
    noreturn_sig("exit", &[StdlibTypeHint::Int32]),
    noreturn_sig("_exit", &[StdlibTypeHint::Int32]),
    noreturn_sig("_Exit", &[StdlibTypeHint::Int32]),
    noreturn_sig("quick_exit", &[StdlibTypeHint::Int32]),
    noreturn_sig("thrd_exit", &[StdlibTypeHint::Int32]),
    noreturn_sig("__stack_chk_fail", &[]),
    noreturn_sig(
        "__assert_fail",
        &[
            StdlibTypeHint::CStr,
            StdlibTypeHint::CStr,
            StdlibTypeHint::UInt32,
            StdlibTypeHint::CStr,
        ],
    ),
    noreturn_sig(
        "__assert_rtn",
        &[
            StdlibTypeHint::CStr,
            StdlibTypeHint::CStr,
            StdlibTypeHint::Int32,
            StdlibTypeHint::CStr,
        ],
    ),
    noreturn_sig("longjmp", &[StdlibTypeHint::PtrVoid, StdlibTypeHint::Int32]),
    noreturn_sig(
        "siglongjmp",
        &[StdlibTypeHint::PtrVoid, StdlibTypeHint::Int32],
    ),
    variadic_noreturn_sig(
        "err",
        &[StdlibTypeHint::Int32, StdlibTypeHint::CStr],
        Some(1),
    ),
    variadic_noreturn_sig(
        "errx",
        &[StdlibTypeHint::Int32, StdlibTypeHint::CStr],
        Some(1),
    ),
    noreturn_sig(
        "verr",
        &[
            StdlibTypeHint::Int32,
            StdlibTypeHint::CStr,
            StdlibTypeHint::PtrVoid,
        ],
    ),
    noreturn_sig(
        "verrx",
        &[
            StdlibTypeHint::Int32,
            StdlibTypeHint::CStr,
            StdlibTypeHint::PtrVoid,
        ],
    ),
    noreturn_sig(
        "__cxa_throw",
        &[
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::PtrVoid,
            StdlibTypeHint::PtrVoid,
        ],
    ),
    noreturn_sig("__cxa_rethrow", &[]),
    noreturn_sig("_ZSt9terminatev", &[]),
    noreturn_sig("_Unwind_Resume", &[StdlibTypeHint::PtrVoid]),
    noreturn_sig("rust_begin_unwind", &[StdlibTypeHint::PtrVoid]),
    noreturn_sig("ExitProcess", &[StdlibTypeHint::UInt32]),
    noreturn_sig(
        "TerminateProcess",
        &[StdlibTypeHint::PtrVoid, StdlibTypeHint::UInt32],
    ),
    noreturn_sig(
        "RaiseException",
        &[
            StdlibTypeHint::UInt32,
            StdlibTypeHint::UInt32,
            StdlibTypeHint::UInt32,
            StdlibTypeHint::PtrVoid,
        ],
    ),
    noreturn_sig("__fastfail", &[StdlibTypeHint::UInt32]),
    noreturn_sig(
        "_CxxThrowException",
        &[StdlibTypeHint::PtrVoid, StdlibTypeHint::PtrVoid],
    ),
    noreturn_sig("pthread_exit", &[StdlibTypeHint::PtrVoid]),
];

static SIG_MAP: LazyLock<FxHashMap<&'static str, &'static StdlibSig>> = LazyLock::new(|| {
    let mut m = FxHashMap::default();
    for s in STDLIB_SIGS {
        m.insert(s.name, s);
    }
    m
});

/// Strips DLL prefixes (`KERNEL32.dll!`), ELF PLT/version suffixes (`@PLT`, `@@GLIBC_2.2.5`),
/// and looks up a known standard library / runtime symbol signature.
pub fn lookup_stdlib_sig(raw_name: &str) -> Option<&'static StdlibSig> {
    let after_dll = raw_name.split('!').next_back().unwrap_or(raw_name);
    let before_at = after_dll.split('@').next().unwrap_or(after_dll);
    let trimmed = before_at.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(&s) = SIG_MAP.get(trimmed) {
        return Some(s);
    }

    // Handle Mach-O leading underscore prefix (e.g. `_printf` -> `printf`, `___stack_chk_fail` -> `__stack_chk_fail`).
    if let Some(stripped) = trimmed.strip_prefix('_')
        && let Some(&s) = SIG_MAP.get(stripped)
    {
        return Some(s);
    }

    // Handle Darwin `$UNIX2003` / `$INODE64` / `$DARWIN_EXTSN` suffixes.
    if let Some((base, _)) = trimmed.split_once('$')
        && !base.is_empty()
    {
        if let Some(&s) = SIG_MAP.get(base) {
            return Some(s);
        }
        if let Some(stripped) = base.strip_prefix('_')
            && let Some(&s) = SIG_MAP.get(stripped)
        {
            return Some(s);
        }
    }

    // Handle Rust mangled or demangled panic symbols.
    if trimmed.contains("core::panicking::panic")
        || trimmed.contains("std::rt::begin_panic")
        || trimmed.contains("rust_begin_unwind")
        || trimmed.contains("4core9panicking")
    {
        return Some(&RUST_PANIC_SIG);
    }

    None
}

/// Returns true if `raw_name` resolves to a known `noreturn` runtime/stdlib symbol.
pub fn is_known_noreturn_symbol(raw_name: &str) -> bool {
    lookup_stdlib_sig(raw_name).is_some_and(|s| s.is_noreturn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stdlib_lookup_and_normalization() {
        assert_eq!(lookup_stdlib_sig("malloc").map(|s| s.fixed_arity), Some(1));
        assert_eq!(lookup_stdlib_sig("_malloc").map(|s| s.name), Some("malloc"));
        assert_eq!(
            lookup_stdlib_sig("printf@PLT").and_then(|s| s.fmt_arg_idx),
            Some(0)
        );
        assert_eq!(
            lookup_stdlib_sig("snprintf").and_then(|s| s.fmt_arg_idx),
            Some(2)
        );
        assert_eq!(
            lookup_stdlib_sig("_fopen$UNIX2003").map(|s| s.fixed_arity),
            Some(2)
        );
        assert!(is_known_noreturn_symbol("___stack_chk_fail"));
        assert!(is_known_noreturn_symbol("__assert_fail@@GLIBC_2.2.5"));
        assert!(is_known_noreturn_symbol("_exit"));
        assert!(is_known_noreturn_symbol("__exit"));
        assert!(is_known_noreturn_symbol("KERNEL32.dll!ExitProcess"));
        assert!(is_known_noreturn_symbol("_ZSt9terminatev"));
        assert!(is_known_noreturn_symbol("__ZSt9terminatev"));
        assert!(is_known_noreturn_symbol("core::panicking::panic_fmt"));
        assert!(!is_known_noreturn_symbol("printf"));
        assert!(lookup_stdlib_sig("my_custom_helper").is_none());
    }
}
