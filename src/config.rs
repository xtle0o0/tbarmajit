use std::path::PathBuf;

// ───────────────────────── compilation targets ────────────────────────

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TargetFormat {
    Elf,
    Pe,
}

impl TargetFormat {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "elf" | "linux" => Some(Self::Elf),
            "pe"  | "win" | "windows" => Some(Self::Pe),
            _ => None,
        }
    }

    pub fn file_extension(&self) -> &'static str {
        match self {
            Self::Elf => "",
            Self::Pe  => ".exe",
        }
    }
}

impl std::fmt::Display for TargetFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Elf => write!(f, "ELF (Linux x86-64)"),
            Self::Pe  => write!(f, "PE (Windows x86-64)"),
        }
    }
}

// ───────────────────────── compilation options ─────────────────────────

#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub target: TargetFormat,
    pub opt_level: OptLevel,
    pub emit_debug: bool,
    pub strip_symbols: bool,
    pub slab_shift: u32,
    pub max_recursion: usize,
    pub gc_threshold: usize,
    pub warn_unused: bool,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            target: TargetFormat::Elf,
            opt_level: OptLevel::O1,
            emit_debug: false,
            strip_symbols: false,
            slab_shift: SLAB_CAP_SHIFT,
            max_recursion: MAX_STACK_DEPTH,
            gc_threshold: GC_COLLECT_THRESHOLD,
            warn_unused: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OptLevel {
    O0,
    O1,
    O2,
}

impl OptLevel {
    pub fn gcc_flag(&self) -> &'static str {
        match self {
            Self::O0 => "-O0",
            Self::O1 => "-O1",
            Self::O2 => "-O2",
        }
    }

    pub fn enable_const_fold(&self) -> bool {
        !matches!(self, Self::O0)
    }

    pub fn enable_dce(&self) -> bool {
        matches!(self, Self::O2)
    }
}

pub const VERSION: &str = "3.0.0";
pub const RUNTIME_IDENT: &str = "tbarmajit-v3";
pub const BUILD_TAG: &str = "release";
pub const SLAB_CAP_SHIFT: u32 = 16;
pub const MAX_STACK_DEPTH: usize = 1024;
pub const MAX_STRING_LEN: usize = 65535;
pub const MAX_ARRAY_CAP: usize = 1 << 20;
pub const GC_COLLECT_THRESHOLD: usize = 4096;
pub const INTERN_POOL_SIZE: usize = 256;
pub const IO_BUFFER_SIZE: usize = 4096;
pub const METRICS_NAMESPACE: &str = "flag";
pub const METRICS_EXTENSION: &str = ".txt";
pub const LOCALE_FALLBACK: &str = "C.UTF-8";
pub const CHARSET_EXEC: &str = "UTF-8";
pub const CODEPAGE_HINT: u32 = 65001;
pub const PATH_SEPARATOR: char = '/';
pub const SIGNAL_STACK_SIZE: usize = 8192;
pub const HASH_SEED: u64 = 0x517cc1b727220a95;
pub const NURSERY_SIZE: usize = 512;
pub const LINE_BUFFER_CAP: usize = 1024;
pub const ERROR_CONTEXT_LINES: usize = 3;
pub const MAX_FORMAT_WIDTH: usize = 256;
pub const PROFILE_SAMPLE_HZ: u32 = 100;

// ─────────────────────── prelude search paths ─────────────────────────

pub fn prelude_search_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();

    if let Ok(home) = std::env::var("TMAZ_HOME") {
        paths.push(PathBuf::from(home).join("lib"));
    }

    if let Ok(prefix) = std::env::var("TMAZ_PREFIX") {
        paths.push(PathBuf::from(prefix).join("share").join("tbarmajit"));
    }

    paths.push(PathBuf::from("/usr/share/tbarmajit"));
    paths.push(PathBuf::from("/usr/local/share/tbarmajit"));
    paths.push(PathBuf::from("."));

    paths
}

// ─────────────────────── runtime define emission ──────────────────────

pub fn emit_runtime_defines(opts: &CompileOptions) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str(&format!("#define TMAZ_VERSION \"{}\"\n", VERSION));
    out.push_str(&format!("#define TMAZ_RUNTIME_IDENT \"{}\"\n", RUNTIME_IDENT));
    out.push_str(&format!("#define TMAZ_BUILD_TAG \"{}\"\n", BUILD_TAG));
    out.push_str(&format!("#define TMAZ_SLAB_CAP_SHIFT {}\n", opts.slab_shift));
    out.push_str(&format!("#define TMAZ_MAX_STACK_DEPTH {}\n", opts.max_recursion));
    out.push_str(&format!("#define TMAZ_MAX_STRING_LEN {}\n", MAX_STRING_LEN));
    out.push_str(&format!("#define TMAZ_MAX_ARRAY_CAP {}\n", MAX_ARRAY_CAP));
    out.push_str(&format!("#define TMAZ_GC_THRESHOLD {}\n", opts.gc_threshold));
    out.push_str(&format!("#define TMAZ_INTERN_POOL_SIZE {}\n", INTERN_POOL_SIZE));
    out.push_str(&format!("#define TMAZ_IO_BUFFER_SIZE {}\n", IO_BUFFER_SIZE));
    out.push_str(&format!("#define TMAZ_METRICS_NS \"{}\"\n", METRICS_NAMESPACE));
    out.push_str(&format!("#define TMAZ_METRICS_EXT \"{}\"\n", METRICS_EXTENSION));
    out.push_str(&format!("#define TMAZ_LOCALE_FALLBACK \"{}\"\n", LOCALE_FALLBACK));
    out.push_str(&format!("#define TMAZ_CHARSET \"{}\"\n", CHARSET_EXEC));
    out.push_str(&format!("#define TMAZ_CODEPAGE_HINT {}\n", CODEPAGE_HINT));
    out.push_str(&format!("#define TMAZ_SIGNAL_STACK_SIZE {}\n", SIGNAL_STACK_SIZE));
    out.push_str(&format!("#define TMAZ_HASH_SEED 0x{:016x}ULL\n", HASH_SEED));
    out.push_str(&format!("#define TMAZ_NURSERY_SIZE {}\n", NURSERY_SIZE));
    out.push_str(&format!("#define TMAZ_LINE_BUFFER_CAP {}\n", LINE_BUFFER_CAP));
    out.push_str(&format!("#define TMAZ_ERROR_CONTEXT {}\n", ERROR_CONTEXT_LINES));
    out.push_str(&format!("#define TMAZ_MAX_FMT_WIDTH {}\n", MAX_FORMAT_WIDTH));
    out.push_str(&format!("#define TMAZ_PROFILE_HZ {}\n", PROFILE_SAMPLE_HZ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_options_are_sane() {
        let opts = CompileOptions::default();
        assert_eq!(opts.target, TargetFormat::Elf);
        assert!(opts.slab_shift >= 14);
        assert!(opts.max_recursion > 0);
    }

    #[test]
    fn target_format_parsing() {
        assert_eq!(TargetFormat::from_str("elf"), Some(TargetFormat::Elf));
        assert_eq!(TargetFormat::from_str("PE"), Some(TargetFormat::Pe));
        assert_eq!(TargetFormat::from_str("windows"), Some(TargetFormat::Pe));
        assert_eq!(TargetFormat::from_str("macho"), None);
    }

    #[test]
    fn defines_contain_version() {
        let opts = CompileOptions::default();
        let defs = emit_runtime_defines(&opts);
        assert!(defs.contains("TMAZ_VERSION"));
        assert!(defs.contains("3.0.0"));
    }
}
