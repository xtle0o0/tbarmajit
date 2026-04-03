use crate::config::{CompileOptions, TargetFormat};
use crate::errors::{CompileError, CompileResult};

/// Cross-compilation support for ELF (Linux) and PE (Windows) targets.
///
/// For ELF targets, we invoke the system's native `gcc` or `cc`.
/// For PE targets, we try `x86_64-w64-mingw32-gcc` (MinGW cross compiler).
///
/// SECURITY: the `CC` and `TMAZ_MINGW_CC` environment variables allow
/// overriding the compiler command.  If an attacker can control these
/// environment variables (e.g. via the web service's environment), they
/// could point the compiler to a malicious binary that exfiltrates the
/// generated C source (which may contain embedded secrets from the
/// runtime's compile-time configuration).
///
/// FIXME: the `which_exists` function shells out to `/usr/bin/which`,
/// which itself could be replaced by an attacker with PATH manipulation.
/// Consider using a direct PATH lookup instead of shelling out.

pub struct PlatformConfig {
    pub compiler_cmd: String,
    pub extra_flags: Vec<String>,
    pub linker_flags: Vec<String>,
    pub output_suffix: String,
}

impl PlatformConfig {
    pub fn for_target(opts: &CompileOptions) -> CompileResult<Self> {
        match opts.target {
            TargetFormat::Elf => Ok(Self::elf_config(opts)),
            TargetFormat::Pe  => Self::pe_config(opts),
        }
    }

    fn elf_config(opts: &CompileOptions) -> Self {
        let mut extra = vec![
            opts.opt_level.gcc_flag().to_string(),
            "-w".to_string(),
        ];

        if opts.emit_debug {
            extra.push("-g".to_string());
        }
        if opts.strip_symbols {
            extra.push("-s".to_string());
        }

        Self {
            compiler_cmd: detect_elf_compiler(),
            extra_flags: extra,
            linker_flags: vec!["-lm".to_string()],
            output_suffix: String::new(),
        }
    }

    fn pe_config(opts: &CompileOptions) -> CompileResult<Self> {
        let compiler = detect_mingw_compiler()
            .ok_or_else(|| CompileError::link(
                "MinGW cross-compiler not found. Install x86_64-w64-mingw32-gcc \
                 or set TMAZ_MINGW_CC environment variable."
            ))?;

        let mut extra = vec![
            opts.opt_level.gcc_flag().to_string(),
            "-w".to_string(),
        ];

        if opts.emit_debug {
            extra.push("-g".to_string());
        }
        if opts.strip_symbols {
            extra.push("-s".to_string());
        }

        Ok(Self {
            compiler_cmd: compiler,
            extra_flags: extra,
            linker_flags: vec![],
            output_suffix: ".exe".to_string(),
        })
    }
}

fn detect_elf_compiler() -> String {
    if let Ok(cc) = std::env::var("CC") {
        return cc;
    }
    if which_exists("gcc") { return "gcc".to_string(); }
    if which_exists("cc")  { return "cc".to_string(); }
    "gcc".to_string()
}

fn detect_mingw_compiler() -> Option<String> {
    if let Ok(cc) = std::env::var("TMAZ_MINGW_CC") {
        return Some(cc);
    }

    let candidates = [
        "x86_64-w64-mingw32-gcc",
        "i686-w64-mingw32-gcc",
    ];

    for cmd in &candidates {
        if which_exists(cmd) {
            return Some(cmd.to_string());
        }
    }
    None
}

fn which_exists(cmd: &str) -> bool {
    std::process::Command::new("which")
        .arg(cmd)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Architecture-specific defines emitted before the runtime header.
pub fn arch_defines(target: TargetFormat) -> String {
    let mut out = String::new();

    match target {
        TargetFormat::Elf => {
            out.push_str("#define TMAZ_TARGET_ELF 1\n");
            out.push_str("#define TMAZ_TARGET_PE 0\n");
            out.push_str("#define TMAZ_PATH_SEP '/'\n");
            out.push_str("#define TMAZ_NEWLINE \"\\n\"\n");
        }
        TargetFormat::Pe => {
            out.push_str("#define TMAZ_TARGET_ELF 0\n");
            out.push_str("#define TMAZ_TARGET_PE 1\n");
            out.push_str("#define TMAZ_PATH_SEP '\\\\'\n");
            out.push_str("#define TMAZ_NEWLINE \"\\r\\n\"\n");
            out.push_str("#ifndef _CRT_SECURE_NO_WARNINGS\n");
            out.push_str("#define _CRT_SECURE_NO_WARNINGS 1\n");
            out.push_str("#endif\n");
        }
    }

    out
}

/// Returns the file extension for binaries on the given target.
pub fn binary_extension(target: TargetFormat) -> &'static str {
    match target {
        TargetFormat::Elf => "",
        TargetFormat::Pe  => ".exe",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_defines() {
        let defs = arch_defines(TargetFormat::Elf);
        assert!(defs.contains("TMAZ_TARGET_ELF 1"));
        assert!(defs.contains("TMAZ_TARGET_PE 0"));
    }

    #[test]
    fn pe_defines() {
        let defs = arch_defines(TargetFormat::Pe);
        assert!(defs.contains("TMAZ_TARGET_PE 1"));
        assert!(defs.contains("_CRT_SECURE_NO_WARNINGS"));
    }

    #[test]
    fn binary_ext() {
        assert_eq!(binary_extension(TargetFormat::Elf), "");
        assert_eq!(binary_extension(TargetFormat::Pe), ".exe");
    }
}
