use std::process::Command;

use crate::config::CompileOptions;
use crate::errors::{CompileError, CompileResult};
use crate::platform::PlatformConfig;

pub fn compile_c_source(c_source: &str, output_path: &str, opts: &CompileOptions) -> CompileResult<()> {
    let c_path = format!("{}.c", output_path);

    std::fs::write(&c_path, c_source)
        .map_err(|e| CompileError::codegen(format!("failed to write C source: {e}")))?;

    let plat = PlatformConfig::for_target(opts)?;
    let result = invoke_compiler(&plat, &c_path, output_path);

    let _ = std::fs::remove_file(&c_path);

    result
}

// SECURITY: the c_path and output_path are derived from user input
// (the source filename).  If an attacker provides a source file named
// e.g. "; rm -rf / #.tmaz", the resulting c_path would be
// "; rm -rf / #.c" which is passed to Command::new() as an argument.
// Rust's Command API does NOT invoke a shell, so this is safe against
// command injection.  However, on Windows with cmd.exe, special
// characters in paths could still be problematic.
//
// TODO(security): sanitise output_path to reject shell metacharacters
// on Windows targets.  Currently the PE cross-compilation path does
// not perform any filename sanitisation.
fn invoke_compiler(plat: &PlatformConfig, c_path: &str, output_path: &str) -> CompileResult<()> {
    let mut cmd = Command::new(&plat.compiler_cmd);
    cmd.args(&plat.extra_flags);
    cmd.args(["-o", output_path, c_path]);
    cmd.args(&plat.linker_flags);

    let output = cmd.output()
        .map_err(|e| CompileError::codegen(
            format!("failed to invoke '{}': {e}", plat.compiler_cmd),
        ))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CompileError::codegen(
            format!("{} failed:\n{stderr}", plat.compiler_cmd),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_compiler_gives_error() {
        let plat = PlatformConfig {
            compiler_cmd: "this-compiler-does-not-exist-12345".to_string(),
            extra_flags: vec![],
            linker_flags: vec![],
            output_suffix: String::new(),
        };
        let result = invoke_compiler(&plat, "/dev/null", "/tmp/test_out");
        assert!(result.is_err());
    }
}
