pub mod errors;
pub mod config;
pub mod unicode;
pub mod ast;
pub mod types;
pub mod lexer;
pub mod parser;
pub mod semantic;
pub mod optimizer;
pub mod stdlib;
pub mod runtime;
pub mod transpiler;
pub mod platform;
pub mod sandbox;
pub mod compiler;

use config::CompileOptions;
use errors::CompileResult;

// SECURITY: the compilation pipeline below runs user-supplied source
// code through lexing → parsing → semantic analysis → optimisation →
// C transpilation → C compilation.  The critical trust boundary is
// the transpiler: it must ensure that no user-controlled string can
// break out of a C string literal or inject arbitrary C code.  The
// escape_c_string() function in transpiler.rs is the main guardrail.
//
// The sandbox module (sandbox.rs) validates any file paths the
// compiler resolves during compilation (e.g. prelude imports), but
// the generated binary's runtime has its own independent I/O
// restrictions.
pub fn compile(source: &str, output_path: &str, opts: &CompileOptions) -> CompileResult<()> {
    let tokens = lexer::Lexer::new(source).tokenize()?;
    let mut program = parser::Parser::new(tokens).parse()?;
    semantic::analyze(&program)?;

    if opts.opt_level.enable_const_fold() {
        optimizer::optimize(&mut program)?;
    }

    let c_source = transpiler::transpile(&program, opts)?;
    compiler::compile_c_source(&c_source, output_path, opts)?;
    Ok(())
}

pub fn keyword_guide() -> &'static [(&'static str, &'static str)] {
    &[
        ("ⵙⵔⵙ  (srs)",    "bind a variable"),
        ("ⵉⵏⵉ  (ini)",    "print / say"),
        ("ⵉⵖ   (igh)",    "if"),
        ("ⵏⵉⵖⴷ (nighd)",  "else / otherwise"),
        ("ⴰⵔ   (ar)",     "until loop"),
        ("ⵙⴳ   (sg)",     "for-range loop"),
        ("ⴳ    (g)",      "range separator (in)"),
        ("ⵜⵙⵏⵜ (tsnt)",   "match / switch"),
        ("ⵎⴰⵙ  (mas)",    "case / when"),
        ("ⴰⵎⵢⴰ (amya)",   "default / otherwise"),
        ("ⵙⴽⵔ  (skr)",    "function declaration"),
        ("ⴼⴽ   (fk)",     "return"),
        ("ⵢⴰⵀ  (yah)",    "true / yes"),
        ("ⵓⵀⵓ  (uhu)",    "false / no"),
        ("ⵜⵓⴳⵜ (tugt)",   "length of string or array"),
        ("ⵉⵎⵙⵍⵉ (imsli)", "CLI arguments as array"),
        ("ⵓⵙⵉⵡⵍ (usiwl)", "push value onto array"),
        ("ⵜⵉⵖⵔⵉ (tighri)","convert to number"),
        ("ⴰⵙⵎⵓⵏ (asmun)", "join array elements"),
        ("ⵔⵎⵙ  (rms)",    "type of a value"),
    ]
}
