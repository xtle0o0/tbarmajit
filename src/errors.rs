use std::fmt;

#[derive(Debug, Clone)]
pub struct SourceLoc {
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, Copy)]
pub enum Phase {
    Lex,
    Parse,
    Semantic,
    TypeCheck,
    Optimize,
    Transpile,
    Codegen,
    Link,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Phase::Lex       => write!(f, "lex"),
            Phase::Parse     => write!(f, "parse"),
            Phase::Semantic  => write!(f, "semantic"),
            Phase::TypeCheck => write!(f, "typecheck"),
            Phase::Optimize  => write!(f, "optimize"),
            Phase::Transpile => write!(f, "transpile"),
            Phase::Codegen   => write!(f, "codegen"),
            Phase::Link      => write!(f, "link"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompileError {
    pub message: String,
    pub loc: Option<SourceLoc>,
    pub phase: Phase,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(ref loc) = self.loc {
            write!(f, "[{}:{}] {}: {}", loc.line, loc.col, self.phase, self.message)
        } else {
            write!(f, "{}: {}", self.phase, self.message)
        }
    }
}

impl std::error::Error for CompileError {}

pub type CompileResult<T> = Result<T, CompileError>;

impl CompileError {
    pub fn lex(msg: impl Into<String>, line: usize, col: usize) -> Self {
        Self { message: msg.into(), loc: Some(SourceLoc { line, col }), phase: Phase::Lex }
    }

    pub fn parse(msg: impl Into<String>, line: usize, col: usize) -> Self {
        Self { message: msg.into(), loc: Some(SourceLoc { line, col }), phase: Phase::Parse }
    }

    pub fn semantic(msg: impl Into<String>, line: usize, col: usize) -> Self {
        Self { message: msg.into(), loc: Some(SourceLoc { line, col }), phase: Phase::Semantic }
    }

    pub fn typecheck(msg: impl Into<String>, line: usize, col: usize) -> Self {
        Self { message: msg.into(), loc: Some(SourceLoc { line, col }), phase: Phase::TypeCheck }
    }

    pub fn optimize(msg: impl Into<String>) -> Self {
        Self { message: msg.into(), loc: None, phase: Phase::Optimize }
    }

    pub fn transpile(msg: impl Into<String>) -> Self {
        Self { message: msg.into(), loc: None, phase: Phase::Transpile }
    }

    pub fn codegen(msg: impl Into<String>) -> Self {
        Self { message: msg.into(), loc: None, phase: Phase::Codegen }
    }

    pub fn link(msg: impl Into<String>) -> Self {
        Self { message: msg.into(), loc: None, phase: Phase::Link }
    }
}
