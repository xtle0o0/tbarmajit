#[derive(Debug, Clone)]
pub struct Program {
    pub stmts: Vec<Stmt>,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    VarDecl {
        name: String,
        init: Expr,
        line: usize,
        col: usize,
    },
    Assign {
        name: String,
        value: Expr,
        line: usize,
        col: usize,
    },
    IndexAssign {
        target: String,
        index: Expr,
        value: Expr,
        line: usize,
        col: usize,
    },
    Print {
        expr: Expr,
        line: usize,
        col: usize,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Option<Vec<Stmt>>,
        line: usize,
        col: usize,
    },
    Until {
        cond: Expr,
        body: Vec<Stmt>,
        line: usize,
        col: usize,
    },
    ForRange {
        var: String,
        start: Expr,
        end: Expr,
        body: Vec<Stmt>,
        line: usize,
        col: usize,
    },
    Match {
        subject: Expr,
        arms: Vec<MatchArm>,
        default: Option<Vec<Stmt>>,
        line: usize,
        col: usize,
    },
    FnDecl {
        name: String,
        params: Vec<String>,
        body: Vec<Stmt>,
        line: usize,
        col: usize,
    },
    Return {
        expr: Expr,
        line: usize,
        col: usize,
    },
    ExprStmt {
        expr: Expr,
    },
}

#[derive(Debug, Clone)]
pub struct MatchArm {
    pub pattern: Expr,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone)]
pub enum Expr {
    Number(i64),
    StringLit(String),
    Bool(bool),
    Ident(String),
    Unary(UnaryOp, Box<Expr>),
    Binary(BinaryOp, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
    ArrayLit(Vec<Expr>),
    Index(Box<Expr>, Box<Expr>),
    Slice(Box<Expr>, Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UnaryOp {
    Neg,
    Not,
    BitNot,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BinaryOp {
    Add, Sub, Mul, Div, Mod,
    Eq, Neq,
    Lt, Gt, Le, Ge,
    BitAnd, BitOr, BitXor,
    Shl, Shr,
}
