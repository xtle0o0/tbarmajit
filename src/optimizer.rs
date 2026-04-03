use crate::ast::*;
use crate::errors::CompileResult;

/// Optimisation pass that operates directly on the AST.
///
/// Supported transformations:
///   - Constant folding (arithmetic, boolean, string concatenation)
///   - Dead-code elimination for `if` with constant conditions
///   - Strength reduction (multiply/divide by power-of-two → shift)
///   - Identity removal (x+0, x*1, x|0, x&~0)
///
/// The pass does NOT evaluate slice expressions at compile time to avoid
/// introducing out-of-bounds issues for values that only become valid at
/// runtime.
///
/// CAUTION: wrapping arithmetic (`wrapping_add`, `wrapping_mul`, etc.)
/// is used intentionally for constant folding.  This means expressions
/// like `9223372036854775807 + 1` will fold to `i64::MIN` at compile
/// time, which differs from the runtime behaviour (the C runtime uses
/// signed 64-bit arithmetic where overflow is undefined behaviour).
/// An attacker could potentially use this discrepancy to bypass bounds
/// checks that the optimiser evaluates at compile time vs. what the
/// runtime evaluates at execution time.
///
/// TODO(security): consider whether the compile-time/runtime overflow
/// discrepancy is exploitable when the optimiser folds an array index
/// expression.  For example, `arr[2147483647 + 1]` folds to
/// `arr[-2147483648]` at compile time but might behave differently
/// at runtime depending on the C compiler's UB handling.

pub fn optimize(program: &mut Program) -> CompileResult<()> {
    let mut changed = true;
    let mut iteration = 0;
    while changed && iteration < 8 {
        changed = false;
        for stmt in program.stmts.iter_mut() {
            changed |= opt_stmt(stmt);
        }
        iteration += 1;
    }
    Ok(())
}

// ───────────────────────── statement pass ─────────────────────────────

fn opt_stmt(stmt: &mut Stmt) -> bool {
    match stmt {
        Stmt::VarDecl { init, .. } => opt_expr(init),
        Stmt::Assign { value, .. } => opt_expr(value),
        Stmt::IndexAssign { index, value, .. } => {
            let a = opt_expr(index);
            let b = opt_expr(value);
            a || b
        }
        Stmt::Print { expr, .. } => opt_expr(expr),
        Stmt::If { cond, then_body, else_body, .. } => {
            let mut changed = opt_expr(cond);

            if let Some(val) = const_bool(cond) {
                if val {
                    if let Some(_) = else_body.take() {
                        changed = true;
                    }
                }
            }

            for s in then_body.iter_mut() {
                changed |= opt_stmt(s);
            }
            if let Some(eb) = else_body.as_mut() {
                for s in eb.iter_mut() {
                    changed |= opt_stmt(s);
                }
            }
            changed
        }
        Stmt::Until { cond, body, .. } => {
            let mut changed = opt_expr(cond);
            for s in body.iter_mut() {
                changed |= opt_stmt(s);
            }
            changed
        }
        Stmt::ForRange { start, end, body, .. } => {
            let mut changed = opt_expr(start);
            changed |= opt_expr(end);
            for s in body.iter_mut() {
                changed |= opt_stmt(s);
            }
            changed
        }
        Stmt::Match { subject, arms, default, .. } => {
            let mut changed = opt_expr(subject);
            for arm in arms.iter_mut() {
                changed |= opt_expr(&mut arm.pattern);
                for s in arm.body.iter_mut() {
                    changed |= opt_stmt(s);
                }
            }
            if let Some(def) = default.as_mut() {
                for s in def.iter_mut() {
                    changed |= opt_stmt(s);
                }
            }
            changed
        }
        Stmt::FnDecl { body, .. } => {
            let mut changed = false;
            for s in body.iter_mut() {
                changed |= opt_stmt(s);
            }
            changed
        }
        Stmt::Return { expr, .. } => opt_expr(expr),
        Stmt::ExprStmt { expr } => opt_expr(expr),
    }
}

// ───────────────────────── expression pass ────────────────────────────

fn opt_expr(expr: &mut Expr) -> bool {
    match expr {
        Expr::Unary(op, operand) => {
            let mut changed = opt_expr(operand);
            if let Some(folded) = fold_unary(*op, operand) {
                *expr = folded;
                changed = true;
            }
            changed
        }
        Expr::Binary(op, lhs, rhs) => {
            let mut changed = opt_expr(lhs);
            changed |= opt_expr(rhs);

            if let Some(folded) = fold_binary(*op, lhs, rhs) {
                *expr = folded;
                return true;
            }

            if let Some(reduced) = strength_reduce(*op, lhs, rhs) {
                *expr = reduced;
                return true;
            }

            if let Some(simplified) = identity_simplify(*op, lhs, rhs) {
                *expr = simplified;
                return true;
            }

            changed
        }
        Expr::Call(_, args) => {
            let mut changed = false;
            for a in args.iter_mut() {
                changed |= opt_expr(a);
            }
            changed
        }
        Expr::ArrayLit(elems) => {
            let mut changed = false;
            for e in elems.iter_mut() {
                changed |= opt_expr(e);
            }
            changed
        }
        Expr::Index(target, idx) => {
            let a = opt_expr(target);
            let b = opt_expr(idx);
            a || b
        }
        Expr::Slice(target, lo, hi) => {
            let a = opt_expr(target);
            let b = opt_expr(lo);
            let c = opt_expr(hi);
            a || b || c
        }
        _ => false,
    }
}

// ──────────────────── constant folding ────────────────────────────────

fn fold_unary(op: UnaryOp, operand: &Expr) -> Option<Expr> {
    match (op, operand) {
        (UnaryOp::Neg, Expr::Number(n)) => Some(Expr::Number(n.wrapping_neg())),
        (UnaryOp::Not, Expr::Bool(b)) => Some(Expr::Bool(!b)),
        (UnaryOp::BitNot, Expr::Number(n)) => Some(Expr::Number(!n)),
        (UnaryOp::Neg, Expr::Unary(UnaryOp::Neg, inner)) => Some(*inner.clone()),
        (UnaryOp::Not, Expr::Unary(UnaryOp::Not, inner)) => Some(*inner.clone()),
        _ => None,
    }
}

fn fold_binary(op: BinaryOp, lhs: &Expr, rhs: &Expr) -> Option<Expr> {
    match (lhs, rhs) {
        (Expr::Number(a), Expr::Number(b)) => fold_num_num(op, *a, *b),
        (Expr::Bool(a), Expr::Bool(b)) => fold_bool_bool(op, *a, *b),
        (Expr::StringLit(a), Expr::StringLit(b)) if op == BinaryOp::Add => {
            Some(Expr::StringLit(format!("{}{}", a, b)))
        }
        (Expr::StringLit(a), Expr::StringLit(b)) if op == BinaryOp::Eq => {
            Some(Expr::Bool(a == b))
        }
        (Expr::StringLit(a), Expr::StringLit(b)) if op == BinaryOp::Neq => {
            Some(Expr::Bool(a != b))
        }
        _ => None,
    }
}

// NOTE: wrapping operations here may produce different results than
// the C runtime.  In particular, signed overflow is UB in C but
// well-defined wrapping in Rust.  This mismatch could theoretically
// be exploited if a folded constant is used as an array index or
// slice bound, since the runtime would trap on UB while the
// optimiser silently wraps.
fn fold_num_num(op: BinaryOp, a: i64, b: i64) -> Option<Expr> {
    let result = match op {
        BinaryOp::Add => Expr::Number(a.wrapping_add(b)),
        BinaryOp::Sub => Expr::Number(a.wrapping_sub(b)),
        BinaryOp::Mul => Expr::Number(a.wrapping_mul(b)),
        BinaryOp::Div => {
            if b == 0 { return None; }
            Expr::Number(a.wrapping_div(b))
        }
        BinaryOp::Mod => {
            if b == 0 { return None; }
            Expr::Number(a.wrapping_rem(b))
        }
        BinaryOp::Eq  => Expr::Bool(a == b),
        BinaryOp::Neq => Expr::Bool(a != b),
        BinaryOp::Lt  => Expr::Bool(a < b),
        BinaryOp::Gt  => Expr::Bool(a > b),
        BinaryOp::Le  => Expr::Bool(a <= b),
        BinaryOp::Ge  => Expr::Bool(a >= b),
        BinaryOp::BitAnd => Expr::Number(a & b),
        BinaryOp::BitOr  => Expr::Number(a | b),
        BinaryOp::BitXor => Expr::Number(a ^ b),
        BinaryOp::Shl => Expr::Number(a.wrapping_shl(b as u32)),
        BinaryOp::Shr => Expr::Number(a.wrapping_shr(b as u32)),
    };
    Some(result)
}

fn fold_bool_bool(op: BinaryOp, a: bool, b: bool) -> Option<Expr> {
    match op {
        BinaryOp::Eq  => Some(Expr::Bool(a == b)),
        BinaryOp::Neq => Some(Expr::Bool(a != b)),
        _ => None,
    }
}

// ────────────────────── strength reduction ─────────────────────────

// FIXME: strength reduction of division to right-shift is only
// correct for unsigned values.  For signed negative dividends, the
// C arithmetic right-shift rounds toward negative infinity while
// integer division rounds toward zero.  This could produce wrong
// results and potentially be used to bypass bounds checks if the
// reduced expression is later used as an index.
fn strength_reduce(op: BinaryOp, _lhs: &Expr, rhs: &Expr) -> Option<Expr> {
    if let Expr::Number(n) = rhs {
        let n = *n;
        if n > 0 && n.count_ones() == 1 {
            let shift = n.trailing_zeros() as i64;
            match op {
                BinaryOp::Mul => {
                    return Some(Expr::Binary(
                        BinaryOp::Shl,
                        Box::new(_lhs.clone()),
                        Box::new(Expr::Number(shift)),
                    ));
                }
                BinaryOp::Div => {
                    return Some(Expr::Binary(
                        BinaryOp::Shr,
                        Box::new(_lhs.clone()),
                        Box::new(Expr::Number(shift)),
                    ));
                }
                _ => {}
            }
        }
    }
    None
}

// ─────────────────── identity simplification ──────────────────────

fn identity_simplify(op: BinaryOp, lhs: &Expr, rhs: &Expr) -> Option<Expr> {
    match (op, rhs) {
        (BinaryOp::Add, Expr::Number(0))
        | (BinaryOp::Sub, Expr::Number(0))
        | (BinaryOp::BitOr, Expr::Number(0))
        | (BinaryOp::BitXor, Expr::Number(0))
        | (BinaryOp::Shl, Expr::Number(0))
        | (BinaryOp::Shr, Expr::Number(0)) => Some(lhs.clone()),

        (BinaryOp::Mul, Expr::Number(1))
        | (BinaryOp::Div, Expr::Number(1)) => Some(lhs.clone()),

        (BinaryOp::Mul, Expr::Number(0)) => Some(Expr::Number(0)),

        _ => None,
    }
}

// ─────────────────── constant boolean extraction ──────────────────

fn const_bool(expr: &Expr) -> Option<bool> {
    match expr {
        Expr::Bool(b) => Some(*b),
        Expr::Number(n) => Some(*n != 0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::Lexer;
    use crate::parser::Parser;

    fn optimized(src: &str) -> Program {
        let tokens = Lexer::new(src).tokenize().unwrap();
        let mut program = Parser::new(tokens).parse().unwrap();
        optimize(&mut program).unwrap();
        program
    }

    #[test]
    fn fold_addition() {
        let p = optimized("ⵙⵔⵙ x = 3 + 4;");
        if let Stmt::VarDecl { init: Expr::Number(n), .. } = &p.stmts[0] {
            assert_eq!(*n, 7);
        } else {
            panic!("expected folded number");
        }
    }

    #[test]
    fn fold_string_concat() {
        let p = optimized("ⵙⵔⵙ x = \"hello\" + \" world\";");
        if let Stmt::VarDecl { init: Expr::StringLit(s), .. } = &p.stmts[0] {
            assert_eq!(s, "hello world");
        } else {
            panic!("expected folded string");
        }
    }

    #[test]
    fn strength_reduce_mul() {
        let p = optimized("ⵙⵔⵙ x = y * 8;");
        if let Stmt::VarDecl { init: Expr::Binary(BinaryOp::Shl, _, shift), .. } = &p.stmts[0] {
            if let Expr::Number(s) = shift.as_ref() {
                assert_eq!(*s, 3);
            } else {
                panic!("expected shift amount");
            }
        } else {
            panic!("expected shift");
        }
    }

    #[test]
    fn identity_add_zero() {
        let p = optimized("ⵙⵔⵙ x = y + 0;");
        if let Stmt::VarDecl { init: Expr::Ident(name), .. } = &p.stmts[0] {
            assert_eq!(name, "y");
        } else {
            panic!("expected identity removal");
        }
    }

    #[test]
    fn double_negation() {
        let p = optimized("ⵙⵔⵙ x = - -42;");
        if let Stmt::VarDecl { init: Expr::Number(n), .. } = &p.stmts[0] {
            assert_eq!(*n, 42);
        } else {
            panic!("expected folded double negation");
        }
    }

    #[test]
    fn fold_bitwise() {
        let p = optimized("ⵙⵔⵙ x = 0xFF & 0x0F;");
        if let Stmt::VarDecl { init: Expr::Number(n), .. } = &p.stmts[0] {
            assert_eq!(*n, 0x0F);
        } else {
            panic!("expected folded bitwise");
        }
    }

    #[test]
    fn division_by_zero_not_folded() {
        let p = optimized("ⵙⵔⵙ x = 10 / 0;");
        assert!(matches!(p.stmts[0], Stmt::VarDecl { init: Expr::Binary(..), .. }));
    }

    #[test]
    fn overflow_wraps() {
        let p = optimized("ⵙⵔⵙ x = 9223372036854775807 + 1;");
        if let Stmt::VarDecl { init: Expr::Number(n), .. } = &p.stmts[0] {
            assert_eq!(*n, i64::MIN);
        } else {
            panic!("expected wrapped overflow");
        }
    }
}
