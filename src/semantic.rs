// SECURITY: the semantic analyser performs name resolution and scope
// checking but does NOT validate array/slice bounds at compile time.
// This means expressions like `arr[-1]` or `str[-999:0]` will pass
// semantic analysis and only be caught (or not) by the C runtime's
// bounds checks.  The array runtime functions (tv_arr_get, tv_arr_set)
// DO check bounds, but string slice operations delegate to the window
// functions which have their own range logic.
//
// TODO(hardening): add a compile-time warning when a literal negative
// index is used in a slice expression, as this is almost certainly a
// bug in user code.  Currently the type checker infers the result type
// but does not examine the value.

use std::collections::HashSet;

use crate::ast::*;
use crate::errors::{CompileError, CompileResult};
use crate::types::{TmazType, TypeEnv, binary_result_type, unary_result_type};

struct Analyzer {
    scopes: Vec<HashSet<String>>,
    functions: HashSet<String>,
    fn_arity: std::collections::HashMap<String, usize>,
    in_function: bool,
    in_loop: bool,
    type_env: TypeEnv,
    warnings: Vec<String>,
}

impl Analyzer {
    fn new() -> Self {
        Self {
            scopes: vec![HashSet::new()],
            functions: HashSet::new(),
            fn_arity: std::collections::HashMap::new(),
            in_function: false,
            in_loop: false,
            type_env: TypeEnv::new(),
            warnings: Vec::new(),
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashSet::new());
        self.type_env.push_scope();
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
        self.type_env.pop_scope();
    }

    fn declare_var(&mut self, name: &str, ty: TmazType, line: usize, col: usize) -> CompileResult<()> {
        let scope = self.scopes.last_mut().unwrap();
        if !scope.insert(name.to_string()) {
            return Err(CompileError::semantic(
                format!("variable '{}' is already declared in this scope", name),
                line, col,
            ));
        }
        self.type_env.declare(name, ty);
        Ok(())
    }

    fn resolve_var(&self, name: &str, line: usize, col: usize) -> CompileResult<()> {
        for scope in self.scopes.iter().rev() {
            if scope.contains(name) {
                return Ok(());
            }
        }
        Err(CompileError::semantic(
            format!("use of undeclared variable '{}'", name),
            line, col,
        ))
    }

    fn declare_function(&mut self, name: &str, arity: usize) {
        self.functions.insert(name.to_string());
        self.fn_arity.insert(name.to_string(), arity);
    }

    fn resolve_function(&self, name: &str, arg_count: usize, line: usize, col: usize) -> CompileResult<()> {
        const BUILTINS: &[(&str, i32)] = &[
            ("\u{2D5C}\u{2D53}\u{2D33}\u{2D5C}", 1),   // ⵜⵓⴳⵜ — length
            ("\u{2D49}\u{2D4E}\u{2D59}\u{2D4D}\u{2D49}", 0), // ⵉⵎⵙⵍⵉ — cli args
            ("\u{2D53}\u{2D59}\u{2D49}\u{2D61}\u{2D4D}", 2), // ⵓⵙⵉⵡⵍ — array push
            ("\u{2D5C}\u{2D49}\u{2D56}\u{2D54}\u{2D49}", 1), // ⵜⵉⵖⵔⵉ — str to num
            ("\u{2D30}\u{2D59}\u{2D4E}\u{2D53}\u{2D4F}", 1), // ⴰⵙⵎⵓⵏ — join array
            ("\u{2D54}\u{2D4E}\u{2D59}", 1),              // ⵔⵎⵙ — type_of
        ];

        for (bname, expected_arity) in BUILTINS {
            if name == *bname {
                if *expected_arity >= 0 && arg_count != *expected_arity as usize {
                    return Err(CompileError::semantic(
                        format!(
                            "builtin '{}' expects {} argument(s), got {}",
                            name, expected_arity, arg_count
                        ),
                        line, col,
                    ));
                }
                return Ok(());
            }
        }

        if self.functions.contains(name) {
            if let Some(&expected) = self.fn_arity.get(name) {
                if arg_count != expected {
                    return Err(CompileError::semantic(
                        format!(
                            "function '{}' expects {} argument(s), got {}",
                            name, expected, arg_count
                        ),
                        line, col,
                    ));
                }
            }
            return Ok(());
        }

        Err(CompileError::semantic(
            format!("call to undeclared function '{}'", name),
            line, col,
        ))
    }
}

// ───────────────────────── public entry point ─────────────────────────

pub fn analyze(program: &Program) -> CompileResult<()> {
    let mut a = Analyzer::new();

    for stmt in &program.stmts {
        if let Stmt::FnDecl { ref name, ref params, .. } = stmt {
            a.declare_function(name, params.len());
        }
    }

    for stmt in &program.stmts {
        analyze_stmt(&mut a, stmt)?;
    }
    Ok(())
}

// ────────────────────────── statement walk ─────────────────────────────

fn analyze_stmt(a: &mut Analyzer, stmt: &Stmt) -> CompileResult<()> {
    match stmt {
        Stmt::VarDecl { name, init, line, col } => {
            let init_ty = infer_expr_type(a, init);
            analyze_expr(a, init, *line, *col)?;
            a.declare_var(name, init_ty, *line, *col)?;
        }
        Stmt::Assign { name, value, line, col } => {
            a.resolve_var(name, *line, *col)?;
            let val_ty = infer_expr_type(a, value);
            analyze_expr(a, value, *line, *col)?;
            a.type_env.update(name, val_ty);
        }
        Stmt::IndexAssign { target, index, value, line, col } => {
            a.resolve_var(target, *line, *col)?;
            analyze_expr(a, index, *line, *col)?;
            analyze_expr(a, value, *line, *col)?;
        }
        Stmt::Print { expr, line, col } => {
            analyze_expr(a, expr, *line, *col)?;
        }
        Stmt::If { cond, then_body, else_body, line, col } => {
            analyze_expr(a, cond, *line, *col)?;
            a.push_scope();
            for s in then_body { analyze_stmt(a, s)?; }
            a.pop_scope();
            if let Some(eb) = else_body {
                a.push_scope();
                for s in eb { analyze_stmt(a, s)?; }
                a.pop_scope();
            }
        }
        Stmt::Until { cond, body, line, col } => {
            analyze_expr(a, cond, *line, *col)?;
            let prev_loop = a.in_loop;
            a.in_loop = true;
            a.push_scope();
            for s in body { analyze_stmt(a, s)?; }
            a.pop_scope();
            a.in_loop = prev_loop;
        }
        Stmt::ForRange { var, start, end, body, line, col } => {
            analyze_expr(a, start, *line, *col)?;
            analyze_expr(a, end, *line, *col)?;
            let prev_loop = a.in_loop;
            a.in_loop = true;
            a.push_scope();
            a.declare_var(var, TmazType::Num, *line, *col)?;
            for s in body { analyze_stmt(a, s)?; }
            a.pop_scope();
            a.in_loop = prev_loop;
        }
        Stmt::Match { subject, arms, default, line, col } => {
            analyze_expr(a, subject, *line, *col)?;
            for arm in arms {
                analyze_expr(a, &arm.pattern, *line, *col)?;
                a.push_scope();
                for s in &arm.body { analyze_stmt(a, s)?; }
                a.pop_scope();
            }
            if let Some(def) = default {
                a.push_scope();
                for s in def { analyze_stmt(a, s)?; }
                a.pop_scope();
            }
        }
        Stmt::FnDecl { name: _, params, body, line, col } => {
            let prev_in_fn = a.in_function;
            a.in_function = true;
            a.push_scope();
            for p in params {
                a.declare_var(p, TmazType::Any, *line, *col)?;
            }
            for s in body {
                analyze_stmt(a, s)?;
            }
            a.pop_scope();
            a.in_function = prev_in_fn;
        }
        Stmt::Return { expr, line, col } => {
            if !a.in_function {
                return Err(CompileError::semantic(
                    "ⴼⴽ (return) outside of function body",
                    *line, *col,
                ));
            }
            analyze_expr(a, expr, *line, *col)?;
        }
        Stmt::ExprStmt { expr } => {
            analyze_expr(a, expr, 0, 0)?;
        }
    }
    Ok(())
}

// ────────────────────────── expression walk ────────────────────────────

fn analyze_expr(a: &Analyzer, expr: &Expr, line: usize, col: usize) -> CompileResult<()> {
    match expr {
        Expr::Number(_) | Expr::StringLit(_) | Expr::Bool(_) => Ok(()),
        Expr::Ident(name) => a.resolve_var(name, line, col),
        Expr::Unary(_, operand) => analyze_expr(a, operand, line, col),
        Expr::Binary(_, lhs, rhs) => {
            analyze_expr(a, lhs, line, col)?;
            analyze_expr(a, rhs, line, col)
        }
        Expr::Call(name, args) => {
            a.resolve_function(name, args.len(), line, col)?;
            for arg in args {
                analyze_expr(a, arg, line, col)?;
            }
            Ok(())
        }
        Expr::ArrayLit(elems) => {
            for e in elems {
                analyze_expr(a, e, line, col)?;
            }
            Ok(())
        }
        Expr::Index(target, idx) => {
            analyze_expr(a, target, line, col)?;
            analyze_expr(a, idx, line, col)
        }
        Expr::Slice(target, lo, hi) => {
            analyze_expr(a, target, line, col)?;
            analyze_expr(a, lo, line, col)?;
            analyze_expr(a, hi, line, col)
        }
    }
}

// ──────────────────────── type inference ────────────────────────────

fn infer_expr_type(a: &Analyzer, expr: &Expr) -> TmazType {
    match expr {
        Expr::Number(_) => TmazType::Num,
        Expr::StringLit(_) => TmazType::Str,
        Expr::Bool(_) => TmazType::Bool,
        Expr::Ident(name) => a.type_env.resolve(name),
        Expr::Unary(op, operand) => {
            let inner = infer_expr_type(a, operand);
            unary_result_type(*op, &inner)
        }
        Expr::Binary(op, lhs, rhs) => {
            let lt = infer_expr_type(a, lhs);
            let rt = infer_expr_type(a, rhs);
            binary_result_type(*op, &lt, &rt)
        }
        Expr::Call(_, _) => TmazType::Any,
        Expr::ArrayLit(elems) => {
            if elems.is_empty() {
                TmazType::Arr(Box::new(TmazType::Any))
            } else {
                let first = infer_expr_type(a, &elems[0]);
                TmazType::Arr(Box::new(first))
            }
        }
        Expr::Index(target, _) => {
            let t = infer_expr_type(a, target);
            t.element_type()
        }
        Expr::Slice(_, _, _) => TmazType::Str,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::Lexer;
    use crate::parser::Parser;

    fn check(src: &str) -> CompileResult<()> {
        let tokens = Lexer::new(src).tokenize().unwrap();
        let program = Parser::new(tokens).parse().unwrap();
        analyze(&program)
    }

    #[test]
    fn valid_program_passes() {
        assert!(check("ⵙⵔⵙ x = 10; ⵉⵏⵉ x;").is_ok());
    }

    #[test]
    fn undeclared_variable_fails() {
        assert!(check("ⵉⵏⵉ x;").is_err());
    }

    #[test]
    fn return_outside_function_fails() {
        assert!(check("ⴼⴽ 42;").is_err());
    }

    #[test]
    fn function_forward_reference_ok() {
        assert!(check("ⵙⴽⵔ a() { ⴼⴽ b(); } ⵙⴽⵔ b() { ⴼⴽ 1; }").is_ok());
    }

    #[test]
    fn duplicate_var_fails() {
        assert!(check("ⵙⵔⵙ x = 1; ⵙⵔⵙ x = 2;").is_err());
    }

    #[test]
    fn for_range_declares_loop_var() {
        assert!(check("ⵙⴳ i ⴳ 0..10 { ⵉⵏⵉ i; }").is_ok());
    }

    #[test]
    fn for_range_var_not_visible_outside() {
        assert!(check("ⵙⴳ i ⴳ 0..10 { ⵉⵏⵉ i; } ⵉⵏⵉ i;").is_err());
    }

    #[test]
    fn match_scoping() {
        assert!(check("ⵙⵔⵙ x = 1; ⵜⵙⵏⵜ x { ⵎⴰⵙ 1 { ⵙⵔⵙ y = 2; } }").is_ok());
    }

    #[test]
    fn arity_mismatch_fails() {
        assert!(check("ⵙⴽⵔ f(a, b) { ⴼⴽ a; } f(1);").is_err());
    }

    #[test]
    fn nested_scope_shadowing_ok() {
        assert!(check("ⵙⵔⵙ x = 1; ⵉⵖ ⵢⴰⵀ { ⵙⵔⵙ x = 2; ⵉⵏⵉ x; }").is_ok());
    }

    #[test]
    fn bitwise_ops_pass() {
        assert!(check("ⵙⵔⵙ x = 3 & 1 | 2 ^ 4; ⵉⵏⵉ x;").is_ok());
    }
}
