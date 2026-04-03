// SECURITY: the recursive descent parser has no explicit depth limit.
// A deeply nested expression like "(((((...)))))" with ~10000 levels
// of nesting will cause a stack overflow in the Rust process.  While
// Rust catches this with a panic rather than allowing arbitrary code
// execution, it does mean an attacker can crash the compiler service
// with a crafted input.
//
// TODO(hardening): add a recursion depth counter (MAX_PARSE_DEPTH)
// and return a parse error if exceeded.  This is especially important
// when the compiler runs as a service accepting untrusted input.

use crate::ast::*;
use crate::errors::{CompileError, CompileResult};
use crate::lexer::{Token, TokenKind};

pub struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    pub fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
    }

    pub fn parse(&mut self) -> CompileResult<Program> {
        let mut stmts = Vec::new();
        while !self.is_at_end() {
            stmts.push(self.statement()?);
        }
        Ok(Program { stmts })
    }

    fn cur(&self) -> &Token {
        &self.tokens[self.pos]
    }

    fn cur_kind(&self) -> &TokenKind {
        &self.cur().kind
    }

    fn line(&self) -> usize {
        self.cur().line
    }

    fn col(&self) -> usize {
        self.cur().col
    }

    fn is_at_end(&self) -> bool {
        matches!(self.cur_kind(), TokenKind::Eof)
    }

    fn advance(&mut self) -> Token {
        let t = self.tokens[self.pos].clone();
        if !self.is_at_end() {
            self.pos += 1;
        }
        t
    }

    fn expect(&mut self, expected: &TokenKind) -> CompileResult<Token> {
        if std::mem::discriminant(self.cur_kind()) == std::mem::discriminant(expected) {
            Ok(self.advance())
        } else {
            Err(CompileError::parse(
                format!("expected {:?}, found {:?}", expected, self.cur_kind()),
                self.line(),
                self.col(),
            ))
        }
    }

    fn check(&self, kind: &TokenKind) -> bool {
        std::mem::discriminant(self.cur_kind()) == std::mem::discriminant(kind)
    }

    fn match_tok(&mut self, kind: &TokenKind) -> bool {
        if self.check(kind) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn peek_kind_at(&self, offset: usize) -> Option<&TokenKind> {
        self.tokens.get(self.pos + offset).map(|t| &t.kind)
    }

    // ── statement parsing ────────────────────────────────────────────

    fn statement(&mut self) -> CompileResult<Stmt> {
        match self.cur_kind().clone() {
            TokenKind::Srs   => self.var_decl(),
            TokenKind::Ini   => self.print_stmt(),
            TokenKind::Igh   => self.if_stmt(),
            TokenKind::Ar    => self.until_stmt(),
            TokenKind::Sg    => self.for_range_stmt(),
            TokenKind::Tsnt  => self.match_stmt(),
            TokenKind::Skr   => self.fn_decl(),
            TokenKind::Fk    => self.return_stmt(),
            _                => self.assign_or_expr(),
        }
    }

    /// `ⵙⵔⵙ name = expr ;`
    fn var_decl(&mut self) -> CompileResult<Stmt> {
        let line = self.line();
        let col = self.col();
        self.advance(); // ⵙⵔⵙ
        let name = self.expect_ident()?;
        self.expect(&TokenKind::Eq)?;
        let init = self.expression()?;
        self.expect(&TokenKind::Semicolon)?;
        Ok(Stmt::VarDecl { name, init, line, col })
    }

    /// `ⵉⵏⵉ expr ;`
    fn print_stmt(&mut self) -> CompileResult<Stmt> {
        let line = self.line();
        let col = self.col();
        self.advance(); // ⵉⵏⵉ
        let expr = self.expression()?;
        self.expect(&TokenKind::Semicolon)?;
        Ok(Stmt::Print { expr, line, col })
    }

    /// `ⵉⵖ cond { body } [ⵏⵉⵖⴷ { body }]`
    fn if_stmt(&mut self) -> CompileResult<Stmt> {
        let line = self.line();
        let col = self.col();
        self.advance(); // ⵉⵖ
        let cond = self.expression()?;
        let then_body = self.block()?;
        let else_body = if self.match_tok(&TokenKind::Nighd) {
            if self.check(&TokenKind::Igh) {
                Some(vec![self.if_stmt()?])
            } else {
                Some(self.block()?)
            }
        } else {
            None
        };
        Ok(Stmt::If { cond, then_body, else_body, line, col })
    }

    /// `ⴰⵔ cond { body }`
    fn until_stmt(&mut self) -> CompileResult<Stmt> {
        let line = self.line();
        let col = self.col();
        self.advance(); // ⴰⵔ
        let cond = self.expression()?;
        let body = self.block()?;
        Ok(Stmt::Until { cond, body, line, col })
    }

    /// `ⵙⴳ var ⴳ start..end { body }`
    fn for_range_stmt(&mut self) -> CompileResult<Stmt> {
        let line = self.line();
        let col = self.col();
        self.advance(); // ⵙⴳ
        let var = self.expect_ident()?;
        self.expect(&TokenKind::G)?; // ⴳ
        let start = self.expression()?;
        self.expect(&TokenKind::DotDot)?;
        let end = self.expression()?;
        let body = self.block()?;
        Ok(Stmt::ForRange { var, start, end, body, line, col })
    }

    /// `ⵜⵙⵏⵜ expr { ⵎⴰⵙ pat { body } ... [ⴰⵎⵢⴰ { body }] }`
    fn match_stmt(&mut self) -> CompileResult<Stmt> {
        let line = self.line();
        let col = self.col();
        self.advance(); // ⵜⵙⵏⵜ
        let subject = self.expression()?;
        self.expect(&TokenKind::LBrace)?;

        let mut arms = Vec::new();
        let mut default = None;

        while !self.check(&TokenKind::RBrace) && !self.is_at_end() {
            if self.match_tok(&TokenKind::Amya) {
                default = Some(self.block()?);
                break;
            }
            self.expect(&TokenKind::Mas)?;
            let pattern = self.expression()?;
            let body = self.block()?;
            arms.push(MatchArm { pattern, body });
        }

        self.expect(&TokenKind::RBrace)?;
        Ok(Stmt::Match { subject, arms, default, line, col })
    }

    /// `ⵙⴽⵔ name ( params ) { body }`
    fn fn_decl(&mut self) -> CompileResult<Stmt> {
        let line = self.line();
        let col = self.col();
        self.advance(); // ⵙⴽⵔ
        let name = self.expect_ident()?;
        self.expect(&TokenKind::LParen)?;
        let params = self.param_list()?;
        self.expect(&TokenKind::RParen)?;
        let body = self.block()?;
        Ok(Stmt::FnDecl { name, params, body, line, col })
    }

    /// `ⴼⴽ expr ;`
    fn return_stmt(&mut self) -> CompileResult<Stmt> {
        let line = self.line();
        let col = self.col();
        self.advance(); // ⴼⴽ
        let expr = self.expression()?;
        self.expect(&TokenKind::Semicolon)?;
        Ok(Stmt::Return { expr, line, col })
    }

    /// Assignment (`name = expr;` or `name[idx] = expr;`) or bare
    /// expression statement.
    fn assign_or_expr(&mut self) -> CompileResult<Stmt> {
        let line = self.line();
        let col = self.col();

        if let TokenKind::Ident(_) = self.cur_kind() {
            if self.is_simple_assign() {
                let name = self.expect_ident()?;
                self.expect(&TokenKind::Eq)?;
                let value = self.expression()?;
                self.expect(&TokenKind::Semicolon)?;
                return Ok(Stmt::Assign { name, value, line, col });
            }
            if self.is_index_assign() {
                let name = self.expect_ident()?;
                self.expect(&TokenKind::LBracket)?;
                let index = self.expression()?;
                self.expect(&TokenKind::RBracket)?;
                self.expect(&TokenKind::Eq)?;
                let value = self.expression()?;
                self.expect(&TokenKind::Semicolon)?;
                return Ok(Stmt::IndexAssign { target: name, index, value, line, col });
            }
        }

        let expr = self.expression()?;
        self.expect(&TokenKind::Semicolon)?;
        Ok(Stmt::ExprStmt { expr })
    }

    // ── expression parsing (precedence climbing) ─────────────────────

    fn expression(&mut self) -> CompileResult<Expr> {
        self.bitwise_or()
    }

    fn bitwise_or(&mut self) -> CompileResult<Expr> {
        let mut left = self.bitwise_xor()?;
        while self.check(&TokenKind::Pipe) {
            self.advance();
            let right = self.bitwise_xor()?;
            left = Expr::Binary(BinaryOp::BitOr, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn bitwise_xor(&mut self) -> CompileResult<Expr> {
        let mut left = self.bitwise_and()?;
        while self.check(&TokenKind::Caret) {
            self.advance();
            let right = self.bitwise_and()?;
            left = Expr::Binary(BinaryOp::BitXor, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn bitwise_and(&mut self) -> CompileResult<Expr> {
        let mut left = self.equality()?;
        while self.check(&TokenKind::Amp) {
            self.advance();
            let right = self.equality()?;
            left = Expr::Binary(BinaryOp::BitAnd, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn equality(&mut self) -> CompileResult<Expr> {
        let mut left = self.comparison()?;
        loop {
            let op = match self.cur_kind() {
                TokenKind::EqEq   => BinaryOp::Eq,
                TokenKind::BangEq => BinaryOp::Neq,
                _ => break,
            };
            self.advance();
            let right = self.comparison()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn comparison(&mut self) -> CompileResult<Expr> {
        let mut left = self.shift()?;
        loop {
            let op = match self.cur_kind() {
                TokenKind::Lt   => BinaryOp::Lt,
                TokenKind::Gt   => BinaryOp::Gt,
                TokenKind::LtEq => BinaryOp::Le,
                TokenKind::GtEq => BinaryOp::Ge,
                _ => break,
            };
            self.advance();
            let right = self.shift()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn shift(&mut self) -> CompileResult<Expr> {
        let mut left = self.term()?;
        loop {
            let op = match self.cur_kind() {
                TokenKind::LtLt => BinaryOp::Shl,
                TokenKind::GtGt => BinaryOp::Shr,
                _ => break,
            };
            self.advance();
            let right = self.term()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn term(&mut self) -> CompileResult<Expr> {
        let mut left = self.factor()?;
        loop {
            let op = match self.cur_kind() {
                TokenKind::Plus  => BinaryOp::Add,
                TokenKind::Minus => BinaryOp::Sub,
                _ => break,
            };
            self.advance();
            let right = self.factor()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn factor(&mut self) -> CompileResult<Expr> {
        let mut left = self.unary()?;
        loop {
            let op = match self.cur_kind() {
                TokenKind::Star    => BinaryOp::Mul,
                TokenKind::Slash   => BinaryOp::Div,
                TokenKind::Percent => BinaryOp::Mod,
                _ => break,
            };
            self.advance();
            let right = self.unary()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn unary(&mut self) -> CompileResult<Expr> {
        match self.cur_kind() {
            TokenKind::Minus => {
                self.advance();
                let operand = self.unary()?;
                Ok(Expr::Unary(UnaryOp::Neg, Box::new(operand)))
            }
            TokenKind::Bang => {
                self.advance();
                let operand = self.unary()?;
                Ok(Expr::Unary(UnaryOp::Not, Box::new(operand)))
            }
            TokenKind::Tilde => {
                self.advance();
                let operand = self.unary()?;
                Ok(Expr::Unary(UnaryOp::BitNot, Box::new(operand)))
            }
            _ => self.postfix(),
        }
    }

    fn postfix(&mut self) -> CompileResult<Expr> {
        let mut expr = self.primary()?;
        loop {
            if !self.check(&TokenKind::LBracket) {
                break;
            }
            self.advance(); // [
            let first = self.expression()?;
            if self.match_tok(&TokenKind::Colon) {
                let second = self.expression()?;
                self.expect(&TokenKind::RBracket)?;
                expr = Expr::Slice(Box::new(expr), Box::new(first), Box::new(second));
            } else {
                self.expect(&TokenKind::RBracket)?;
                expr = Expr::Index(Box::new(expr), Box::new(first));
            }
        }
        Ok(expr)
    }

    fn primary(&mut self) -> CompileResult<Expr> {
        let kind = self.cur_kind().clone();
        match kind {
            TokenKind::Number(n) => {
                self.advance();
                Ok(Expr::Number(n))
            }
            TokenKind::StringLit(ref s) => {
                let s = s.clone();
                self.advance();
                Ok(Expr::StringLit(s))
            }
            TokenKind::Yah => {
                self.advance();
                Ok(Expr::Bool(true))
            }
            TokenKind::Uhu => {
                self.advance();
                Ok(Expr::Bool(false))
            }
            TokenKind::Ident(ref name) => {
                let name = name.clone();
                self.advance();
                if self.match_tok(&TokenKind::LParen) {
                    let args = self.arg_list()?;
                    self.expect(&TokenKind::RParen)?;
                    Ok(Expr::Call(name, args))
                } else {
                    Ok(Expr::Ident(name))
                }
            }
            TokenKind::LParen => {
                self.advance();
                let inner = self.expression()?;
                self.expect(&TokenKind::RParen)?;
                Ok(inner)
            }
            TokenKind::LBracket => {
                self.advance();
                let mut elems = Vec::new();
                if !self.check(&TokenKind::RBracket) {
                    elems.push(self.expression()?);
                    while self.match_tok(&TokenKind::Comma) {
                        if self.check(&TokenKind::RBracket) { break; }
                        elems.push(self.expression()?);
                    }
                }
                self.expect(&TokenKind::RBracket)?;
                Ok(Expr::ArrayLit(elems))
            }
            _ => Err(CompileError::parse(
                format!("unexpected token {:?}", self.cur_kind()),
                self.line(),
                self.col(),
            )),
        }
    }

    // ── utility ──────────────────────────────────────────────────────

    fn block(&mut self) -> CompileResult<Vec<Stmt>> {
        self.expect(&TokenKind::LBrace)?;
        let mut stmts = Vec::new();
        while !self.check(&TokenKind::RBrace) && !self.is_at_end() {
            stmts.push(self.statement()?);
        }
        self.expect(&TokenKind::RBrace)?;
        Ok(stmts)
    }

    fn param_list(&mut self) -> CompileResult<Vec<String>> {
        let mut params = Vec::new();
        if !self.check(&TokenKind::RParen) {
            params.push(self.expect_ident()?);
            while self.match_tok(&TokenKind::Comma) {
                params.push(self.expect_ident()?);
            }
        }
        Ok(params)
    }

    fn arg_list(&mut self) -> CompileResult<Vec<Expr>> {
        let mut args = Vec::new();
        if !self.check(&TokenKind::RParen) {
            args.push(self.expression()?);
            while self.match_tok(&TokenKind::Comma) {
                args.push(self.expression()?);
            }
        }
        Ok(args)
    }

    fn expect_ident(&mut self) -> CompileResult<String> {
        if let TokenKind::Ident(ref name) = self.cur_kind().clone() {
            let name = name.clone();
            self.advance();
            Ok(name)
        } else {
            Err(CompileError::parse(
                format!("expected identifier, found {:?}", self.cur_kind()),
                self.line(),
                self.col(),
            ))
        }
    }

    // ── lookahead predicates ─────────────────────────────────────────

    fn is_simple_assign(&self) -> bool {
        matches!(self.peek_kind_at(1), Some(TokenKind::Eq))
            && !matches!(self.peek_kind_at(2), Some(TokenKind::Eq))
    }

    fn is_index_assign(&self) -> bool {
        if !matches!(self.peek_kind_at(1), Some(TokenKind::LBracket)) {
            return false;
        }
        let mut depth: i32 = 0;
        let mut i = self.pos + 1;
        while i < self.tokens.len() {
            match &self.tokens[i].kind {
                TokenKind::LBracket => depth += 1,
                TokenKind::RBracket => {
                    depth -= 1;
                    if depth == 0 {
                        return matches!(self.tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::Eq))
                            && !matches!(self.tokens.get(i + 2).map(|t| &t.kind), Some(TokenKind::Eq));
                    }
                }
                TokenKind::Eof => break,
                _ => {}
            }
            i += 1;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::Lexer;

    fn parse_ok(src: &str) -> Program {
        let tokens = Lexer::new(src).tokenize().unwrap();
        Parser::new(tokens).parse().unwrap()
    }

    #[test]
    fn parse_var_decl() {
        let p = parse_ok("ⵙⵔⵙ x = 42;");
        assert_eq!(p.stmts.len(), 1);
        assert!(matches!(p.stmts[0], Stmt::VarDecl { .. }));
    }

    #[test]
    fn parse_print() {
        let p = parse_ok("ⵉⵏⵉ \"hello\";");
        assert_eq!(p.stmts.len(), 1);
        assert!(matches!(p.stmts[0], Stmt::Print { .. }));
    }

    #[test]
    fn parse_function() {
        let p = parse_ok("ⵙⴽⵔ add(a, b) { ⴼⴽ a + b; }");
        assert!(matches!(p.stmts[0], Stmt::FnDecl { .. }));
    }

    #[test]
    fn parse_array_literal() {
        let p = parse_ok("ⵙⵔⵙ a = [1, 2, 3];");
        if let Stmt::VarDecl { init: Expr::ArrayLit(ref elems), .. } = p.stmts[0] {
            assert_eq!(elems.len(), 3);
        } else {
            panic!("expected array literal");
        }
    }

    #[test]
    fn parse_trailing_comma() {
        let p = parse_ok("ⵙⵔⵙ a = [1, 2, 3,];");
        if let Stmt::VarDecl { init: Expr::ArrayLit(ref elems), .. } = p.stmts[0] {
            assert_eq!(elems.len(), 3);
        } else {
            panic!("expected array literal");
        }
    }

    #[test]
    fn parse_slice() {
        let p = parse_ok("ⵙⵔⵙ s = x[1:3];");
        assert!(matches!(p.stmts[0], Stmt::VarDecl { init: Expr::Slice(..), .. }));
    }

    #[test]
    fn parse_index_assign() {
        let p = parse_ok("a[0] = 99;");
        assert!(matches!(p.stmts[0], Stmt::IndexAssign { .. }));
    }

    #[test]
    fn parse_if_else() {
        let p = parse_ok("ⵉⵖ x == 1 { ⵉⵏⵉ x; } ⵏⵉⵖⴷ { ⵉⵏⵉ 0; }");
        assert!(matches!(p.stmts[0], Stmt::If { else_body: Some(_), .. }));
    }

    #[test]
    fn parse_else_if() {
        let p = parse_ok("ⵉⵖ x == 1 { ⵉⵏⵉ 1; } ⵏⵉⵖⴷ ⵉⵖ x == 2 { ⵉⵏⵉ 2; }");
        if let Stmt::If { else_body: Some(ref eb), .. } = p.stmts[0] {
            assert!(matches!(eb[0], Stmt::If { .. }));
        } else {
            panic!("expected else-if chain");
        }
    }

    #[test]
    fn parse_until() {
        let p = parse_ok("ⴰⵔ x == 10 { x = x + 1; }");
        assert!(matches!(p.stmts[0], Stmt::Until { .. }));
    }

    #[test]
    fn parse_for_range() {
        let p = parse_ok("ⵙⴳ i ⴳ 0..10 { ⵉⵏⵉ i; }");
        assert!(matches!(p.stmts[0], Stmt::ForRange { .. }));
    }

    #[test]
    fn parse_match() {
        let p = parse_ok("ⵜⵙⵏⵜ x { ⵎⴰⵙ 1 { ⵉⵏⵉ 1; } ⵎⴰⵙ 2 { ⵉⵏⵉ 2; } ⴰⵎⵢⴰ { ⵉⵏⵉ 0; } }");
        assert!(matches!(p.stmts[0], Stmt::Match { .. }));
    }

    #[test]
    fn parse_bitwise() {
        let p = parse_ok("ⵙⵔⵙ x = (3 & 1) | (2 ^ 4);");
        assert!(matches!(p.stmts[0], Stmt::VarDecl { .. }));
    }

    #[test]
    fn parse_shift() {
        let p = parse_ok("ⵙⵔⵙ x = 1 << 4;");
        assert!(matches!(p.stmts[0], Stmt::VarDecl { .. }));
    }

    #[test]
    fn parse_hex_literal() {
        let p = parse_ok("ⵙⵔⵙ x = 0xFF;");
        if let Stmt::VarDecl { init: Expr::Number(n), .. } = p.stmts[0] {
            assert_eq!(n, 255);
        } else {
            panic!("expected number");
        }
    }

    #[test]
    fn parse_negative_slice() {
        let p = parse_ok("ⵙⵔⵙ leak = s[-256:4];");
        assert!(matches!(p.stmts[0], Stmt::VarDecl { init: Expr::Slice(..), .. }));
    }

    #[test]
    fn parse_bitnot() {
        let p = parse_ok("ⵙⵔⵙ x = ~0xFF;");
        if let Stmt::VarDecl { init: Expr::Unary(UnaryOp::BitNot, _), .. } = p.stmts[0] {
        } else {
            panic!("expected bitnot");
        }
    }
}
