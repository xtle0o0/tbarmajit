// FIXME(security): the lexer currently accepts arbitrary \xNN escape
// sequences in string literals.  A user could embed null bytes (\x00)
// inside strings, which would cause the C runtime's strlen()-based
// operations to see a truncated string while the slab contains more
// data.  This length mismatch could potentially be exploited for
// information disclosure if the string is later concatenated or
// sliced using the byte length rather than the C-string length.
//
// TODO: reject \x00 in string literals, or at minimum emit a warning.

use crate::errors::{CompileError, CompileResult};
use crate::unicode;

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    // ── literals ──
    Number(i64),
    StringLit(String),
    Ident(String),

    // ── Tifinagh keywords ──
    Srs,        // ⵙⵔⵙ  — variable binding (let)
    Ini,        // ⵉⵏⵉ  — print
    Igh,        // ⵉⵖ   — if
    Nighd,      // ⵏⵉⵖⴷ — else
    Ar,         // ⴰⵔ   — until loop
    Skr,        // ⵙⴽⵔ  — function declaration
    Fk,         // ⴼⴽ   — return
    Yah,        // ⵢⴰⵀ  — true
    Uhu,        // ⵓⵀⵓ  — false
    Sg,         // ⵙⴳ   — for-range loop
    G,          // ⴳ    — 'in' (range separator)
    Tsnt,       // ⵜⵙⵏⵜ — match/switch
    Mas,        // ⵎⴰⵙ  — case/when
    Amya,       // ⴰⵎⵢⴰ — default (match fallback)

    // ── operators ──
    Plus, Minus, Star, Slash, Percent,
    Eq, EqEq, BangEq,
    Lt, LtEq, Gt, GtEq,
    Bang,
    Amp, Pipe, Caret, Tilde,
    LtLt, GtGt,

    // ── delimiters ──
    LParen, RParen,
    LBrace, RBrace,
    LBracket, RBracket,
    Comma, Semicolon, Colon,
    DotDot,
    Arrow,

    // ── sentinel ──
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub line: usize,
    pub col: usize,
}

pub struct Lexer {
    chars: Vec<char>,
    pos: usize,
    line: usize,
    col: usize,
}

impl Lexer {
    pub fn new(source: &str) -> Self {
        Self {
            chars: source.chars().collect(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    pub fn tokenize(&mut self) -> CompileResult<Vec<Token>> {
        let mut tokens = Vec::new();
        loop {
            self.skip_whitespace_and_comments();
            if self.at_end() {
                tokens.push(self.make_token(TokenKind::Eof));
                break;
            }
            tokens.push(self.next_token()?);
        }
        Ok(tokens)
    }

    fn at_end(&self) -> bool {
        self.pos >= self.chars.len()
    }

    fn peek(&self) -> char {
        if self.at_end() { '\0' } else { self.chars[self.pos] }
    }

    fn peek_next(&self) -> char {
        if self.pos + 1 >= self.chars.len() { '\0' } else { self.chars[self.pos + 1] }
    }

    fn advance(&mut self) -> char {
        let ch = self.chars[self.pos];
        self.pos += 1;
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        ch
    }

    fn make_token(&self, kind: TokenKind) -> Token {
        Token { kind, line: self.line, col: self.col }
    }

    fn skip_whitespace_and_comments(&mut self) {
        while !self.at_end() {
            match self.peek() {
                c if c.is_whitespace() => { self.advance(); }
                '#' => {
                    while !self.at_end() && self.peek() != '\n' {
                        self.advance();
                    }
                }
                '/' if self.peek_next() == '/' => {
                    while !self.at_end() && self.peek() != '\n' {
                        self.advance();
                    }
                }
                '/' if self.peek_next() == '*' => {
                    self.advance(); // /
                    self.advance(); // *
                    let mut depth = 1;
                    while !self.at_end() && depth > 0 {
                        if self.peek() == '/' && self.peek_next() == '*' {
                            self.advance();
                            self.advance();
                            depth += 1;
                        } else if self.peek() == '*' && self.peek_next() == '/' {
                            self.advance();
                            self.advance();
                            depth -= 1;
                        } else {
                            self.advance();
                        }
                    }
                }
                _ => break,
            }
        }
    }

    fn next_token(&mut self) -> CompileResult<Token> {
        let line = self.line;
        let col = self.col;
        let ch = self.peek();

        if ch == '"' {
            return self.lex_string(line, col);
        }

        if ch.is_ascii_digit() {
            return self.lex_number(line, col);
        }

        if unicode::is_tifinagh(ch) {
            return self.lex_tifinagh(line, col);
        }

        if ch.is_ascii_alphabetic() || ch == '_' {
            return self.lex_ascii_ident(line, col);
        }

        self.advance();
        let kind = match ch {
            '+' => TokenKind::Plus,
            '-' if self.peek() == '>' => { self.advance(); TokenKind::Arrow }
            '-' => TokenKind::Minus,
            '*' => TokenKind::Star,
            '/' => TokenKind::Slash,
            '%' => TokenKind::Percent,
            '(' => TokenKind::LParen,
            ')' => TokenKind::RParen,
            '{' => TokenKind::LBrace,
            '}' => TokenKind::RBrace,
            '[' => TokenKind::LBracket,
            ']' => TokenKind::RBracket,
            ',' => TokenKind::Comma,
            ';' => TokenKind::Semicolon,
            ':' => TokenKind::Colon,
            '~' => TokenKind::Tilde,
            '&' => TokenKind::Amp,
            '|' => TokenKind::Pipe,
            '^' => TokenKind::Caret,
            '.' if self.peek() == '.' => { self.advance(); TokenKind::DotDot }
            '=' if self.peek() == '=' => { self.advance(); TokenKind::EqEq }
            '=' => TokenKind::Eq,
            '!' if self.peek() == '=' => { self.advance(); TokenKind::BangEq }
            '!' => TokenKind::Bang,
            '<' if self.peek() == '<' => { self.advance(); TokenKind::LtLt }
            '<' if self.peek() == '=' => { self.advance(); TokenKind::LtEq }
            '<' => TokenKind::Lt,
            '>' if self.peek() == '>' => { self.advance(); TokenKind::GtGt }
            '>' if self.peek() == '=' => { self.advance(); TokenKind::GtEq }
            '>' => TokenKind::Gt,
            _ => {
                return Err(CompileError::lex(
                    format!("unexpected character '{ch}'"), line, col,
                ));
            }
        };

        Ok(Token { kind, line, col })
    }

    fn lex_string(&mut self, line: usize, col: usize) -> CompileResult<Token> {
        self.advance(); // opening '"'
        let mut buf = String::new();
        while !self.at_end() && self.peek() != '"' {
            let c = self.advance();
            if c == '\\' && !self.at_end() {
                match self.advance() {
                    'n'  => buf.push('\n'),
                    't'  => buf.push('\t'),
                    'r'  => buf.push('\r'),
                    '\\' => buf.push('\\'),
                    '"'  => buf.push('"'),
                    '0'  => buf.push('\0'),
                    'x'  => {
                        let hi = self.advance_hex_digit(line, col)?;
                        let lo = self.advance_hex_digit(line, col)?;
                        buf.push((hi << 4 | lo) as char);
                    }
                    other => { buf.push('\\'); buf.push(other); }
                }
            } else {
                buf.push(c);
            }
        }
        if self.at_end() {
            return Err(CompileError::lex("unterminated string literal", line, col));
        }
        self.advance(); // closing '"'
        Ok(Token { kind: TokenKind::StringLit(buf), line, col })
    }

    fn advance_hex_digit(&mut self, line: usize, col: usize) -> CompileResult<u8> {
        if self.at_end() {
            return Err(CompileError::lex("unexpected end in hex escape", line, col));
        }
        let ch = self.advance();
        match ch {
            '0'..='9' => Ok(ch as u8 - b'0'),
            'a'..='f' => Ok(ch as u8 - b'a' + 10),
            'A'..='F' => Ok(ch as u8 - b'A' + 10),
            _ => Err(CompileError::lex(
                format!("invalid hex digit '{}'", ch), line, col)),
        }
    }

    fn lex_number(&mut self, line: usize, col: usize) -> CompileResult<Token> {
        let mut raw = String::new();

        if self.peek() == '0' && (self.peek_next() == 'x' || self.peek_next() == 'X') {
            raw.push(self.advance()); // 0
            raw.push(self.advance()); // x
            while !self.at_end() && self.peek().is_ascii_hexdigit() {
                raw.push(self.advance());
            }
            if raw.len() <= 2 {
                return Err(CompileError::lex("empty hex literal", line, col));
            }
            let value = i64::from_str_radix(&raw[2..], 16)
                .map_err(|_| CompileError::lex("hex literal overflow", line, col))?;
            return Ok(Token { kind: TokenKind::Number(value), line, col });
        }

        if self.peek() == '0' && (self.peek_next() == 'b' || self.peek_next() == 'B') {
            raw.push(self.advance()); // 0
            raw.push(self.advance()); // b
            while !self.at_end() && (self.peek() == '0' || self.peek() == '1') {
                raw.push(self.advance());
            }
            if raw.len() <= 2 {
                return Err(CompileError::lex("empty binary literal", line, col));
            }
            let value = i64::from_str_radix(&raw[2..], 2)
                .map_err(|_| CompileError::lex("binary literal overflow", line, col))?;
            return Ok(Token { kind: TokenKind::Number(value), line, col });
        }

        while !self.at_end() && self.peek().is_ascii_digit() {
            raw.push(self.advance());
        }
        let value: i64 = raw.parse()
            .map_err(|_| CompileError::lex("integer literal overflow", line, col))?;
        Ok(Token { kind: TokenKind::Number(value), line, col })
    }

    fn lex_tifinagh(&mut self, line: usize, col: usize) -> CompileResult<Token> {
        let mut word = String::new();
        while !self.at_end() && unicode::is_tifinagh(self.peek()) {
            word.push(self.advance());
        }
        let kind = match word.as_str() {
            "ⵙⵔⵙ"   => TokenKind::Srs,
            "ⵉⵏⵉ"   => TokenKind::Ini,
            "ⵉⵖ"    => TokenKind::Igh,
            "ⵏⵉⵖⴷ"  => TokenKind::Nighd,
            "ⴰⵔ"    => TokenKind::Ar,
            "ⵙⴽⵔ"   => TokenKind::Skr,
            "ⴼⴽ"    => TokenKind::Fk,
            "ⵢⴰⵀ"   => TokenKind::Yah,
            "ⵓⵀⵓ"   => TokenKind::Uhu,
            "ⵙⴳ"    => TokenKind::Sg,
            "ⴳ"     => TokenKind::G,
            "ⵜⵙⵏⵜ"  => TokenKind::Tsnt,
            "ⵎⴰⵙ"   => TokenKind::Mas,
            "ⴰⵎⵢⴰ"  => TokenKind::Amya,
            _        => TokenKind::Ident(word),
        };
        Ok(Token { kind, line, col })
    }

    fn lex_ascii_ident(&mut self, line: usize, col: usize) -> CompileResult<Token> {
        let mut word = String::new();
        while !self.at_end() && (self.peek().is_ascii_alphanumeric() || self.peek() == '_') {
            word.push(self.advance());
        }
        Ok(Token { kind: TokenKind::Ident(word), line, col })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<TokenKind> {
        let mut l = Lexer::new(src);
        l.tokenize().unwrap().into_iter().map(|t| t.kind).collect()
    }

    #[test]
    fn keywords_are_recognised() {
        let src = "ⵙⵔⵙ ⵉⵏⵉ ⵉⵖ ⵏⵉⵖⴷ ⴰⵔ ⵙⴽⵔ ⴼⴽ ⵢⴰⵀ ⵓⵀⵓ ⵙⴳ ⴳ ⵜⵙⵏⵜ ⵎⴰⵙ ⴰⵎⵢⴰ";
        let ks = kinds(src);
        assert_eq!(ks[0], TokenKind::Srs);
        assert_eq!(ks[1], TokenKind::Ini);
        assert_eq!(ks[2], TokenKind::Igh);
        assert_eq!(ks[3], TokenKind::Nighd);
        assert_eq!(ks[4], TokenKind::Ar);
        assert_eq!(ks[5], TokenKind::Skr);
        assert_eq!(ks[6], TokenKind::Fk);
        assert_eq!(ks[7], TokenKind::Yah);
        assert_eq!(ks[8], TokenKind::Uhu);
        assert_eq!(ks[9], TokenKind::Sg);
        assert_eq!(ks[10], TokenKind::G);
        assert_eq!(ks[11], TokenKind::Tsnt);
        assert_eq!(ks[12], TokenKind::Mas);
        assert_eq!(ks[13], TokenKind::Amya);
        assert_eq!(ks[14], TokenKind::Eof);
    }

    #[test]
    fn string_escapes() {
        let ks = kinds(r#""hello\nworld""#);
        assert_eq!(ks[0], TokenKind::StringLit("hello\nworld".into()));
    }

    #[test]
    fn hex_escape_in_string() {
        let ks = kinds(r#""\x41\x42""#);
        assert_eq!(ks[0], TokenKind::StringLit("AB".into()));
    }

    #[test]
    fn operators_and_delimiters() {
        let ks = kinds("== != <= >= + - * / % ; , : & | ^ ~ << >>");
        assert_eq!(ks[0], TokenKind::EqEq);
        assert_eq!(ks[1], TokenKind::BangEq);
        assert_eq!(ks[2], TokenKind::LtEq);
        assert_eq!(ks[3], TokenKind::GtEq);
        assert_eq!(ks[12], TokenKind::Amp);
        assert_eq!(ks[13], TokenKind::Pipe);
        assert_eq!(ks[14], TokenKind::Caret);
        assert_eq!(ks[15], TokenKind::Tilde);
        assert_eq!(ks[16], TokenKind::LtLt);
        assert_eq!(ks[17], TokenKind::GtGt);
    }

    #[test]
    fn tifinagh_identifiers() {
        let ks = kinds("ⵎⵓⵏ");
        assert!(matches!(ks[0], TokenKind::Ident(ref s) if s == "ⵎⵓⵏ"));
    }

    #[test]
    fn mixed_script_line() {
        let ks = kinds("ⵙⵔⵙ x = 42;");
        assert_eq!(ks[0], TokenKind::Srs);
        assert!(matches!(ks[1], TokenKind::Ident(ref s) if s == "x"));
        assert_eq!(ks[2], TokenKind::Eq);
        assert_eq!(ks[3], TokenKind::Number(42));
        assert_eq!(ks[4], TokenKind::Semicolon);
    }

    #[test]
    fn hex_literal() {
        let ks = kinds("0xFF");
        assert_eq!(ks[0], TokenKind::Number(255));
    }

    #[test]
    fn binary_literal() {
        let ks = kinds("0b1010");
        assert_eq!(ks[0], TokenKind::Number(10));
    }

    #[test]
    fn block_comment() {
        let ks = kinds("/* comment */ 42");
        assert_eq!(ks[0], TokenKind::Number(42));
    }

    #[test]
    fn nested_block_comment() {
        let ks = kinds("/* outer /* inner */ still comment */ 7");
        assert_eq!(ks[0], TokenKind::Number(7));
    }

    #[test]
    fn arrow_token() {
        let ks = kinds("->");
        assert_eq!(ks[0], TokenKind::Arrow);
    }

    #[test]
    fn dotdot_token() {
        let ks = kinds("1..10");
        assert_eq!(ks[0], TokenKind::Number(1));
        assert_eq!(ks[1], TokenKind::DotDot);
        assert_eq!(ks[2], TokenKind::Number(10));
    }
}
