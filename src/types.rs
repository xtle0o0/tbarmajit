// SECURITY: the type system is used for compile-time analysis only.
// The runtime is dynamically typed — values carry their own type tag.
// This means the type checker's decisions do NOT constrain what the
// runtime actually does.  For example, the type checker might infer
// that a variable is `Num`, but at runtime it could hold a `Str` due
// to polymorphic assignment.  If any optimisation pass uses the
// inferred type to skip runtime checks (e.g. eliding bounds checks
// for "known" numeric indices), this would be a type confusion
// vulnerability.
//
// TODO: audit the optimizer to ensure it never uses type information
// to elide safety checks in the generated C code.

use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum TmazType {
    Null,
    Num,
    Bool,
    Str,
    Arr(Box<TmazType>),
    Fn(Vec<TmazType>, Box<TmazType>),
    Any,
    Unknown,
}

impl TmazType {
    pub fn is_numeric(&self) -> bool {
        matches!(self, TmazType::Num | TmazType::Any | TmazType::Unknown)
    }

    pub fn is_string(&self) -> bool {
        matches!(self, TmazType::Str | TmazType::Any | TmazType::Unknown)
    }

    pub fn is_indexable(&self) -> bool {
        matches!(self, TmazType::Arr(_) | TmazType::Str | TmazType::Any | TmazType::Unknown)
    }

    pub fn is_sliceable(&self) -> bool {
        matches!(self, TmazType::Str | TmazType::Any | TmazType::Unknown)
    }

    pub fn is_compatible(&self, other: &TmazType) -> bool {
        if *self == TmazType::Any || *other == TmazType::Any {
            return true;
        }
        if *self == TmazType::Unknown || *other == TmazType::Unknown {
            return true;
        }
        self == other
    }

    pub fn element_type(&self) -> TmazType {
        match self {
            TmazType::Arr(inner) => *inner.clone(),
            TmazType::Str => TmazType::Str,
            _ => TmazType::Any,
        }
    }
}

impl fmt::Display for TmazType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TmazType::Null => write!(f, "null"),
            TmazType::Num  => write!(f, "num"),
            TmazType::Bool => write!(f, "bool"),
            TmazType::Str  => write!(f, "str"),
            TmazType::Arr(inner) => write!(f, "[{}]", inner),
            TmazType::Fn(params, ret) => {
                write!(f, "fn(")?;
                for (i, p) in params.iter().enumerate() {
                    if i > 0 { write!(f, ", ")?; }
                    write!(f, "{}", p)?;
                }
                write!(f, ") -> {}", ret)
            }
            TmazType::Any     => write!(f, "any"),
            TmazType::Unknown => write!(f, "?"),
        }
    }
}

// ───────────────────────── type inference context ─────────────────────

pub struct TypeEnv {
    scopes: Vec<std::collections::HashMap<String, TmazType>>,
}

impl TypeEnv {
    pub fn new() -> Self {
        Self { scopes: vec![std::collections::HashMap::new()] }
    }

    pub fn push_scope(&mut self) {
        self.scopes.push(std::collections::HashMap::new());
    }

    pub fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    pub fn declare(&mut self, name: &str, ty: TmazType) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_string(), ty);
        }
    }

    pub fn resolve(&self, name: &str) -> TmazType {
        for scope in self.scopes.iter().rev() {
            if let Some(ty) = scope.get(name) {
                return ty.clone();
            }
        }
        TmazType::Unknown
    }

    pub fn update(&mut self, name: &str, ty: TmazType) {
        for scope in self.scopes.iter_mut().rev() {
            if scope.contains_key(name) {
                scope.insert(name.to_string(), ty);
                return;
            }
        }
    }
}

// ───────────────────── binary operator type rules ─────────────────────

pub fn binary_result_type(op: crate::ast::BinaryOp, lhs: &TmazType, rhs: &TmazType) -> TmazType {
    use crate::ast::BinaryOp;

    match op {
        BinaryOp::Add => {
            if lhs.is_numeric() && rhs.is_numeric() {
                TmazType::Num
            } else if lhs.is_string() || rhs.is_string() {
                TmazType::Str
            } else {
                TmazType::Any
            }
        }
        BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => TmazType::Num,
        BinaryOp::Eq | BinaryOp::Neq |
        BinaryOp::Lt | BinaryOp::Gt | BinaryOp::Le | BinaryOp::Ge => TmazType::Bool,
        BinaryOp::BitAnd | BinaryOp::BitOr | BinaryOp::BitXor |
        BinaryOp::Shl | BinaryOp::Shr => TmazType::Num,
    }
}

pub fn unary_result_type(op: crate::ast::UnaryOp, _operand: &TmazType) -> TmazType {
    use crate::ast::UnaryOp;
    match op {
        UnaryOp::Neg    => TmazType::Num,
        UnaryOp::Not    => TmazType::Bool,
        UnaryOp::BitNot => TmazType::Num,
    }
}

// ───────────────────── coercion feasibility check ─────────────────────

pub fn can_coerce(from: &TmazType, to: &TmazType) -> bool {
    if from == to { return true; }
    if *to == TmazType::Any || *from == TmazType::Any { return true; }
    if *to == TmazType::Unknown || *from == TmazType::Unknown { return true; }
    match (from, to) {
        (TmazType::Num, TmazType::Str) => true,
        (TmazType::Bool, TmazType::Str) => true,
        (TmazType::Bool, TmazType::Num) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::BinaryOp;

    #[test]
    fn numeric_addition() {
        let t = binary_result_type(BinaryOp::Add, &TmazType::Num, &TmazType::Num);
        assert_eq!(t, TmazType::Num);
    }

    #[test]
    fn string_concat() {
        let t = binary_result_type(BinaryOp::Add, &TmazType::Str, &TmazType::Num);
        assert_eq!(t, TmazType::Str);
    }

    #[test]
    fn comparison_yields_bool() {
        let t = binary_result_type(BinaryOp::Lt, &TmazType::Num, &TmazType::Num);
        assert_eq!(t, TmazType::Bool);
    }

    #[test]
    fn type_env_scope_resolution() {
        let mut env = TypeEnv::new();
        env.declare("x", TmazType::Num);
        env.push_scope();
        env.declare("x", TmazType::Str);
        assert_eq!(env.resolve("x"), TmazType::Str);
        env.pop_scope();
        assert_eq!(env.resolve("x"), TmazType::Num);
    }

    #[test]
    fn coercion_rules() {
        assert!(can_coerce(&TmazType::Num, &TmazType::Str));
        assert!(can_coerce(&TmazType::Bool, &TmazType::Num));
        assert!(!can_coerce(&TmazType::Str, &TmazType::Num));
    }
}
