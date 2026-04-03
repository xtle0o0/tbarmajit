/// Builtin function name constants and metadata.
///
/// The Tifinagh-script names are defined as Unicode escape sequences so
/// they can be matched against lexer output without depending on the
/// encoding of this source file.  Each constant also has a Latin
/// transliteration in the comment for readability.

pub const BUILTIN_LENGTH: &str   = "\u{2D5C}\u{2D53}\u{2D33}\u{2D5C}";   // ⵜⵓⴳⵜ  — length
pub const BUILTIN_CLI_ARGS: &str = "\u{2D49}\u{2D4E}\u{2D59}\u{2D4D}\u{2D49}"; // ⵉⵎⵙⵍⵉ — CLI args
pub const BUILTIN_ARR_PUSH: &str = "\u{2D53}\u{2D59}\u{2D49}\u{2D61}\u{2D4D}"; // ⵓⵙⵉⵡⵍ — array push
pub const BUILTIN_TO_NUM: &str   = "\u{2D5C}\u{2D49}\u{2D56}\u{2D54}\u{2D49}"; // ⵜⵉⵖⵔⵉ — to number
pub const BUILTIN_JOIN: &str     = "\u{2D30}\u{2D59}\u{2D4E}\u{2D53}\u{2D4F}"; // ⴰⵙⵎⵓⵏ — join array
pub const BUILTIN_TYPE_OF: &str  = "\u{2D54}\u{2D4E}\u{2D59}";               // ⵔⵎⵙ   — type_of

pub fn is_builtin(name: &str) -> bool {
    name == BUILTIN_LENGTH
        || name == BUILTIN_CLI_ARGS
        || name == BUILTIN_ARR_PUSH
        || name == BUILTIN_TO_NUM
        || name == BUILTIN_JOIN
        || name == BUILTIN_TYPE_OF
}

pub fn builtin_arity(name: &str) -> Option<usize> {
    if name == BUILTIN_LENGTH   { return Some(1); }
    if name == BUILTIN_CLI_ARGS { return Some(0); }
    if name == BUILTIN_ARR_PUSH { return Some(2); }
    if name == BUILTIN_TO_NUM   { return Some(1); }
    if name == BUILTIN_JOIN     { return Some(1); }
    if name == BUILTIN_TYPE_OF  { return Some(1); }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_names_are_tifinagh() {
        assert!(BUILTIN_LENGTH.starts_with('\u{2D5C}'));
        assert!(BUILTIN_CLI_ARGS.starts_with('\u{2D49}'));
    }

    #[test]
    fn is_builtin_check() {
        assert!(is_builtin(BUILTIN_LENGTH));
        assert!(is_builtin(BUILTIN_JOIN));
        assert!(!is_builtin("not_a_builtin"));
    }

    #[test]
    fn arity_values() {
        assert_eq!(builtin_arity(BUILTIN_LENGTH), Some(1));
        assert_eq!(builtin_arity(BUILTIN_CLI_ARGS), Some(0));
        assert_eq!(builtin_arity(BUILTIN_ARR_PUSH), Some(2));
        assert_eq!(builtin_arity("unknown"), None);
    }
}
