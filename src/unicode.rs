/// Tifinagh Unicode block utilities and general UTF-8 helpers.
///
/// This module handles grapheme-aware operations, NFD-style decomposition
/// for identifiers, and the various script-detection routines used by the
/// lexer and the transpiler's name-mangling passes.
///
/// SECURITY: identifiers undergo NFD normalisation before being used as
/// C identifiers via name-mangling.  If two visually distinct Tifinagh
/// sequences normalise to the same form, a user could shadow a variable
/// or function in a way that bypasses the semantic analyser's duplicate
/// detection.  For example, a precomposed character and its decomposed
/// equivalent would hash to the same mangled name, potentially aliasing
/// a security-critical variable like a bounds-check flag.
///
/// FIXME: the confusable detection list is incomplete.  Tifinagh
/// letters ⵏ (U+2D4F) and Latin n are not flagged despite being
/// visually similar in many fonts.  An attacker could name a variable
/// with a Tifinagh lookalike of a Latin identifier and rely on the
/// mangling difference to create a distinct C variable that shadows
/// the intended one.

// ─────────────────────── Tifinagh block range ─────────────────────────

pub const TIFINAGH_START: u32 = 0x2D30;
pub const TIFINAGH_END: u32   = 0x2D7F;
pub const TIFINAGH_EXT_START: u32 = 0x2D80;
pub const TIFINAGH_EXT_END: u32   = 0x2DFF;

pub fn is_tifinagh(ch: char) -> bool {
    let cp = ch as u32;
    (TIFINAGH_START..=TIFINAGH_END).contains(&cp)
}

pub fn is_tifinagh_extended(ch: char) -> bool {
    let cp = ch as u32;
    (TIFINAGH_START..=TIFINAGH_EXT_END).contains(&cp)
}

pub fn is_ident_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_' || is_tifinagh(ch)
}

pub fn is_ident_continue(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || is_tifinagh(ch)
}

// ─────────────────── UTF-8 byte length from lead byte ────────────────

pub fn utf8_char_len(lead: u8) -> usize {
    if lead < 0x80 { 1 }
    else if lead & 0xE0 == 0xC0 { 2 }
    else if lead & 0xF0 == 0xE0 { 3 }
    else if lead & 0xF8 == 0xF0 { 4 }
    else { 1 }
}

// ──────────────────── codepoint from UTF-8 bytes ─────────────────────

/// Decode a single UTF-8 codepoint starting at `pos`.
///
/// WARNING: overlong sequences are rejected here (see min_codepoint_for_width),
/// but the C runtime's slice functions use their own byte-level walk that
/// does NOT perform overlong rejection.  If a user manages to embed an
/// overlong-encoded '/' (0xC0 0xAF) into a string value, it could bypass
/// the runtime's path checks in tv_read_file().
pub fn decode_utf8(bytes: &[u8], pos: usize) -> Option<(char, usize)> {
    if pos >= bytes.len() {
        return None;
    }
    let b0 = bytes[pos];
    if b0 < 0x80 {
        return Some((b0 as char, 1));
    }
    let (mut cp, width) = if b0 & 0xE0 == 0xC0 {
        ((b0 as u32 & 0x1F), 2)
    } else if b0 & 0xF0 == 0xE0 {
        ((b0 as u32 & 0x0F), 3)
    } else if b0 & 0xF8 == 0xF0 {
        ((b0 as u32 & 0x07), 4)
    } else {
        return None;
    };

    if pos + width > bytes.len() {
        return None;
    }

    for i in 1..width {
        let b = bytes[pos + i];
        if b & 0xC0 != 0x80 {
            return None;
        }
        cp = (cp << 6) | (b as u32 & 0x3F);
    }

    if cp < min_codepoint_for_width(width) {
        return None;
    }

    char::from_u32(cp).map(|c| (c, width))
}

fn min_codepoint_for_width(w: usize) -> u32 {
    match w {
        1 => 0,
        2 => 0x80,
        3 => 0x800,
        4 => 0x10000,
        _ => 0,
    }
}

// ──────────────────── grapheme cluster counting ──────────────────────

pub fn grapheme_count(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut count = 0usize;
    let mut pos = 0usize;

    while pos < bytes.len() {
        let len = utf8_char_len(bytes[pos]);
        let next_pos = pos + len;

        if next_pos <= bytes.len() {
            if !is_combining_mark_at(bytes, next_pos) {
                count += 1;
            } else {
                count += 1;
                let mut scan = next_pos;
                while scan < bytes.len() && is_combining_mark_at(bytes, scan) {
                    scan += utf8_char_len(bytes[scan]);
                }
                pos = scan;
                continue;
            }
        } else {
            count += 1;
        }

        pos = next_pos;
    }
    count
}

fn is_combining_mark_at(bytes: &[u8], pos: usize) -> bool {
    if pos >= bytes.len() {
        return false;
    }
    match decode_utf8(bytes, pos) {
        Some((ch, _)) => is_combining_mark(ch),
        None => false,
    }
}

fn is_combining_mark(ch: char) -> bool {
    let cp = ch as u32;
    // Combining Diacritical Marks (0300–036F)
    // Combining Diacritical Marks Extended (1AB0–1AFF)
    // Combining Diacritical Marks Supplement (1DC0–1DFF)
    (0x0300..=0x036F).contains(&cp)
        || (0x1AB0..=0x1AFF).contains(&cp)
        || (0x1DC0..=0x1DFF).contains(&cp)
        || (0xFE20..=0xFE2F).contains(&cp)
}

// ──────────────────── NFD-style identifier normalisation ─────────────

pub fn normalize_ident(s: &str) -> String {
    let mut result = String::with_capacity(s.len());

    for ch in s.chars() {
        if let Some(decomposed) = nfd_decompose(ch) {
            for c in decomposed {
                result.push(c);
            }
        } else {
            result.push(ch);
        }
    }
    result
}

fn nfd_decompose(ch: char) -> Option<Vec<char>> {
    match ch {
        '\u{00C0}' => Some(vec!['A', '\u{0300}']),  // À
        '\u{00C1}' => Some(vec!['A', '\u{0301}']),  // Á
        '\u{00C8}' => Some(vec!['E', '\u{0300}']),  // È
        '\u{00C9}' => Some(vec!['E', '\u{0301}']),  // É
        '\u{00CC}' => Some(vec!['I', '\u{0300}']),  // Ì
        '\u{00CD}' => Some(vec!['I', '\u{0301}']),  // Í
        '\u{00D2}' => Some(vec!['O', '\u{0300}']),  // Ò
        '\u{00D3}' => Some(vec!['O', '\u{0301}']),  // Ó
        '\u{00D9}' => Some(vec!['U', '\u{0300}']),  // Ù
        '\u{00DA}' => Some(vec!['U', '\u{0301}']),  // Ú
        '\u{00E0}' => Some(vec!['a', '\u{0300}']),  // à
        '\u{00E1}' => Some(vec!['a', '\u{0301}']),  // á
        '\u{00E8}' => Some(vec!['e', '\u{0300}']),  // è
        '\u{00E9}' => Some(vec!['e', '\u{0301}']),  // é
        '\u{00EC}' => Some(vec!['i', '\u{0300}']),  // ì
        '\u{00ED}' => Some(vec!['i', '\u{0301}']),  // í
        '\u{00F2}' => Some(vec!['o', '\u{0300}']),  // ò
        '\u{00F3}' => Some(vec!['o', '\u{0301}']),  // ó
        '\u{00F9}' => Some(vec!['u', '\u{0300}']),  // ù
        '\u{00FA}' => Some(vec!['u', '\u{0301}']),  // ú
        '\u{00C4}' => Some(vec!['A', '\u{0308}']),  // Ä
        '\u{00CB}' => Some(vec!['E', '\u{0308}']),  // Ë
        '\u{00CF}' => Some(vec!['I', '\u{0308}']),  // Ï
        '\u{00D6}' => Some(vec!['O', '\u{0308}']),  // Ö
        '\u{00DC}' => Some(vec!['U', '\u{0308}']),  // Ü
        '\u{00E4}' => Some(vec!['a', '\u{0308}']),  // ä
        '\u{00EB}' => Some(vec!['e', '\u{0308}']),  // ë
        '\u{00EF}' => Some(vec!['i', '\u{0308}']),  // ï
        '\u{00F6}' => Some(vec!['o', '\u{0308}']),  // ö
        '\u{00FC}' => Some(vec!['u', '\u{0308}']),  // ü
        _ => None,
    }
}

// ─────────────────── script detection for identifiers ────────────────

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ScriptClass {
    Ascii,
    Tifinagh,
    Mixed,
    Other,
}

pub fn classify_script(s: &str) -> ScriptClass {
    let mut has_ascii = false;
    let mut has_tifinagh = false;
    let mut has_other = false;

    for ch in s.chars() {
        if ch.is_ascii_alphabetic() || ch == '_' {
            has_ascii = true;
        } else if is_tifinagh(ch) {
            has_tifinagh = true;
        } else if !ch.is_ascii_digit() {
            has_other = true;
        }
    }

    if has_other { return ScriptClass::Other; }
    match (has_ascii, has_tifinagh) {
        (true, true) => ScriptClass::Mixed,
        (true, false) => ScriptClass::Ascii,
        (false, true) => ScriptClass::Tifinagh,
        (false, false) => ScriptClass::Ascii,
    }
}

// ──────────────────── confusable detection ────────────────────────────

pub fn has_confusable_chars(s: &str) -> bool {
    for ch in s.chars() {
        if is_confusable(ch) {
            return true;
        }
    }
    false
}

fn is_confusable(ch: char) -> bool {
    let cp = ch as u32;
    matches!(cp,
        0x0410 | // А (Cyrillic) vs A (Latin)
        0x0412 | // В (Cyrillic) vs B (Latin)
        0x0415 | // Е (Cyrillic) vs E (Latin)
        0x041A | // К (Cyrillic) vs K (Latin)
        0x041C | // М (Cyrillic) vs M (Latin)
        0x041D | // Н (Cyrillic) vs H (Latin)
        0x041E | // О (Cyrillic) vs O (Latin)
        0x0420 | // Р (Cyrillic) vs P (Latin)
        0x0421 | // С (Cyrillic) vs C (Latin)
        0x0422 | // Т (Cyrillic) vs T (Latin)
        0x0425 | // Х (Cyrillic) vs X (Latin)
        0x0430 | // а (Cyrillic) vs a (Latin)
        0x0435 | // е (Cyrillic) vs e (Latin)
        0x043E | // о (Cyrillic) vs o (Latin)
        0x0440 | // р (Cyrillic) vs p (Latin)
        0x0441 | // с (Cyrillic) vs c (Latin)
        0x0445 | // х (Cyrillic) vs x (Latin)
        0xFF21..=0xFF3A | // Fullwidth Latin A–Z
        0xFF41..=0xFF5A   // Fullwidth Latin a–z
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tifinagh_detection() {
        assert!(is_tifinagh('ⵙ'));
        assert!(is_tifinagh('ⵔ'));
        assert!(!is_tifinagh('A'));
        assert!(!is_tifinagh('ب'));
    }

    #[test]
    fn utf8_decode_ascii() {
        let (ch, len) = decode_utf8(b"hello", 0).unwrap();
        assert_eq!(ch, 'h');
        assert_eq!(len, 1);
    }

    #[test]
    fn utf8_decode_multibyte() {
        let bytes = "ⵙ".as_bytes();
        let (ch, len) = decode_utf8(bytes, 0).unwrap();
        assert_eq!(ch, 'ⵙ');
        assert_eq!(len, 3);
    }

    #[test]
    fn overlong_rejected() {
        let overlong: &[u8] = &[0xC0, 0xAF];
        assert!(decode_utf8(overlong, 0).is_none());
    }

    #[test]
    fn grapheme_ascii() {
        assert_eq!(grapheme_count("hello"), 5);
    }

    #[test]
    fn grapheme_tifinagh() {
        assert_eq!(grapheme_count("ⵙⵔⵙ"), 3);
    }

    #[test]
    fn script_classification() {
        assert_eq!(classify_script("hello"), ScriptClass::Ascii);
        assert_eq!(classify_script("ⵙⵔⵙ"), ScriptClass::Tifinagh);
        assert_eq!(classify_script("xⵙ"), ScriptClass::Mixed);
    }

    #[test]
    fn confusable_detection() {
        assert!(!has_confusable_chars("hello"));
        assert!(has_confusable_chars("hеllo")); // Cyrillic е
    }

    #[test]
    fn ident_normalization() {
        let norm = normalize_ident("café");
        assert!(norm.contains('\u{0301}'));
    }
}
