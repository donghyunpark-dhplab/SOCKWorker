//! Text and hex encoding of byte data (ARCHITECTURE §6.1).

use crate::limits::HEX_DUMP_WIDTH;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineEnding {
    None,
    Cr,
    Lf,
    CrLf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecErrorKind {
    BadEscape,
    IncompleteEscape,
    BadHexDigit,
    OddHexDigits,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodecError {
    pub kind: CodecErrorKind,
    /// Char index in the input.
    pub pos: usize,
}

fn err(kind: CodecErrorKind, pos: usize) -> CodecError {
    CodecError { kind, pos }
}

/// Reads the input as UTF-8 text and resolves the escapes
/// `\r \n \t \0 \\ \xNN`. `pos` of an error is the char index of the backslash.
pub fn parse_text(input: &str) -> Result<Vec<u8>, CodecError> {
    let chars: Vec<char> = input.chars().collect();
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c != '\\' {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            i += 1;
            continue;
        }
        let Some(&e) = chars.get(i + 1) else {
            return Err(err(CodecErrorKind::IncompleteEscape, i));
        };
        match e {
            'r' => out.push(b'\r'),
            'n' => out.push(b'\n'),
            't' => out.push(b'\t'),
            '0' => out.push(0),
            '\\' => out.push(b'\\'),
            'x' => {
                let mut value = 0u8;
                for k in 0..2 {
                    let Some(&h) = chars.get(i + 2 + k) else {
                        return Err(err(CodecErrorKind::IncompleteEscape, i));
                    };
                    let Some(d) = h.to_digit(16) else {
                        return Err(err(CodecErrorKind::BadEscape, i));
                    };
                    // `d` is below 16, so it fits in a u8.
                    value = value * 16 + d as u8;
                }
                out.push(value);
                i += 2;
            }
            _ => return Err(err(CodecErrorKind::BadEscape, i)),
        }
        i += 2;
    }
    Ok(out)
}

fn is_hex_delimiter(c: char) -> bool {
    c.is_whitespace() || matches!(c, ':' | '-' | ',')
}

/// Reads hex bytes separated by whitespace, `:`, `-` or `,`. Each token may
/// start with one `0x` or `0X` and must hold an even number of digits.
pub fn parse_hex(input: &str) -> Result<Vec<u8>, CodecError> {
    let chars: Vec<char> = input.chars().collect();
    let mut out: Vec<u8> = Vec::with_capacity(chars.len() / 2);
    let mut i = 0;
    while i < chars.len() {
        if is_hex_delimiter(chars[i]) {
            i += 1;
            continue;
        }
        let start = i;
        let mut end = start;
        while end < chars.len() && !is_hex_delimiter(chars[end]) {
            end += 1;
        }
        let mut p = start;
        if end - start >= 2 && chars[start] == '0' && matches!(chars[start + 1], 'x' | 'X') {
            p += 2;
            if p == end {
                return Err(err(CodecErrorKind::BadHexDigit, p));
            }
        }
        let mut digits: Vec<u8> = Vec::with_capacity(end - p);
        for (k, &c) in chars.iter().enumerate().take(end).skip(p) {
            match c.to_digit(16) {
                // `d` is below 16, so it fits in a u8.
                Some(d) => digits.push(d as u8),
                None => return Err(err(CodecErrorKind::BadHexDigit, k)),
            }
        }
        if !digits.len().is_multiple_of(2) {
            return Err(err(CodecErrorKind::OddHexDigits, start));
        }
        out.extend(digits.chunks(2).map(|pair| pair[0] * 16 + pair[1]));
        i = end;
    }
    Ok(out)
}

pub fn append_line_ending(bytes: &mut Vec<u8>, le: LineEnding) {
    match le {
        LineEnding::None => {}
        LineEnding::Cr => bytes.push(b'\r'),
        LineEnding::Lf => bytes.push(b'\n'),
        LineEnding::CrLf => bytes.extend_from_slice(b"\r\n"),
    }
}

/// Upper-case two-digit hex, joined by single spaces.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        push_hex_byte(&mut s, *b);
    }
    s
}

fn push_hex_byte(s: &mut String, b: u8) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    s.push(DIGITS[usize::from(b >> 4)] as char);
    s.push(DIGITS[usize::from(b & 0x0F)] as char);
}

fn push_escaped_byte(s: &mut String, b: u8) {
    s.push_str("\\x");
    push_hex_byte(s, b);
}

fn push_escaped_char(s: &mut String, c: char) {
    match c {
        '\r' => s.push_str("\\r"),
        '\n' => s.push_str("\\n"),
        '\t' => s.push_str("\\t"),
        '\0' => s.push_str("\\0"),
        '\\' => s.push_str("\\\\"),
        c if c.is_control() => {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).as_bytes() {
                push_escaped_byte(s, *b);
            }
        }
        c => s.push(c),
    }
}

/// Inverse of [`parse_text`]: printable chars stay, everything else is escaped.
pub fn to_text_escaped(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len());
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                valid.chars().for_each(|c| push_escaped_char(&mut s, c));
                break;
            }
            Err(e) => {
                let (good, bad) = rest.split_at(e.valid_up_to());
                // `good` was validated by `from_utf8`, so this never falls back.
                if let Ok(valid) = std::str::from_utf8(good) {
                    valid.chars().for_each(|c| push_escaped_char(&mut s, c));
                }
                // `None` means the input ends in a cut-off sequence.
                let bad_len = e.error_len().unwrap_or(bad.len());
                bad[..bad_len]
                    .iter()
                    .for_each(|b| push_escaped_byte(&mut s, *b));
                rest = &bad[bad_len..];
            }
        }
    }
    s
}

/// Hex dump lines of `HEX_DUMP_WIDTH` bytes each.
pub fn hex_dump_lines(bytes: &[u8]) -> Vec<String> {
    bytes
        .chunks(HEX_DUMP_WIDTH)
        .enumerate()
        .map(|(n, chunk)| {
            let mut line = format!("{:08X}  ", n * HEX_DUMP_WIDTH);
            for i in 0..HEX_DUMP_WIDTH {
                match chunk.get(i) {
                    Some(b) => {
                        push_hex_byte(&mut line, *b);
                        line.push(' ');
                    }
                    None => line.push_str("   "),
                }
                if i == 7 {
                    line.push(' ');
                }
            }
            line.push('|');
            line.extend(chunk.iter().map(|&b| {
                if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            }));
            line.push('|');
            line
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_err(input: &str) -> CodecError {
        parse_text(input).unwrap_err()
    }

    fn hex_err(input: &str) -> CodecError {
        parse_hex(input).unwrap_err()
    }

    fn e(kind: CodecErrorKind, pos: usize) -> CodecError {
        CodecError { kind, pos }
    }

    #[test]
    fn parse_text_plain() {
        assert_eq!(parse_text("abc"), Ok(vec![0x61, 0x62, 0x63]));
    }

    #[test]
    fn parse_text_cr_lf_escapes() {
        assert_eq!(parse_text("a\\r\\n"), Ok(vec![0x61, 0x0D, 0x0A]));
    }

    #[test]
    fn parse_text_hex_escapes() {
        assert_eq!(parse_text("\\x41\\x7f\\xFF"), Ok(vec![0x41, 0x7F, 0xFF]));
    }

    #[test]
    fn parse_text_backslash() {
        assert_eq!(parse_text("\\\\"), Ok(vec![0x5C]));
    }

    #[test]
    fn parse_text_tab_nul() {
        assert_eq!(parse_text("\\t\\0"), Ok(vec![0x09, 0x00]));
    }

    #[test]
    fn parse_text_utf8() {
        assert_eq!(parse_text("한"), Ok(vec![0xED, 0x95, 0x9C]));
    }

    #[test]
    fn parse_text_bad_escape() {
        assert_eq!(text_err("\\q"), e(CodecErrorKind::BadEscape, 0));
    }

    #[test]
    fn parse_text_incomplete_x4() {
        assert_eq!(text_err("\\x4"), e(CodecErrorKind::IncompleteEscape, 0));
    }

    #[test]
    fn parse_text_bad_hex_after_x() {
        assert_eq!(text_err("\\x4g"), e(CodecErrorKind::BadEscape, 0));
    }

    #[test]
    fn parse_text_incomplete_trailing_backslash() {
        assert_eq!(text_err("ab\\"), e(CodecErrorKind::IncompleteEscape, 2));
    }

    #[test]
    fn parse_text_extra_cases() {
        assert_eq!(text_err("\\x"), e(CodecErrorKind::IncompleteEscape, 0));
        // The position counts chars, not bytes.
        assert_eq!(text_err("한\\q"), e(CodecErrorKind::BadEscape, 1));
        assert_eq!(text_err("\\xg1"), e(CodecErrorKind::BadEscape, 0));
        assert_eq!(parse_text(""), Ok(Vec::new()));
    }

    #[test]
    fn parse_hex_spaces_mixed_case() {
        assert_eq!(parse_hex("48 65 6c"), Ok(vec![0x48, 0x65, 0x6C]));
    }

    #[test]
    fn parse_hex_delimiters_and_prefix() {
        assert_eq!(parse_hex("48:65-6C,0x0a"), Ok(vec![0x48, 0x65, 0x6C, 0x0A]));
    }

    #[test]
    fn parse_hex_joined_digits() {
        assert_eq!(parse_hex("4865"), Ok(vec![0x48, 0x65]));
    }

    #[test]
    fn parse_hex_empty() {
        assert_eq!(parse_hex(""), Ok(Vec::new()));
        assert_eq!(parse_hex(" ,:- "), Ok(Vec::new()));
    }

    #[test]
    fn parse_hex_odd_digits() {
        assert_eq!(hex_err("4"), e(CodecErrorKind::OddHexDigits, 0));
        assert_eq!(hex_err("48 123"), e(CodecErrorKind::OddHexDigits, 3));
    }

    #[test]
    fn parse_hex_bad_digit() {
        assert_eq!(hex_err("48 6g"), e(CodecErrorKind::BadHexDigit, 4));
    }

    #[test]
    fn parse_hex_prefix_without_digits() {
        assert_eq!(hex_err("0x"), e(CodecErrorKind::BadHexDigit, 2));
        assert_eq!(hex_err("41 0X 42"), e(CodecErrorKind::BadHexDigit, 5));
        // Only one prefix per token.
        assert_eq!(hex_err("0x0x41"), e(CodecErrorKind::BadHexDigit, 3));
    }

    #[test]
    fn append_line_ending_crlf() {
        let mut v = vec![0x61];
        append_line_ending(&mut v, LineEnding::CrLf);
        assert_eq!(v, vec![0x61, 0x0D, 0x0A]);
    }

    #[test]
    fn append_line_ending_none() {
        let mut v = vec![0x61];
        append_line_ending(&mut v, LineEnding::None);
        assert_eq!(v, vec![0x61]);
    }

    #[test]
    fn append_line_ending_cr_lf() {
        let mut v = vec![0x61];
        append_line_ending(&mut v, LineEnding::Cr);
        assert_eq!(v, vec![0x61, 0x0D]);
        let mut v = vec![0x61];
        append_line_ending(&mut v, LineEnding::Lf);
        assert_eq!(v, vec![0x61, 0x0A]);
    }

    #[test]
    fn to_hex_empty() {
        assert_eq!(to_hex(&[]), "");
    }

    #[test]
    fn to_hex_bytes() {
        assert_eq!(to_hex(&[0x0A, 0xFF]), "0A FF");
    }

    #[test]
    fn to_text_escaped_crlf() {
        assert_eq!(to_text_escaped(&[0x68, 0x69, 0x0D, 0x0A]), "hi\\r\\n");
    }

    #[test]
    fn to_text_escaped_invalid_byte() {
        assert_eq!(to_text_escaped(&[0xFF]), "\\xFF");
    }

    #[test]
    fn to_text_escaped_valid_utf8() {
        assert_eq!(to_text_escaped(&[0xED, 0x95, 0x9C]), "한");
    }

    #[test]
    fn to_text_escaped_truncated_utf8() {
        assert_eq!(to_text_escaped(&[0xED, 0x95]), "\\xED\\x95");
    }

    #[test]
    fn to_text_escaped_controls() {
        assert_eq!(
            to_text_escaped(&[0x5C, 0x00, 0x1B, 0x7F]),
            "\\\\\\0\\x1B\\x7F"
        );
    }

    #[test]
    fn to_text_escaped_extra_cases() {
        // U+0085 is `C2 85` in UTF-8: one `\xNN` per byte.
        assert_eq!(to_text_escaped("\u{85}".as_bytes()), "\\xC2\\x85");
        assert_eq!(to_text_escaped(&[0x09]), "\\t");
        assert_eq!(to_text_escaped(&[0x61, 0xFF, 0x62]), "a\\xFFb");
    }

    #[test]
    fn roundtrip_every_single_byte() {
        for b in 0..=0xFFu8 {
            let bytes = [b];
            assert_eq!(parse_text(&to_text_escaped(&bytes)), Ok(bytes.to_vec()));
        }
    }

    #[test]
    fn roundtrip_vector_byte_strings() {
        let vectors: &[&[u8]] = &[
            b"abc",
            b"a\r\n",
            &[0x41, 0x7F, 0xFF],
            &[0x5C],
            &[0x09, 0x00],
            &[0xED, 0x95, 0x9C],
            &[0x61, 0x62, 0x63],
            &[0x61],
            &[0x0A, 0xFF],
            &[0x68, 0x69, 0x0D, 0x0A],
            &[0xFF],
            &[0xED, 0x95],
            &[0x5C, 0x00, 0x1B, 0x7F],
            &[0x48, 0x65, 0x6C],
            &[0x48, 0x65, 0x6C, 0x0A],
            &[0x48, 0x65],
            &[],
            "\u{85}한 \\x41".as_bytes(),
            b"Hello",
        ];
        for v in vectors {
            assert_eq!(parse_text(&to_text_escaped(v)), Ok(v.to_vec()), "{v:?}");
        }
        let all: Vec<u8> = (0..=0xFFu8).collect();
        assert_eq!(parse_text(&to_text_escaped(&all)), Ok(all));
    }

    #[test]
    fn hex_dump_one_full_line() {
        let bytes: Vec<u8> = (0..16).collect();
        assert_eq!(
            hex_dump_lines(&bytes),
            vec!["00000000  00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F |................|"]
        );
    }

    #[test]
    fn hex_dump_seventeen_bytes() {
        let bytes: Vec<u8> = (0..17).collect();
        let lines = hex_dump_lines(&bytes);
        assert_eq!(lines.len(), 2);
        assert!(lines[1].starts_with("00000010  10 "));
        assert_eq!(lines[1].len(), 62);
    }

    #[test]
    fn hex_dump_hello() {
        let lines = hex_dump_lines(b"Hello");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].len(), 66);
        assert!(lines[0].starts_with("00000000  48 65 6C 6C 6F "));
        assert!(lines[0].ends_with("|Hello|"));
    }

    #[test]
    fn hex_dump_empty() {
        assert!(hex_dump_lines(&[]).is_empty());
    }
}
