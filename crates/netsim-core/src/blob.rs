//! The files of a device are text in the settings. Anything else is kept as
//! Base64 behind a mark that no text begins with.

const MARK: char = '\u{f8ff}';

pub fn pack(data: &[u8]) -> String {
    match std::str::from_utf8(data) {
        Ok(s) if !s.starts_with(MARK) => s.into(),
        _ => format!("{MARK}{}", crate::mail::base64(data)),
    }
}

pub fn unpack(s: &str) -> Vec<u8> {
    s.strip_prefix(MARK).and_then(crate::mail::unbase64).unwrap_or_else(|| s.as_bytes().to_vec())
}

pub fn size(s: &str) -> usize {
    match s.strip_prefix(MARK) {
        Some(b) => b.trim_end_matches('=').len() * 3 / 4,
        None => s.len(),
    }
}

/// For the terminal.
pub fn show(s: &str) -> String {
    if s.starts_with(MARK) { format!("(バイナリデータ {} バイト)\n", size(s)) } else { s.into() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn any_bytes_survive() {
        for d in [&b"text\n"[..], "日本".as_bytes(), &[0xff, 0, 1], &[0xe6, 0x97], b"", &[0x80; 1001], "\u{f8ff}x".as_bytes()] {
            assert_eq!(unpack(&pack(d)), d);
            assert_eq!(size(&pack(d)), d.len());
        }
    }
}
