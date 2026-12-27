//! 供各扩展共用的密码学小工具 | Small cryptographic helpers shared by the extensions

/// 等长字节的恒定时间比较。长度不同时直接返回 `false`，即长度本身不保密。
/// Constant-time equality. Slices of different length compare unequal immediately, so the
/// length itself is not kept secret.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::ct_eq;

    #[test]
    fn compares_like_ordinary_equality() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(ct_eq(b"", b""));
    }
}
