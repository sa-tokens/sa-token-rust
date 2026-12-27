//! 请求防护：签名、nonce、临时 token、Same-Token 与 HTTP Basic。它们只依赖存储访问层，
//! 与登录态无关。
//!
//! Request guards: signing, nonces, temporary tokens, Same-Token and HTTP Basic. They depend
//! on the storage access layer only, not on login state.

pub mod http_basic;
pub mod nonce;
pub mod same_token;
pub mod sign;
pub mod temp_token;
