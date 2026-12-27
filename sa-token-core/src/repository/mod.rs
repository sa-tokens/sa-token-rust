//! 仓储层：每个仓储负责一类记录的读写，彼此不调用。
//! 登录态相关的写方法仅 crate 内可见，只能经由
//! [`SessionLifecycle`](crate::session::SessionLifecycle) 修改。
//!
//! Repository layer: each repository reads and writes one kind of record and never calls
//! another. Writes of login state are crate-private and go through
//! [`SessionLifecycle`](crate::session::SessionLifecycle) only.

pub(crate) mod account_repo;
pub mod grant_repo;
pub(crate) mod refresh_repo;
pub mod session_repo;
pub mod token_repo;

pub use grant_repo::GrantRepo;
pub use session_repo::SessionRepo;
pub use token_repo::TokenRepo;
