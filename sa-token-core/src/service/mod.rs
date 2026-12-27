//! 服务层 | Service layer
//!
//! - [`authz_service`]：权限与角色的读写和校验 | reads, writes and checks of grants
//! - [`grant_cache`]：授权数据的 TTL 缓存，默认关闭 | TTL cache of grants, off by default
//! - [`login_request`]：登录参数 | login parameters

pub mod authz_service;
pub mod grant_cache;
pub mod login_request;

pub use authz_service::AuthzService;
pub use grant_cache::{GrantCache, GrantKind};
pub use login_request::LoginRequest;
