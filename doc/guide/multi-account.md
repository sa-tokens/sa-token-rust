# Multi-account

English | [中文](/zh/guide/multi-account.md)

Use `login_type` to isolate account systems (for example `admin` vs `user`): token mappings, sessions, permission and role keys. Device identity is a `device` string and participates in replace / kick policies.

This page is self-contained for the 0.2 APIs — no external long-form docs required.

## What login_type means

- Default is the constant `default` (empty string normalizes to default).
- Different `login_type` values do not share `login:token`, account session, or grant keys.
- If the request context sets a current `login_type`, most **non-login** `StpUtil` APIs prefer it; otherwise they fall back to default.
- `StpUtil::login` / `login_with_extra` always use **default** — they do not follow the request context. Use `SaLogic` or `TokenBuilder` for other types.

## Login with TokenBuilder

```rust
use chrono::{Duration, Utc};
use sa_token_core::StpUtil;

let admin_token = StpUtil::builder("42")
    .login_type("admin")
    .device("pc")
    .expire_at(Utc::now() + Duration::hours(8))
    .login(None::<String>)
    .await?;

let user_token = StpUtil::builder("42")
    .login_type("user")
    .device("app")
    .login(None::<String>)
    .await?;
```

Same `login_id`, different `login_type` → two login states. You can also chain `extra_data` / `nonce` / `expire_at` / `expire_at_unix` (`expire_time` is a deprecated alias).

Equivalent lower level: `LoginRequest::new(...).login_type(...).device(...)` into the Manager.

## SaLogic (type-bound facade)

There is **no** process-wide SaLogic registry in 0.2. `SaLogic` is a cheap `Clone` façade that holds a cloned `SaTokenManager` and a fixed `login_type`. `put_stp_logic` / `remove_stp_logic` remain as deprecated no-ops for source compatibility.

```rust
use sa_token_core::{SaLogic, StpUtil};

// Preferred: Result-returning factory
let admin = StpUtil::stp_logic("admin")?;

// Or from a Manager clone
let manager = StpUtil::try_get_manager()?;
let admin = manager.stp_logic("admin");
// SaLogic::new("admin", manager.clone()) also works

let token = admin.login("42").await?;
admin.login_with_device("42", Some("pc".into()), None).await?;
admin.check_permission("42", "user:delete").await?;
admin.logout(&token).await?;
admin.kick_out("42").await?;
```

`SaLogic` pins every call to a fixed `login_type` and replaces the deprecated `*_with_type` methods.

## device

- Labels the terminal (`pc` / `app` / `ws`), stored on `TokenInfo` and the terminal list.
- Together with `is_concurrent` / `replaced_range`, controls whether replace kicks the whole account or only the same device.
- Macro: `#[sa_check_terminal("pc")]` requires the current token’s device to match.

## Grants and kick (typed)

```rust
let admin = StpUtil::stp_logic("admin")?;
admin.set_permissions("42", vec!["user:delete".into()]).await?;

// has_* of SaLogic return a Result, so a storage failure is not mistaken for "no permission"
if admin.has_permission("42", "user:delete").await? {
    // ...
}

admin.kick_out("42").await?;
admin.get_token_by_login_id("42").await?;
admin.disable("42", 3600).await?;
```

The short methods of `StpUtil` use “current context login_type, else default” (except `login` / `login_with_extra`, as noted above).

## Related

- [StpUtil](/guide/stp-util.md)
- [Path auth](/guide/path-auth.md)
- [Permissions and macros](/guide/permission-matching.md)
- [Security features](/guide/security-features.md)
