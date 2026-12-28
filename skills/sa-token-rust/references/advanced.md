# Advanced features

Read only the section you need. Builder methods go into `init_sa_token()`. `StpUtil::` calls are `async` and return `Result`.

## JWT

```rust
.token_style(TokenStyle::Jwt).jwt_secret_key(std::env::var("JWT_SECRET")?)
```
HS256, random secret of at least 32 bytes. Optional: `jwt_algorithm` `jwt_issuer` `jwt_audience`. All calls stay the same.

It is a session token in JWT format, not stateless auth: every check still reads the storage, so logout, kick-out and bans work. `exp` is fixed at login from `timeout`; renewing extends only the server side. Another service that verifies just the signature accepts logged-out tokens until `exp`: tell the user.

## Refresh tokens

```rust
.timeout(7200).enable_refresh_token(true).refresh_token_timeout(604_800)
```
```rust
let issued = StpUtil::issue(LoginRequest::new("10001").device("app")).await?;
let (access, refresh) = (issued.token().to_string(), issued.refresh_token());

let issued = StpUtil::refresh(&old_refresh).await?; // public route; the old access token stops working
```
Logout, kick-out and bans end the refresh token too.

## Several logins of one account

- `max_login_count(3)`: the oldest login goes first.
- `is_concurrent(false)`: one login per device type, the new one wins. Give the type with `.device(..)`; without one, all devices count. `replaced_range(ReplacedRange::AllDeviceType)`: one login in total.
- `is_share(true)`: a login returns the account's existing token.
- `active_timeout(1800)`: a token idle for 30 min stops working.
- `logout_range(LogoutRange::Account)`: a logout ends every login.

`ReplacedRange` and `LogoutRange` are in `sa_token_core::config` (re-exported by the plugin).

## Cookie

```rust
.is_write_cookie(true).cookie_secure(true) // HttpOnly and SameSite=Lax by default; also cookie_domain, cookie_path, cookie_same_site
```
This only configures the cookie. Write it in the login handler, clear it on logout; axum:

```rust
let mut res = AxumResponseAdapter::new(Json("ok").into_response());
StpUtil::write_token_cookie(&mut res, &token)?; // or delete_token_cookie(&mut res)
Ok(res.into_response())
```
Every plugin has its `<Framework>ResponseAdapter`. Cookie logins need CSRF protection.

## Several account systems (users, admins)

Same storage, separate ids, logins and grants:

```rust
let admin = StpUtil::stp_logic("admin")?;
let token = admin.login("1").await?;
admin.set_roles("1", vec!["root".into()]).await?;
admin.kick_out("1").await?;
```
`admin.*` has the account methods of `StpUtil`, with ids as `&str`. In a request, `StpUtil::*` and the macros use the account system of the current token. A user token therefore passes a plain login check on an admin route: guard admin routes with a role.

## Events (audit log)

```rust
struct Audit;

#[async_trait::async_trait]
impl SaTokenListener for Audit {
    async fn on_login(&self, login_id: &str, _token: &str, _login_type: &str) {
        tracing::info!(login_id, "login"); // never log the token
    }
}
// .register_listener(Arc::new(Audit))
```
Also: `on_logout` `on_kick_out` `on_replaced` `on_renew_timeout` `on_banned` `on_unbanned` `on_open_safe` `on_close_safe`.

## One-time links (password reset, download)

```rust
let t = StpUtil::create_temp_token("reset:10001", 600).await?;
let value = StpUtil::parse_temp_token(&t).await?.value; // JSON string "reset:10001"
StpUtil::delete_temp_token(&t).await?; // parsing does not consume it
```

## Signed requests

`.sign_secret_key(secret)`, then with a `BTreeMap<String, String>`:

```rust
let signed = StpUtil::sign_params(params).await?; // adds timestamp, nonce, sign
StpUtil::check_sign(&signed).await?;              // receiver; rejects replays
```

## Same-Token (service to service, shared storage)

Caller: send `StpUtil::get_same_token().await?` in the header `SA-SAME-TOKEN` (`same_token_header`). Callee: `#[sa_check_same_token]` or `StpUtil::check_same_token(&t).await?`.

## Any of several conditions

`#[sa_check_or(login, permission = "a", role = "b", safe = "pay")]`: one is enough.

## SSO, OAuth2 server, online users

Separate crates: `sa-token-sso` (`SsoServer`, tickets), `sa-token-oauth2` (`OAuth2Manager`), `sa-token-online` (`OnlineManager`, push on kick-out). Read the crate's README first, it has a tested example.
