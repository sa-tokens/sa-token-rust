// Author: 金书记
//
//! 在处理函数中读取当前请求的登录信息，不需要传入 token
//! Reading the login of the current request in handlers, without passing a token

use axum::response::Json;
use sa_token_plugin_axum::{SaTokenRejection, StpUtil};
use serde_json::{Value, json};

fn ok(data: Value) -> Json<Value> {
    Json(json!({ "code": 0, "message": "success", "data": data }))
}

/// 当前 token | The current token
pub async fn demo_get_token() -> Result<Json<Value>, SaTokenRejection> {
    let token = StpUtil::get_token_value()?;
    Ok(ok(json!({ "token": token.as_str() })))
}

/// 请求是否带有登录 | Whether the request carries a login
pub async fn demo_is_login() -> Json<Value> {
    ok(json!({ "is_logged_in": StpUtil::is_login_current() }))
}

/// 登录 ID（字符串） | The login ID as a string
pub async fn demo_get_login_id_string() -> Result<Json<Value>, SaTokenRejection> {
    let login_id = StpUtil::get_login_id_as_string().await?;
    Ok(ok(json!({ "login_id": login_id })))
}

/// 登录 ID（`i64`），不是数字时返回错误 | The login ID as an `i64`, an error unless numeric
pub async fn demo_get_login_id_long() -> Result<Json<Value>, SaTokenRejection> {
    let user_id = StpUtil::get_login_id_as_long().await?;
    Ok(ok(json!({ "user_id": user_id })))
}

/// 登出当前登录 | Log out the current login
pub async fn demo_logout() -> Result<Json<Value>, SaTokenRejection> {
    StpUtil::logout_current().await?;
    Ok(ok(Value::Null))
}
