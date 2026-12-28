// Author: 金书记
//
//! 认证相关代码

use axum::{
    Json,
    response::{IntoResponse, Response},
    http::StatusCode,
};
use sa_token_plugin_axum::{SaTokenError, StpUtil, sa_token_error_response};
use serde::{Deserialize, Serialize};

// ==================== 请求/响应类型 ====================

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub password: String,
    pub nickname: String,
    pub email: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub user_info: UserInfo,
}

#[derive(Debug, Serialize)]
pub struct UserInfo {
    pub id: String,
    pub username: String,
    pub nickname: String,
    pub email: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DeleteUserRequest {
    pub user_id: String,
}

#[derive(Debug, Deserialize)]
pub struct ManageUserRequest {
    pub user_id: String,
    pub action: String,
}

#[derive(Debug, Serialize)]
pub struct ApiResponse<T> {
    pub code: i32,
    pub message: String,
    pub data: Option<T>,
}

impl<T> ApiResponse<T> {
    pub fn success(data: T) -> Self {
        Self {
            code: 0,
            message: "success".to_string(),
            data: Some(data),
        }
    }
    
    pub fn error(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }
}

// ==================== 错误处理 ====================

/// 业务错误。认证错误原样保留，由插件映射为 401、403、428 或 503。
/// Business errors. Authentication errors are kept as they are; the plugin maps them to 401,
/// 403, 428 or 503.
pub enum ApiError {
    Auth(SaTokenError),
    InvalidCredentials,
    InternalError(String),
}

impl From<SaTokenError> for ApiError {
    fn from(err: SaTokenError) -> Self {
        ApiError::Auth(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::Auth(err) => return sa_token_error_response(&err),
            ApiError::InvalidCredentials => (
                StatusCode::UNAUTHORIZED,
                "用户名或密码错误 | Invalid username or password".to_string(),
            ),
            ApiError::InternalError(msg) => (StatusCode::INTERNAL_SERVER_ERROR, msg),
        };
        let body = ApiResponse::<()>::error(i32::from(status.as_u16()), message);
        (status, Json(body)).into_response()
    }
}

// ==================== 登录接口 ====================

pub async fn login(
    Json(req): Json<LoginRequest>,
) -> Result<Json<ApiResponse<LoginResponse>>, ApiError> {
    // 验证用户名密码（实际应该查询数据库）
    let user_id = match req.username.as_str() {
        "admin" if req.password == "admin123" => "admin",
        "user" if req.password == "user123" => "user",
        "guest" if req.password == "guest123" => "guest",
        _ => {
            return Err(ApiError::InvalidCredentials);
        }
    };
    
    // 生成token
    let token = StpUtil::login(user_id).await?;
    
    // 获取用户权限和角色（使用 StpUtil）
    let permissions = StpUtil::get_permissions(user_id).await;
    let roles = StpUtil::get_roles(user_id).await;
    
    tracing::info!(
        "✅ 用户 {} 登录成功，权限: {:?}, 角色: {:?}", 
        user_id, permissions, roles
    );
    
    let user_info = UserInfo {
        id: user_id.to_string(),
        username: req.username.clone(),
        nickname: match user_id {
            "admin" => "管理员",
            "user" => "普通用户",
            "guest" => "访客",
            _ => "未知",
        }.to_string(),
        email: Some(format!("{}@example.com", req.username)),
    };
    
    let response = LoginResponse {
        token: token.to_string(),
        user_info,
    };
    
    Ok(Json(ApiResponse::success(response)))
}
