# Tonic 完整示例 | Complete Tonic example

用 sa-token-rust 保护 gRPC 服务：`SaTokenGrpcLayer` 按 RPC 路径要求登录，`HealthCheck` 和 `Login` 公开。

A gRPC service protected by sa-token-rust: `SaTokenGrpcLayer` requires a login by RPC path, while
`HealthCheck` and `Login` are public.

```bash
cd examples/tonic-full-example
cargo run        # 0.0.0.0:3000，需要 protoc | needs protoc

grpcurl -plaintext -import-path proto -proto auth.proto \
  -d '{"username":"admin","password":"admin123"}' localhost:3000 auth.AuthService/Login
grpcurl -plaintext -import-path proto -proto auth.proto \
  -H 'satoken: Bearer <token>' localhost:3000 auth.AuthService/GetUserInfo
```

测试账号 | Test accounts: `admin/admin123`, `user/user123`, `guest/guest123`

## 通过 APISIX 访问 | Behind APISIX


> grpc-transcode需上传proto
``` yaml
{
  "uri": "/v3/satoken/userinfo",
  "name": "sa-token 认证",
  "methods": [
    "GET",
  ],
  "plugins": {
    # 可选
    "cors": {
      "_meta": {
        "disable": false
      },
      "allow_credential": false,
      "allow_headers": "*",
      "allow_methods": "*",
      "allow_origins": "*",
      "expose_headers": "*",
      "max_age": 5
    },
    # http转grpc
    "grpc-transcode": {
      "_meta": {
        "disable": false
      },
      "deadline": 10000,
      "method": "GetUserInfo",
      "proto_id": "sa-token-auth",
      "service": "auth.AuthService"
    },
    # 可选
    "request-id": {
      "_meta": {
        "disable": false
      }
    }
  },
  "upstream": {
    # 上游服务(可主动配置节点或服务发现(k8s,nacos等))
    "nodes": [
      {
        "host": "10.0.0.44",
        "port": 3000,
        "weight": 1
      }
    ],
    "timeout": {
      "connect": 6,
      "send": 6,
      "read": 6
    },
    "type": "roundrobin",
    "scheme": "grpc",
    "pass_host": "pass",
    "keepalive_pool": {
      "idle_timeout": 60,
      "requests": 1000,
      "size": 320
    }
  },
  "status": 1
}

```

---

更多信息请查阅 | For more information, see: https://github.com/sa-tokens/sa-token-rust
