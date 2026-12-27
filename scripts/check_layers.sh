#!/usr/bin/env bash
# 检查 sa-token-core 的分层：底层模块不得引用门面（StpUtil、SaTokenManager、SaLogic、构建器）。
# 只检查代码，注释和错误文案中可以提到它们。
#
# Checks the layering of sa-token-core: the lower modules must not refer to the facade
# (StpUtil, SaTokenManager, SaLogic, the builder). Comments and error
# messages may mention it.

set -euo pipefail
cd "$(dirname "$0")/../sa-token-core/src"

modules=(
  session repository service guard permission token event cleanup
  dao.rs keys.rs codec.rs crypto.rs redact.rs token_io.rs error.rs
  config/groups.rs config/flat.rs
)
for module in "${modules[@]}"; do
  [[ -e "$module" ]] || { echo "missing module: $module (update $0)" >&2; exit 1; }
done

if found="$(grep -rnE '\b(StpUtil|SaTokenManager|SaLogic|SaTokenConfigBuilder)\b' "${modules[@]}" \
  | grep -vE '^[^:]+:[0-9]+:[[:space:]]*(//|#\[error)')"; then
  echo "lower layers must not use the facade:" >&2
  echo "$found" >&2
  exit 1
fi
echo "layers ok"
