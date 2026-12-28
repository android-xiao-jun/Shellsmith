#!/usr/bin/env bash
# 只重试托管 CI 构建中明确的临时依赖下载错误，测试本身不重跑。
set -euo pipefail
if [[ "${GITHUB_ACTIONS:-}" != true ]]; then
    exec "$@"
fi
log=$(mktemp)
trap 'rm -f "$log"' EXIT
for attempt in 1 2 3; do
    if "$@" 2>&1 | tee "$log"; then
        exit 0
    fi
    if [[ "$attempt" == 3 ]] || ! grep -Eiq '429 Too Many Requests|status code (429|502|503|504)|Read timed out|Connection timed out' "$log"; then
        exit 1
    fi
    echo "依赖下载遇到临时网络错误，$((attempt * 30)) 秒后重试构建"
    sleep "$((attempt * 30))"
done
