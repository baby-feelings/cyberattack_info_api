#!/usr/bin/env bash
# 稼働中のコンテナのイメージを、脆弱性情報 API に報告する（cron で 1 日 1 回）。
# compose ファイルと同じディレクトリに置く。送るのは、サービス名とイメージ名だけ。
# 送り先と鍵は、同じディレクトリの running-report.env（権限 600。git の管理外）に書く:
#   REPORT_URL=https://.../api/images/running
#   REPORT_TOKEN=...
set -euo pipefail
cd "$(dirname "$0")"
CONFIG="${REPORT_CONFIG:-running-report.env}"

# 設定ファイルは実行せず、必要な値だけを読む（改行コードが CRLF でも読めるようにする）
setting() { sed -n "s/^$1=//p" "$CONFIG" | tr -d '\r' | head -n 1; }
url=$(setting REPORT_URL)
token=$(setting REPORT_TOKEN)
if [ -z "$url" ] || [ -z "$token" ]; then
    echo "$CONFIG に REPORT_URL と REPORT_TOKEN がありません" >&2
    exit 1
fi

# 稼働中のコンテナごとに「サービス名 イメージ名」を並べる
running() {
    docker compose ps -q | while read -r container; do
        docker inspect --format \
            '{{index .Config.Labels "com.docker.compose.service"}} {{.Config.Image}}' \
            "$container" < /dev/null
    done
}

body=$(running | python3 -c '
import json, sys
pairs = (line.split() for line in sys.stdin if line.strip())
print(json.dumps({"services": [{"service": s, "image": i} for s, i in pairs]}))
')

# 鍵は、プロセス一覧に出ないように、標準入力の設定として curl に渡す
printf 'header = "Authorization: Bearer %s"\n' "$token" | curl --config - \
    --silent --show-error --fail --max-time 30 \
    --header 'Content-Type: application/json' --data-binary "$body" "$url"
echo "$(date -u +%FT%TZ) reported"
