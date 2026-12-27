#!/usr/bin/env bash
# 稼働中のイメージの報告を、cron に登録する（何度実行しても 1 行）。サーバー上で実行する。
# 毎日 UTC 15:30（JST 0:30）: 夜の収集で DB が起きている時間帯にする
set -euo pipefail
SCHEDULE="${REPORT_CRON_SCHEDULE:-30 15 * * *}"
DIR=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$DIR/report_running_images.sh"

if [ ! -f "$DIR/running-report.env" ]; then
    echo "running-report.env が無いため、報告は登録しません"
    exit 0
fi
chmod 600 "$DIR/running-report.env"
{
    crontab -l 2>/dev/null | grep -vF "$SCRIPT" || true
    echo "$SCHEDULE bash $SCRIPT >> $DIR/running-report.log 2>&1"
} | crontab -
# 登録した日から結果が分かるように、1 回送る
bash "$SCRIPT"
