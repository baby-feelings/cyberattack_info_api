#!/usr/bin/env bash
# 稼働中のコンテナが、docker-compose.yml の宣言どおりのイメージかを確かめる（Issue #793）。
# 設定ファイルの版を直しても、コンテナが作り直されなければ、古い版が動き続ける。
# docker-compose.yml と同じディレクトリで実行する。違いがあれば、終了コード 1。
set -euo pipefail

# 「サービス名 宣言したイメージ」の一覧（build だけのサービスは、イメージが空）。
# `docker compose config --images <サービス>` は依存先のイメージも返すため、JSON から読む
declared=$(docker compose config --format json | python3 -c '
import json, sys
for name, service in json.load(sys.stdin)["services"].items():
    print(name, service.get("image", ""))
' | tr -d '\r')

failed=0
while read -r service image; do
    container=$(docker compose ps -q "$service" < /dev/null)
    if [ -z "$container" ]; then
        echo "NG $service: 動いていません"
        failed=1
        continue
    fi
    running=$(docker inspect --format '{{.Config.Image}}' "$container" < /dev/null)
    if [ -n "$image" ] && [ "$running" != "$image" ]; then
        echo "NG $service: 宣言は $image、稼働中は $running"
        failed=1
    else
        echo "OK $service: $running"
    fi
done <<< "$declared"
exit "$failed"
