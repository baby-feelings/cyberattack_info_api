# OCI Ampere A1（aarch64）を含む多アーキテクチャに対応する軽量イメージ
# （別の自作アプリと同じベースイメージパターン）
FROM python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

WORKDIR /app

# psycopg2-binary 等のビルドに備えて最小限のビルドツールを用意。curl は gitleaks
# バイナリのダウンロードに使う
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# pg_dump・pg_restore（DB の毎日のバックアップ、Issue #787）。本番の DB（Neon）は PostgreSQL 18 で、
# pg_dump はサーバー以上の版が要る。Debian の標準には無いため、PostgreSQL の公式の apt リポジトリ
# （PGDG。署名鍵を signed-by で指定）から入れる。サーバーのメジャー版が上がるときは、ここも上げる
ARG PG_CLIENT_MAJOR=18
RUN install -d /usr/share/postgresql-common/pgdg \
    && curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc \
       -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc \
    && . /etc/os-release \
    && echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt ${VERSION_CODENAME}-pgdg main" \
       > /etc/apt/sources.list.d/pgdg.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends "postgresql-client-${PG_CLIENT_MAJOR}" \
    && rm -rf /var/lib/apt/lists/* \
    && pg_dump --version

# gitleaks（CODESCAN のシークレット検知、Issue #219）: Go 製バイナリのため pip では
# 導入できず、GitHub Releases から本番環境（OCI Ampere A1 = Linux ARM64）向けの
# プリビルドバイナリを取得して配置する。latest タグは使わずバージョンを固定する
# （https://github.com/gitleaks/gitleaks/releases）。バージョンを上げる場合は
# https://api.github.com/repos/gitleaks/gitleaks/releases/latest で最新版を確認し、
# このARGを更新すること
ARG GITLEAKS_VERSION=8.30.1
RUN curl -fsSL \
    "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz" \
    -o /tmp/gitleaks.tar.gz \
    && tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && chmod +x /usr/local/bin/gitleaks \
    && rm /tmp/gitleaks.tar.gz

# 依存パッケージのインストール（レイヤーキャッシュを効かせるため先にコピー）
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt

# semgrep（CODESCAN の Semgrep 静的解析）: subprocess で呼ぶ外部 CLI のため、アプリの
# 依存とは別の専用 venv に隔離して導入し、PATH 上（/usr/local/bin）へ symlink する。
# semgrep は pyjwt~=2.13.0 を厳密にピン留めしており、同じ環境だとアプリの PyJWT を
# 修正済みの 2.15 以降に上げられないため。semgrep が使う PyJWT は脆弱性修正済みの版へ
# 上書きする（pip は依存の不整合を警告するが、semgrep CLI の動作には影響しない。
# semgrep 1.178.0 + PyJWT 2.15.1 で動作確認済み）
COPY semgrep-cli.txt .
RUN python -m venv /opt/semgrep-venv     && /opt/semgrep-venv/bin/pip install --no-cache-dir -r semgrep-cli.txt     && /opt/semgrep-venv/bin/pip install --no-cache-dir "PyJWT>=2.15.1"     && ln -s /opt/semgrep-venv/bin/semgrep /usr/local/bin/semgrep     && semgrep --version

# zizmor（CODESCAN の GitHub Actions ワークフロー診断、Issue #397）: semgrep と同じく subprocess で
# 呼ぶ外部 CLI のため、アプリの依存とは別の専用 venv に導入して PATH 上へ symlink する。
# 依存パッケージが無い単体バイナリの wheel（aarch64 の manylinux 版あり）。ネットワークには
# 接続せず（--offline）、GitHub のトークンも渡さない
COPY zizmor-cli.txt .
RUN python -m venv /opt/zizmor-venv \
    && /opt/zizmor-venv/bin/pip install --no-cache-dir -r zizmor-cli.txt \
    && ln -s /opt/zizmor-venv/bin/zizmor /usr/local/bin/zizmor \
    && zizmor --version

# アプリケーション本体
COPY app/ ./app/

# Alembicマイグレーション定義（起動時に app.core.migrate で適用する）
COPY alembic.ini .
COPY alembic/ ./alembic/

ENV ENVIRONMENT=production
ENV PYTHONUNBUFFERED=1

# 一般ユーザーで動かす（侵入されたときの被害を小さくする。CODESCAN の iac:dockerfile-root-user）。
# ホーム（/home/app）は、semgrep のキャッシュ・設定の書き込み先として必要。/app は、実行時の
# 書き込み（.pyc 等）のため、このユーザーの所有にする。8000 番は 1024 より大きく、特権は要らない
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin app \
    && chown -R app:app /app
USER app

EXPOSE 8000

# Render の Start Command と同じ順序（migrate → uvicorn）
CMD ["sh", "-c", "python -m app.core.migrate && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
