"""pg_dump でダンプを取り、pg_restore で読めることを確かめる。"""
import os
import subprocess  # noqa: S404  # 固定のコマンド（pg_dump・pg_restore）を、引数の配列で呼ぶだけ
from pathlib import Path

from sqlalchemy.engine import URL, make_url

from app.jobs.db_backup import BackupError

# 失敗の文面に載せる、コマンドの出力の長さの上限
_MAX_STDERR_LEN = 300
# 接続 URL のクエリと、libpq の環境変数の対応
_QUERY_ENV = {"sslmode": "PGSSLMODE", "channel_binding": "PGCHANNELBINDING"}


def _connection_env(url: URL) -> dict[str, str]:
    """接続情報を、環境変数にする（引数に出すと、プロセス一覧から読めるため）。

    アプリのほかの秘密を渡さないよう、`PATH` と接続の項目だけを作る。
    """
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PGHOST": url.host or "",
        "PGPORT": str(url.port or 5432),
        "PGUSER": url.username or "",
        "PGPASSWORD": str(url.password or ""),
        "PGDATABASE": url.database or "",
    }
    for key, variable in _QUERY_ENV.items():
        value = url.query.get(key)
        if isinstance(value, str):
            env[variable] = value
    return env


def _mask(text: str, env: dict[str, str]) -> str:
    """接続先・ユーザー名・パスワードを伏せる。長い値から順に置き換える。"""
    secrets = sorted(
        (env[k] for k in ("PGHOST", "PGUSER", "PGPASSWORD") if env[k]), key=len, reverse=True
    )
    for secret in secrets:
        text = text.replace(secret, "***")
    return text.strip()[:_MAX_STDERR_LEN]


def _run(args: list[str], env: dict[str, str], timeout_seconds: int) -> None:
    command = args[0]
    try:
        result = subprocess.run(  # noqa: S603  # 引数は固定の語と、自分で作った一時ファイルのパスだけ
            args, env=env, capture_output=True, text=True, timeout=timeout_seconds, check=False,
        )
    except subprocess.TimeoutExpired:
        raise BackupError(f"{command} が {timeout_seconds} 秒以内に終わりませんでした") from None
    except OSError as exc:
        raise BackupError(f"{command} を実行できません: {type(exc).__name__}") from None
    if result.returncode != 0:
        detail = _mask(result.stderr, env)
        raise BackupError(f"{command} が失敗しました（終了コード {result.returncode}）: {detail}")


def dump_database(database_url: str, destination: Path, *, timeout_seconds: int = 300) -> None:
    """DB を custom 形式で `destination` に書き出し、一覧が読めることを確かめる。"""
    url = make_url(database_url)
    if not url.drivername.startswith("postgresql"):
        raise BackupError("バックアップの対象は PostgreSQL だけです")
    # プール経由（Neon の -pooler）では、pg_dump が変えた接続の設定が、アプリの接続に残りうる
    if "-pooler" in (url.host or ""):
        raise BackupError("DATABASE_URL が pooler 経由です。バックアップは直接接続で行ってください")
    env = _connection_env(url)
    _run(
        ["pg_dump", "-Fc", "--no-owner", "--no-privileges", "--file", str(destination)],
        env, timeout_seconds,
    )
    # 壊れたファイルを送らない
    _run(["pg_restore", "--list", str(destination)], env, timeout_seconds)
