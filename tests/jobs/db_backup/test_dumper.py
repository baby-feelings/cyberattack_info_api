"""pg_dump の呼び出し（接続情報の渡し方・失敗の扱い）のテスト（Issue #787）。"""
import subprocess
from unittest.mock import MagicMock

import pytest

from app.jobs.db_backup import BackupError, dumper

URL = (
    "postgresql://u%40x:p%40ss@ep-a.neon.tech:5432/db"
    "?sslmode=require&channel_binding=require"
)


@pytest.fixture
def run(monkeypatch):
    mock = MagicMock(return_value=subprocess.CompletedProcess([], 0, "", ""))
    monkeypatch.setattr(dumper.subprocess, "run", mock)
    return mock


def test_connection_is_passed_by_env_not_args(run, tmp_path):
    dumper.dump_database(URL, tmp_path / "a.dump")

    dump_call, check_call = run.call_args_list
    args, env = dump_call.args[0], dump_call.kwargs["env"]
    assert args[0] == "pg_dump" and {"-Fc", "--no-owner", "--no-privileges"} <= set(args)
    assert env["PGPASSWORD"] == "p@ss" and env["PGUSER"] == "u@x"
    assert env["PGHOST"] == "ep-a.neon.tech" and env["PGPORT"] == "5432"
    assert env["PGDATABASE"] == "db"
    assert env["PGSSLMODE"] == "require" and env["PGCHANNELBINDING"] == "require"
    assert "p@ss" not in " ".join(args)
    # アプリの秘密（API キーなど）を、子プロセスへ渡さない
    assert set(env) <= {"PATH", "PGHOST", "PGPORT", "PGUSER", "PGPASSWORD", "PGDATABASE",
                        "PGSSLMODE", "PGCHANNELBINDING"}
    assert check_call.args[0][:2] == ["pg_restore", "--list"]


def test_failure_message_masks_host_user_password(run, tmp_path):
    run.return_value = subprocess.CompletedProcess(
        [], 1, "", 'connection to "ep-a.neon.tech" failed for user "u@x" password p@ss')

    with pytest.raises(BackupError) as err:
        dumper.dump_database(URL, tmp_path / "a.dump")

    for secret in ("ep-a.neon.tech", "u@x", "p@ss"):
        assert secret not in str(err.value)
    assert "pg_dump" in str(err.value) and "failed" in str(err.value)


def test_timeout_becomes_backup_error(run, tmp_path):
    run.side_effect = subprocess.TimeoutExpired("pg_dump", 300)

    with pytest.raises(BackupError, match="300"):
        dumper.dump_database(URL, tmp_path / "a.dump")
    assert run.call_args.kwargs["timeout"] == 300


def test_missing_command_becomes_backup_error(run, tmp_path):
    run.side_effect = FileNotFoundError("pg_dump")

    with pytest.raises(BackupError, match="pg_dump"):
        dumper.dump_database(URL, tmp_path / "a.dump")


def test_unreadable_dump_becomes_backup_error(run, tmp_path):
    run.side_effect = [
        subprocess.CompletedProcess([], 0, "", ""),
        subprocess.CompletedProcess([], 1, "", "input file is too short"),
    ]

    with pytest.raises(BackupError, match="pg_restore"):
        dumper.dump_database(URL, tmp_path / "a.dump")


def test_non_postgresql_url_is_rejected(run, tmp_path):
    with pytest.raises(BackupError, match="PostgreSQL"):
        dumper.dump_database("sqlite:///x.db", tmp_path / "a.dump")
    run.assert_not_called()


def test_pooled_endpoint_is_rejected(run, tmp_path):
    """プール経由の接続で pg_dump を流すと、アプリと共有の接続の設定が変わりうる。"""
    with pytest.raises(BackupError, match="pooler") as err:
        dumper.dump_database(
            URL.replace("ep-a.neon.tech", "ep-a-pooler.neon.tech"), tmp_path / "a.dump")

    assert "neon.tech" not in str(err.value)
    run.assert_not_called()
