"""手動で1回実行する（`python -m app.jobs.db_backup`。デプロイ後の確認用）。"""
from app.jobs.db_backup.job import run_db_backup

if __name__ == "__main__":
    run_db_backup(force=True)
