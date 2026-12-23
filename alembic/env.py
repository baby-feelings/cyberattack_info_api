from logging.config import fileConfig

from sqlalchemy import engine_from_config, pool

from alembic import context
from app.auth import models as _auth_models  # noqa: F401
from app.codescan import models as _codescan_models  # noqa: F401
from app.core.config import settings
from app.core.database import Base
from app.crawler_logs import models as _crawler_logs_models  # noqa: F401
from app.depscan import models as _depscan_models  # noqa: F401
from app.depsops import models as _depsops_models  # noqa: F401
from app.kev import models as _kev_models  # noqa: F401
from app.mcp_server import models as _mcp_models  # noqa: F401
from app.osv import models as _osv_models  # noqa: F401
from app.posture.access_probe import models as _access_probe_models  # noqa: F401

# 全ドメインの models モジュールを import し、Base.metadata に登録させる
# （autogenerate がテーブル定義を検出できるようにするため）
from app.posture.audit import models as _audit_models  # noqa: F401
from app.posture.commit_watch import models as _commit_watch_models  # noqa: F401
from app.posture.external_monitor import models as _external_monitor_models  # noqa: F401
from app.posture.finding_exceptions import models as _finding_exceptions_models  # noqa: F401
from app.posture.github_alerts import models as _github_alerts_models  # noqa: F401
from app.posture.image_watch import models as _image_watch_models  # noqa: F401
from app.posture.repo_audit import models as _repo_audit_models  # noqa: F401
from app.runtimes import models as _runtimes_models  # noqa: F401

# this is the Alembic Config object, which provides
# access to the values within the .ini file in use.
config = context.config

# alembic.ini の固定値ではなく、アプリと同じ設定（環境変数 DATABASE_URL）を使う
config.set_main_option("sqlalchemy.url", settings.DATABASE_URL)

# Interpret the config file for Python logging.
# This line sets up loggers basically.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata

# other values from the config, defined by the needs of env.py,
# can be acquired:
# my_important_option = config.get_main_option("my_important_option")
# ... etc.


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode.

    This configures the context with just a URL
    and not an Engine, though an Engine is acceptable
    here as well.  By skipping the Engine creation
    we don't even need a DBAPI to be available.

    Calls to context.execute() here emit the given string to the
    script output.

    """
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode.

    In this scenario we need to create an Engine
    and associate a connection with the context.

    """
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection, target_metadata=target_metadata
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
