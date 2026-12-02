"""Capacity settings: the worker count and the per-worker database pool.

Each uvicorn worker opens its own pool, so the database must accept
workers x (DB_POOL_SIZE + DB_MAX_OVERFLOW) connections. These are the knobs
that change with inventory size (docs/fa/ADMIN_GUIDE.md), and they are only
useful if the environment actually reaches the engine.
"""

from app.core.config import Settings


def test_the_pool_sizes_come_from_the_environment(monkeypatch):
    """A larger installation raises these in .env; the defaults must not win."""
    monkeypatch.setenv("DB_POOL_SIZE", "8")
    monkeypatch.setenv("DB_MAX_OVERFLOW", "2")
    settings = Settings()
    assert settings.DB_POOL_SIZE == 8
    assert settings.DB_MAX_OVERFLOW == 2


def test_the_engine_is_built_from_those_settings():
    """Reading the setting is not enough: app/core/database.py must build the
    engine from it, or every worker silently keeps the old size."""
    from app.core.config import settings
    from app.core.database import engine

    assert engine.pool.size() == settings.DB_POOL_SIZE
    assert engine.pool._max_overflow == settings.DB_MAX_OVERFLOW
