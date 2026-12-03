import os

import psycopg
import pytest
from psycopg.rows import dict_row

from threatlens.migrate import apply_migrations

TEST_DSN = os.environ.get("TEST_DATABASE_URL", "postgresql://kali@127.0.0.1:5433/threatlens_test")


@pytest.fixture(scope="session")
def dsn() -> str:
    try:
        with psycopg.connect(TEST_DSN, connect_timeout=3):
            pass
    except psycopg.OperationalError as e:  # pragma: no cover
        pytest.skip(f"test database not reachable at {TEST_DSN}: {e}")
    # fresh schema for every test session
    with psycopg.connect(TEST_DSN, autocommit=True) as conn:
        conn.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
    apply_migrations(TEST_DSN)
    return TEST_DSN


@pytest.fixture
def conn(dsn):
    with psycopg.connect(dsn, row_factory=dict_row) as c:
        c.execute("TRUNCATE explanations, items, source_state, runs, retired_items, retention_log, ai_calls")
        c.commit()
        yield c
