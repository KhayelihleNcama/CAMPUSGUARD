import os
from typing import Any, cast

import pytest
import psycopg
from psycopg.rows import dict_row


@pytest.fixture
def db_conn():
    dsn = os.environ.get("TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")
    if not dsn:
        pytest.skip("Set DATABASE_URL or TEST_DATABASE_URL to run integration tests")

    conn = psycopg.connect(dsn, row_factory=cast(Any, dict_row))
    try:
        # Keep test mutations isolated when possible; if a test uses its own
        # conn.transaction(), clean up synthetic rows in finally/teardown.
        yield conn
        conn.rollback()
    finally:
        conn.close()
