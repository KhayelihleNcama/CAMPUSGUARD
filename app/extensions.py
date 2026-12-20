import psycopg
from flask import Flask, g, has_app_context
from psycopg import Connection
from psycopg.rows import dict_row
from typing import Any, cast


def get_db(app: Flask | None = None) -> Connection[Any]:
    if "db_conn" not in g or g.db_conn.closed:
        if app is not None:
            dsn = app.config["DATABASE_URL"]
        elif has_app_context():
            from flask import current_app

            dsn = current_app.config["DATABASE_URL"]
        else:
            from .config import Config

            dsn = Config.DATABASE_URL

        g.db_conn = psycopg.connect(dsn, row_factory=cast(Any, dict_row))
    return g.db_conn