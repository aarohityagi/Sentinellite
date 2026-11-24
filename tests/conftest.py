import pytest

import database as dbm


@pytest.fixture
def db(tmp_path):
    """A fresh temporary database per test (the real database is never touched)."""
    return dbm.Database(tmp_path / "test.db")
