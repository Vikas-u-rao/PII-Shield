"""
Pytest Global Test Configuration & Fixtures
Sets up isolated test SQLite database for test runs.
"""

import os
import sys

# Ensure backend directory is in python path
backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

# Use SQLite test database during automated test execution
test_db_file = os.path.join(backend_dir, "test_piishield.db")
os.environ["DATABASE_URL"] = f"sqlite:///{test_db_file}"

import pytest
from app.db.database import engine, Base
import app.db.models  # ensure all models are registered with Base metadata


@pytest.fixture(scope="session", autouse=True)
def setup_test_database():
    """Initializes tables in the test SQLite database before tests run."""
    Base.metadata.create_all(bind=engine)
    yield
    # Clean up test database file after session finishes
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    if os.path.exists(test_db_file):
        try:
            os.remove(test_db_file)
        except OSError:
            pass
