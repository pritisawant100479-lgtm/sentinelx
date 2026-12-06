import os
import tempfile

# Must be set before the app is imported so the test run uses an isolated database.
_tmp = tempfile.mkdtemp()
os.environ["SENTINELX_DATABASE_URL"] = f"sqlite:///{_tmp}/test.db"
os.environ.pop("SENTINELX_API_KEY", None)

import pytest  # noqa: E402


@pytest.fixture()
def client():
    from fastapi.testclient import TestClient
    from app.api.main import app
    with TestClient(app) as c:
        c.delete("/data", params={"confirm": "true"})
        yield c
