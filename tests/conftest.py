import time

import pytest
from fastapi.testclient import TestClient

from rondanet.server import create_app

TOKEN = "token-uji"


@pytest.fixture
def client(tmp_path):
    app = create_app(tmp_path, TOKEN, schedule=False)
    with TestClient(app, base_url="http://127.0.0.1:8899", headers={"X-RondaNet": "1"}) as c:
        c.get("/login", params={"token": TOKEN})
        yield c


@pytest.fixture
def allow(client):
    def add(value, **extra):
        res = client.post("/api/scopes", json={"value": value, "basis": "lab", "confirmed": True,
                                               **extra})
        assert res.status_code == 200, res.text
        return res.json()["id"]
    return add


@pytest.fixture
def wait(client):
    def until_done(job_id, limit=30):
        end = time.time() + limit
        while time.time() < end:
            job = client.get(f"/api/jobs/{job_id}").json()
            if job["status"] not in ("queued", "running"):
                return job
            time.sleep(0.05)
        raise AssertionError("tugas tidak selesai")
    return until_done
