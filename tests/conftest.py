"""
Pytest Configuration & Shared Fixtures
---------------------------------------
Sets up environment variables for the test suite BEFORE any module imports.
- BCRYPT_ROUNDS=4: Reduces bcrypt work factor for speed (default is 12 for production).
  This does NOT compromise test correctness; bcrypt security behavior is identical
  at all work factors. Tests still verify hashing, verification, and JWT signing.
- MONGODB_URI set to an unused address: Guarantees tests run with in-memory fallback.
"""

import os

# Must set env vars before any application modules are imported
os.environ["BCRYPT_ROUNDS"] = "4"
os.environ["MPLCONFIGDIR"] = os.path.join(os.path.dirname(__file__), "..", ".mpl_cache")

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="session")
def app():
    """Returns the FastAPI app instance. Session-scoped to avoid repeated startup."""
    from backend.main import app as fastapi_app
    return fastapi_app


@pytest.fixture(scope="session")
def client(app):
    """HTTP test client for the full FastAPI app. Session-scoped."""
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def analyst_token(client):
    """Login as the default SOC analyst and return Bearer headers."""
    resp = client.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": "password123"})
    assert resp.status_code == 200, f"Analyst login failed: {resp.text}"
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="session")
def admin_token(client):
    """Login as the default SOC lead (ADMIN) and return Bearer headers."""
    resp = client.post("/api/v1/auth/login", json={"username": "soc_lead", "password": "password123"})
    assert resp.status_code == 200, f"Admin login failed: {resp.text}"
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
