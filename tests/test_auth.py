"""
Secure Analyst Authentication & RBAC Test Suite
------------------------------------------------
Comprehensive tests covering:
1. Bcrypt password hashing & verification (zero plaintext storage)
2. JWT access token issuance, signing, and claim verification
3. User registration endpoint (ADMIN and ANALYST roles)
4. Duplicate username and invalid role validation
5. Login authentication with bcrypt verification
6. Protected API access control (/api/v1/auth/me)
7. Human-in-the-Loop governance protection (approve, reject, modify require auth)
8. Role-based permissions (ADMIN vs ANALYST)

NOTE: conftest.py sets BCRYPT_ROUNDS=4 and MONGODB_URI to an unused port
before any application imports, so tests run with fast bcrypt and in-memory fallback.
All API tests use the session-scoped 'client' fixture from conftest.py.
"""

import uuid
import pytest
from datetime import timedelta
import jwt

from services.auth_service import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
    AuthService,
    UserRole,
    JWT_SECRET_KEY,
    JWT_ALGORITHM
)
from backend.database.incident_service import IncidentService


# ======================================================================
# 1. Password Hashing & Verification Tests (no HTTP calls needed)
# ======================================================================
def test_password_hashing_security():
    """Confirms bcrypt password hashing is secure, non-reversible, and salted."""
    raw_password = "MySecurePassword2026!"
    hashed = hash_password(raw_password)

    # Must not equal plain text
    assert hashed != raw_password
    # Bcrypt format check
    assert hashed.startswith("$2b$") or hashed.startswith("$2a$")
    # Correct verification
    assert verify_password(raw_password, hashed) is True
    # Wrong password rejection
    assert verify_password("WrongPassword123", hashed) is False


def test_password_hash_uniqueness():
    """Confirms salting produces different hashes for identical passwords."""
    raw = "SamePassword"
    hash1 = hash_password(raw)
    hash2 = hash_password(raw)
    assert hash1 != hash2
    assert verify_password(raw, hash1) is True
    assert verify_password(raw, hash2) is True


# ======================================================================
# 2. JWT Access Token Tests (no HTTP calls needed)
# ======================================================================
def test_jwt_token_creation_and_decoding():
    """Verifies JWT token encoding, claims preservation, and decoding."""
    payload = {
        "sub": "test_analyst",
        "analyst_id": "test_analyst_1",
        "name": "Test Analyst",
        "role": UserRole.ANALYST.value,
        "permissions": ["READ", "APPROVE"]
    }
    token = create_access_token(payload)
    assert isinstance(token, str)

    decoded = decode_access_token(token)
    assert decoded["sub"] == "test_analyst"
    assert decoded["role"] == "ANALYST"
    assert decoded["analyst_id"] == "test_analyst_1"
    assert "exp" in decoded


def test_jwt_tampered_token_rejected():
    """Verifies that tampering with the token signature causes decoding failure."""
    token = create_access_token({"sub": "valid_user", "role": "ANALYST"})
    tampered = token[:-4] + "abcd"
    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(tampered)


def test_jwt_expired_token_rejected():
    """Verifies that expired JWT tokens raise ExpiredSignatureError."""
    token = create_access_token(
        {"sub": "expired_user", "role": "ANALYST"},
        expires_delta=timedelta(seconds=-10)
    )
    with pytest.raises(jwt.ExpiredSignatureError):
        decode_access_token(token)


# ======================================================================
# 3. User Registration API Tests (use 'client' fixture from conftest.py)
# ======================================================================
def test_register_analyst_success(client):
    """Tests registering a new ANALYST user."""
    unique_username = f"analyst_{uuid.uuid4().hex[:6]}"
    payload = {
        "username": unique_username,
        "password": "strongPassword123",
        "name": "Dana Scully",
        "role": "ANALYST"
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 201
    data = response.json()

    assert data["username"] == unique_username
    assert data["role"] == "ANALYST"
    assert data["name"] == "Dana Scully"
    assert "access_token" in data
    assert "token" in data
    assert "password" not in data  # Never expose password

    # Verify password in database is hashed (not stored as plain text)
    stored = AuthService.get_user_by_username(unique_username)
    assert stored is not None
    assert stored["hashed_password"] != "strongPassword123"
    assert verify_password("strongPassword123", stored["hashed_password"]) is True


def test_register_admin_success(client):
    """Tests registering a new ADMIN user."""
    unique_username = f"admin_{uuid.uuid4().hex[:6]}"
    payload = {
        "username": unique_username,
        "password": "adminPassword456!",
        "name": "Fox Mulder",
        "role": "ADMIN"
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 201
    data = response.json()

    assert data["username"] == unique_username
    assert data["role"] == "ADMIN"
    assert "ADMIN" in data["permissions"]


def test_register_duplicate_username_fails(client):
    """Registering an existing username must return 400 Bad Request."""
    uname = f"dup_{uuid.uuid4().hex[:6]}"
    client.post("/api/v1/auth/register", json={"username": uname, "password": "password123"})
    # Second attempt with same username
    res = client.post("/api/v1/auth/register", json={"username": uname, "password": "password123"})
    assert res.status_code == 400
    assert "already registered" in res.json()["detail"].lower()


def test_register_invalid_role_fails(client):
    """Registering with an unauthorized role (e.g. SUPERUSER) must return 400 Bad Request."""
    payload = {
        "username": f"bad_role_{uuid.uuid4().hex[:6]}",
        "password": "password123",
        "role": "SUPERUSER"
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 400
    assert "invalid role" in response.json()["detail"].lower()


# ======================================================================
# 4. User Login API Tests
# ======================================================================
def test_login_demo_analyst_success(client):
    """Verifies default demo analyst account login."""
    response = client.post("/api/v1/auth/login", json={
        "username": "soc_analyst",
        "password": "password123"
    })
    assert response.status_code == 200
    data = response.json()
    assert data["username"] == "soc_analyst"
    assert data["role"] == "ANALYST"
    assert "token" in data
    assert "access_token" in data

    # Validate returned JWT contains correct claims
    claims = decode_access_token(data["access_token"])
    assert claims["sub"] == "soc_analyst"
    assert claims["role"] == "ANALYST"


def test_login_demo_admin_success(client):
    """Verifies default demo admin account login."""
    response = client.post("/api/v1/auth/login", json={
        "username": "soc_lead",
        "password": "password123"
    })
    assert response.status_code == 200
    data = response.json()
    assert data["username"] == "soc_lead"
    assert data["role"] == "ADMIN"
    assert "ADMIN" in data["permissions"]


def test_login_invalid_password_fails(client):
    """Logging in with incorrect password returns 401 Unauthorized."""
    response = client.post("/api/v1/auth/login", json={
        "username": "soc_analyst",
        "password": "WRONG_PASSWORD"
    })
    assert response.status_code == 401
    assert "invalid" in response.json()["detail"].lower()


def test_login_nonexistent_user_fails(client):
    """Logging in with non-existent user returns 401 Unauthorized."""
    response = client.post("/api/v1/auth/login", json={
        "username": "ghost_user_9999",
        "password": "password123"
    })
    assert response.status_code == 401


# ======================================================================
# 5. Protected Endpoint Tests (/api/v1/auth/me)
# ======================================================================
def test_get_me_unauthenticated_denied(client):
    """Calling /api/v1/auth/me without token returns 401 Unauthorized."""
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401


def test_get_me_authenticated_success(client):
    """Calling /api/v1/auth/me with valid Bearer token returns current analyst info."""
    login_res = client.post("/api/v1/auth/login", json={
        "username": "soc_analyst",
        "password": "password123"
    })
    token = login_res.json()["access_token"]

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200
    data = response.json()
    assert data["authenticated"] is True
    assert data["username"] == "soc_analyst"
    assert data["role"] == "ANALYST"


# ======================================================================
# 6. Governance Protection Gate (approve/reject/modify require auth)
# ======================================================================
def test_unauthenticated_approve_denied(client):
    """Unauthenticated calls to /approve are strictly rejected with 401."""
    inc_id = f"INC-AUTH-TEST-{uuid.uuid4().hex[:6]}"
    IncidentService.insert_incident({
        "incident_id": inc_id,
        "prediction": "Malicious",
        "attack_type": "DoS",
        "severity": "CRITICAL",
        "approval_status": "PENDING_REVIEW"
    })
    # No token supplied
    res = client.post(f"/api/v1/incidents/{inc_id}/approve", json={"notes": "hack"})
    assert res.status_code == 401


def test_unauthenticated_reject_denied(client):
    """Unauthenticated calls to /reject are strictly rejected with 401."""
    inc_id = f"INC-AUTH-TEST-{uuid.uuid4().hex[:6]}"
    IncidentService.insert_incident({
        "incident_id": inc_id,
        "prediction": "Malicious",
        "attack_type": "DoS",
        "severity": "HIGH",
        "approval_status": "PENDING_REVIEW"
    })
    res = client.post(f"/api/v1/incidents/{inc_id}/reject", json={"reason": "hack"})
    assert res.status_code == 401


def test_unauthenticated_modify_denied(client):
    """Unauthenticated calls to /modify are strictly rejected with 401."""
    inc_id = f"INC-AUTH-TEST-{uuid.uuid4().hex[:6]}"
    IncidentService.insert_incident({
        "incident_id": inc_id,
        "prediction": "Malicious",
        "attack_type": "DoS",
        "severity": "HIGH",
        "approval_status": "PENDING_REVIEW"
    })
    res = client.post(f"/api/v1/incidents/{inc_id}/modify", json={"justification": "hack"})
    assert res.status_code == 401


def test_authenticated_analyst_can_approve(client):
    """An authenticated analyst can successfully approve an incident."""
    inc_id = f"INC-AUTH-OK-{uuid.uuid4().hex[:6]}"
    IncidentService.insert_incident({
        "incident_id": inc_id,
        "prediction": "Malicious",
        "attack_type": "DoS",
        "severity": "HIGH",
        "recommended_response": {
            "strategy_id": "STRAT-BLOCK-IP",
            "name": "Block IP",
            "simulated_command": "iptables -I INPUT -s 10.0.0.1 -j DROP"
        },
        "approval_status": "PENDING_REVIEW",
        "execution_status": "PENDING_APPROVAL",
        "is_executed": False
    })

    token = create_access_token({
        "sub": "soc_analyst",
        "role": "ANALYST",
        "analyst_id": "soc_analyst_1"
    })
    headers = {"Authorization": f"Bearer {token}"}

    res = client.post(
        f"/api/v1/incidents/{inc_id}/approve",
        json={"notes": "Approved by analyst"},
        headers=headers
    )
    assert res.status_code == 200
    assert res.json()["action"] == "APPROVED"
    assert res.json()["is_executed"] is True


def test_authenticated_admin_can_approve(client):
    """An authenticated admin can also approve a critical incident."""
    inc_id = f"INC-ADMIN-OK-{uuid.uuid4().hex[:6]}"
    IncidentService.insert_incident({
        "incident_id": inc_id,
        "prediction": "Malicious",
        "attack_type": "DoS",
        "severity": "CRITICAL",
        "recommended_response": {
            "strategy_id": "STRAT-BLOCK-IP",
            "name": "Block IP",
            "simulated_command": "iptables -I INPUT -s 10.0.0.2 -j DROP"
        },
        "approval_status": "PENDING_REVIEW",
        "execution_status": "PENDING_APPROVAL",
        "is_executed": False
    })

    token = create_access_token({
        "sub": "soc_lead",
        "role": "ADMIN",
        "analyst_id": "soc_lead_1"
    })
    headers = {"Authorization": f"Bearer {token}"}

    res = client.post(
        f"/api/v1/incidents/{inc_id}/approve",
        json={"notes": "Approved by admin"},
        headers=headers
    )
    assert res.status_code == 200
    assert res.json()["action"] == "APPROVED"
