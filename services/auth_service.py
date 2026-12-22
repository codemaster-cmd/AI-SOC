"""
Secure Analyst Authentication & JWT Service
-------------------------------------------
Implements:
- Bcrypt-based password hashing and verification (no plain-text passwords stored)
- JWT access token generation and validation with configurable secrets via environment variables
- Role-Based Access Control (RBAC): ADMIN, ANALYST
- User registration and authentication
- FastAPI dependencies for securing analyst APIs
- MongoDB persistence with graceful in-memory fallback for offline/sandbox environments
"""

import os
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Dict, Any, Optional, List
import bcrypt
import jwt
from dotenv import load_dotenv
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field

from backend.database.connection import db_manager
from src.common.logger import get_logger

load_dotenv()
logger = get_logger("AuthService")

# Allow lower bcrypt work factor in test environments for speed (set BCRYPT_ROUNDS=4 in test env)
BCRYPT_ROUNDS = int(os.getenv("BCRYPT_ROUNDS", "12"))

# Track whether default users have already been seeded in-memory (avoid repeat work)
_default_users_seeded: bool = False

# Configuration from Environment Variables
JWT_SECRET_KEY = os.getenv(
    "JWT_SECRET_KEY",
    "ai_soc_jwt_secret_key_prod_grade_2026_super_secure_random_key_value"
)
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
JWT_ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "1440"))

class UserRole(str, Enum):
    ADMIN = "ADMIN"
    ANALYST = "ANALYST"

class TokenPayload(BaseModel):
    sub: str  # username
    analyst_id: str
    name: str
    role: str
    permissions: List[str] = Field(default_factory=list)
    exp: Optional[int] = None

class UserRegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50, examples=["analyst_jane"])
    password: str = Field(..., min_length=6, examples=["securePass123!"])
    name: Optional[str] = Field(default=None, examples=["Jane Doe"])
    role: Optional[str] = Field(default="ANALYST", examples=["ANALYST"], description="ADMIN or ANALYST")

class UserLoginRequest(BaseModel):
    username: str = Field(..., examples=["soc_analyst"])
    password: str = Field(..., examples=["password123"])

class AuthResponse(BaseModel):
    access_token: str
    token: str  # Backward-compatible alias for frontend
    token_type: str = "bearer"
    analyst_id: str
    username: str
    name: str
    role: str
    permissions: List[str]

# In-memory user store for demo/offline fallback
_in_memory_users: Dict[str, Dict[str, Any]] = {}

def hash_password(password: str) -> str:
    """Hashes a plaintext password using bcrypt with random salt.
    Uses BCRYPT_ROUNDS env var (default 12 for production, 4 for tests).
    """
    salt = bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifies a plaintext password against a stored bcrypt hash."""
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception as e:
        logger.warning(f"Password verification encountered error: {e}")
        return False

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Generates a signed JWT access token containing user claims and expiration."""
    to_encode = data.copy()
    now_utc = datetime.now(timezone.utc)
    expire = now_utc + (expires_delta or timedelta(minutes=JWT_ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": int(expire.timestamp()), "iat": int(now_utc.timestamp())})
    return jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)

def decode_access_token(token: str) -> dict:
    """Decodes and validates a signed JWT token."""
    return jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])

def get_role_permissions(role: str) -> List[str]:
    """Returns standard SOC permissions mapped to user role."""
    normalized = role.upper()
    if normalized == UserRole.ADMIN.value:
        return ["READ", "APPROVE", "REJECT", "MODIFY", "SIMULATE", "ADMIN", "USER_MANAGEMENT"]
    return ["READ", "APPROVE", "REJECT", "MODIFY", "SIMULATE"]

class AuthService:
    """Service handling user registration, authentication, and role authorization."""

    @classmethod
    def seed_default_users(cls):
        """Seeds default demonstration accounts if not present.
        Only runs once per process to avoid repeated bcrypt work.
        """
        global _default_users_seeded
        if _default_users_seeded:
            return

        default_accounts = [
            {
                "username": "soc_analyst",
                "password": "password123",
                "name": "Alex Vance",
                "role": UserRole.ANALYST.value,
                "analyst_id": "soc_analyst_1"
            },
            {
                "username": "soc_lead",
                "password": "password123",
                "name": "Elena Rostova",
                "role": UserRole.ADMIN.value,
                "analyst_id": "soc_lead_1"
            },
            {
                "username": "admin",
                "password": "password123",
                "name": "Admin Supervisor",
                "role": UserRole.ADMIN.value,
                "analyst_id": "admin_1"
            },
            {
                "username": "analyst",
                "password": "password123",
                "name": "Tier-2 Analyst",
                "role": UserRole.ANALYST.value,
                "analyst_id": "soc_analyst_2"
            }
        ]

        for acc in default_accounts:
            uname = acc["username"].lower()
            if uname not in _in_memory_users:
                _in_memory_users[uname] = {
                    "username": uname,
                    "hashed_password": hash_password(acc["password"]),
                    "name": acc["name"],
                    "role": acc["role"],
                    "analyst_id": acc["analyst_id"],
                    "created_at": datetime.now(timezone.utc).isoformat()
                }

        col = db_manager.get_collection(db_manager.COLLECTIONS.get("USERS", "users"))
        if col is not None:
            try:
                for acc in default_accounts:
                    uname = acc["username"].lower()
                    existing = col.find_one({"username": uname})
                    if not existing:
                        col.insert_one({
                            "username": uname,
                            "hashed_password": hash_password(acc["password"]),
                            "name": acc["name"],
                            "role": acc["role"],
                            "analyst_id": acc["analyst_id"],
                            "created_at": datetime.now(timezone.utc).isoformat()
                        })
            except Exception as e:
                logger.warning(f"Could not seed default users to MongoDB: {e}")

        # Mark seeded so this method is a no-op on subsequent calls
        _default_users_seeded = True

    @classmethod
    def get_user_by_username(cls, username: str) -> Optional[Dict[str, Any]]:
        """Looks up a user document by username from MongoDB or memory cache."""
        uname = username.strip().lower()
        col = db_manager.get_collection(db_manager.COLLECTIONS.get("USERS", "users"))
        if col is not None:
            try:
                user = col.find_one({"username": uname}, {"_id": 0})
                if user:
                    return user
            except Exception as e:
                logger.warning(f"MongoDB user lookup error: {e}")

        return _in_memory_users.get(uname)

    @classmethod
    def register_user(
        cls,
        username: str,
        password: str,
        name: Optional[str] = None,
        role: str = "ANALYST"
    ) -> Dict[str, Any]:
        """Registers a new user, hashes password with bcrypt, and stores in database."""
        uname = username.strip().lower()
        if not uname:
            raise ValueError("Username cannot be empty.")
        if len(password) < 6:
            raise ValueError("Password must be at least 6 characters.")

        # Validate role
        normalized_role = role.strip().upper()
        if normalized_role not in [UserRole.ADMIN.value, UserRole.ANALYST.value]:
            raise ValueError(f"Invalid role '{role}'. Allowed roles: ADMIN, ANALYST.")

        # Check existing
        if cls.get_user_by_username(uname) is not None:
            raise ValueError(f"Username '{username}' is already registered.")

        # Hash password (strictly no plaintext stored)
        hashed = hash_password(password)
        analyst_id = f"{uname}_id"
        display_name = (name or username).strip()

        user_doc = {
            "username": uname,
            "hashed_password": hashed,
            "name": display_name,
            "role": normalized_role,
            "analyst_id": analyst_id,
            "created_at": datetime.now(timezone.utc).isoformat()
        }

        # Store in memory
        _in_memory_users[uname] = user_doc

        # Store in MongoDB if available
        col = db_manager.get_collection(db_manager.COLLECTIONS.get("USERS", "users"))
        if col is not None:
            try:
                col.insert_one(user_doc.copy())
            except Exception as e:
                logger.warning(f"Could not persist user to MongoDB: {e}")

        logger.info(f"Successfully registered user '{uname}' with role '{normalized_role}'.")
        return user_doc

    @classmethod
    def authenticate_user(cls, username: str, password: str) -> Dict[str, Any]:
        """Authenticates user credentials against bcrypt hash and issues JWT."""
        uname = username.strip().lower()
        # Ensure default accounts are seeded (no-op if already done)
        cls.seed_default_users()
        user = cls.get_user_by_username(uname)

        if not user or not verify_password(password, user["hashed_password"]):
            raise ValueError("Invalid username or password.")

        role = user.get("role", UserRole.ANALYST.value)
        permissions = get_role_permissions(role)

        token_data = {
            "sub": user["username"],
            "analyst_id": user.get("analyst_id", user["username"]),
            "name": user.get("name", user["username"]),
            "role": role,
            "permissions": permissions
        }

        token = create_access_token(token_data)

        return {
            "access_token": token,
            "token": token,
            "token_type": "bearer",
            "analyst_id": user.get("analyst_id", user["username"]),
            "username": user["username"],
            "name": user.get("name", user["username"]),
            "role": role,
            "permissions": permissions
        }

# Initialize seed accounts immediately
AuthService.seed_default_users()

# ======================================================================
# FastAPI Security Dependencies
# ======================================================================

oauth2_scheme = HTTPBearer(auto_error=False)

async def get_current_user(credentials: Optional[HTTPAuthorizationCredentials] = Depends(oauth2_scheme)) -> dict:
    """Validates incoming Bearer JWT token and returns user identity."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Missing Bearer access token.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    token = credentials.credentials
    try:
        payload = decode_access_token(token)
        username: str = payload.get("sub")
        role: str = payload.get("role")
        if not username or not role:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token claims: missing subject or role.",
                headers={"WWW-Authenticate": "Bearer"}
            )
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"}
        )
    except jwt.InvalidTokenError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid authentication token: {str(e)}",
            headers={"WWW-Authenticate": "Bearer"}
        )

def require_role(allowed_roles: List[str]):
    """Returns a dependency verifying user role matches permitted list."""
    async def role_checker(current_user: dict = Depends(get_current_user)) -> dict:
        user_role = (current_user.get("role") or "").upper()
        if user_role not in [r.upper() for r in allowed_roles]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied: Insufficient permissions. Role '{user_role}' not authorized. Required: {allowed_roles}"
            )
        return current_user
    return role_checker

# Reusable role-check dependencies
require_analyst = require_role([UserRole.ANALYST.value, UserRole.ADMIN.value])
require_admin = require_role([UserRole.ADMIN.value])
