"""
Analyst Authentication & JWT Router
------------------------------------
Provides RESTful endpoints for:
- POST /api/v1/auth/register: User registration (ADMIN / ANALYST setup)
- POST /api/v1/auth/login: Login authentication & JWT access token issuance
- GET /api/v1/auth/me: Retrieve current authenticated analyst identity & role
"""

from typing import Dict, Any
from fastapi import APIRouter, HTTPException, Depends, status
from services.auth_service import (
    AuthService,
    UserRegisterRequest,
    UserLoginRequest,
    AuthResponse,
    get_current_user,
    create_access_token
)
from src.common.logger import get_logger

logger = get_logger("AuthAPI")

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication & Access Control"])

@router.post(
    "/register",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register New Analyst / Admin",
    description="Registers a new analyst or admin account with bcrypt password hashing and issues a JWT access token."
)
async def register(payload: UserRegisterRequest):
    try:
        user_doc = AuthService.register_user(
            username=payload.username,
            password=payload.password,
            name=payload.name,
            role=payload.role or "ANALYST"
        )
        # Authenticate and issue token immediately for seamless onboarding
        auth_data = AuthService.authenticate_user(payload.username, payload.password)
        return AuthResponse(**auth_data)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        logger.error(f"Unexpected error during user registration: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Registration failed due to an internal server error."
        )

@router.post(
    "/login",
    response_model=AuthResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyst Login Authentication",
    description="Authenticates credentials against stored bcrypt hash and returns a signed JWT access token."
)
async def login(payload: UserLoginRequest):
    try:
        auth_data = AuthService.authenticate_user(payload.username, payload.password)
        return AuthResponse(**auth_data)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e),
            headers={"WWW-Authenticate": "Bearer"}
        )
    except Exception as e:
        logger.error(f"Unexpected login error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Login processing encountered an internal error."
        )

@router.get(
    "/me",
    summary="Get Current Authenticated User",
    description="Validates Bearer JWT token and returns analyst identity and role."
)
async def get_me(current_user: dict = Depends(get_current_user)):
    return {
        "authenticated": True,
        "username": current_user.get("sub"),
        "analyst_id": current_user.get("analyst_id"),
        "name": current_user.get("name"),
        "role": current_user.get("role"),
        "permissions": current_user.get("permissions", [])
    }
