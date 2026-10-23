"""
Authentication API Routes
Handles user registration, login, and profile management.
"""
import logging

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from ..auth import (
    Token,
    UserCreate,
    UserLogin,
    UserResponse,
    authenticate_user,
    build_token_response,
    create_user,
    get_current_user_required,
    login_throttle,
)
from ..core.database import get_db
from ..core.config import settings
from ..core.security import decode_access_token, hash_password, validate_password_policy, verify_password
from ..auth.auth import PasswordChange, PasswordReset, oauth2_scheme
from ..auth.models import AuthSession
from ..models.models import User

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])
logger = logging.getLogger(__name__)


@router.get("/config")
async def auth_config():
    """Public authentication capabilities; does not expose deployment secrets."""
    return {"registration_enabled": settings.REGISTRATION_ENABLED}


@router.post("/register", response_model=Token, status_code=status.HTTP_201_CREATED)
async def register(user_data: UserCreate, db: Session = Depends(get_db)):
    """
    Register a new user account.

    Passwords must be at least 8 characters and contain letters and digits.
    Returns an access token upon successful registration.
    """
    if not settings.REGISTRATION_ENABLED:
        logger.info("Authentication audit", extra={"auth_event": "registration_disabled"})
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Public registration is disabled")
    user = create_user(db, user_data)
    response = build_token_response(user, db)
    logger.info("Authentication audit", extra={"auth_event": "registration_success", "user_id": user.id})
    return response


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def provision_user(
    user_data: UserCreate,
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """Allow administrators to provision ordinary users, including when registration is disabled."""
    if not current_user.is_admin:
        logger.info("Authentication audit", extra={"auth_event": "provision_denied", "actor_id": current_user.id})
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator access required")
    user = create_user(db, user_data)
    logger.info("Authentication audit", extra={
        "auth_event": "provision_success", "actor_id": current_user.id, "user_id": user.id,
    })
    return UserResponse.model_validate(user)


def _login(request: Request, email: str, password: str, db: Session) -> Token:
    client_ip = request.client.host if request.client else "unknown"
    throttle_key = f"{client_ip}:{email.lower()}"
    if not login_throttle.reserve(throttle_key, db):
        logger.info("Authentication audit", extra={"auth_event": "login_throttled", "client_ip": client_ip})
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Try again later.",
        )

    user = authenticate_user(db, email, password)
    if not user:
        logger.info("Authentication audit", extra={"auth_event": "login_failed", "client_ip": client_ip})
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    login_throttle.reset(throttle_key, db)
    response = build_token_response(user, db)
    logger.info("Authentication audit", extra={"auth_event": "login_success", "client_ip": client_ip, "user_id": user.id})
    return response


@router.post("/login", response_model=Token)
async def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    """Login with email (as `username`) and password using an OAuth2 form."""
    return _login(request, form_data.username, form_data.password, db)


@router.post("/login/json", response_model=Token)
async def login_json(request: Request, credentials: UserLogin, db: Session = Depends(get_db)):
    """Login with a JSON body (alternative to form-based login)."""
    return _login(request, credentials.email, credentials.password, db)


@router.get("/me", response_model=UserResponse)
async def get_profile(current_user: User = Depends(get_current_user_required)):
    """Get the current user's profile. Requires authentication."""
    return UserResponse.model_validate(current_user)


@router.post("/password", response_model=Token)
async def change_password(
    credentials: PasswordChange,
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """Change your password, revoke all existing sessions, and issue a replacement token."""
    if not verify_password(credentials.old_password, current_user.hashed_password):
        logger.info("Authentication audit", extra={"auth_event": "password_change_denied", "user_id": current_user.id})
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect")
    error = validate_password_policy(credentials.new_password)
    if error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=error)
    updated = db.query(User).filter(
        User.id == current_user.id,
        User.is_active.is_(True),
        User.hashed_password == current_user.hashed_password,
    ).update({User.hashed_password: hash_password(credentials.new_password)}, synchronize_session=False)
    if updated != 1:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Account changed; sign in again")
    db.query(AuthSession).filter(AuthSession.user_id == current_user.id).delete(synchronize_session=False)
    db.refresh(current_user)
    response = build_token_response(current_user, db)
    logger.info("Authentication audit", extra={"auth_event": "password_change_success", "user_id": current_user.id})
    return response


def _regular_user_for_admin(db: Session, actor: User, user_id: int) -> User:
    if not actor.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator access required")
    if actor.id == user_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot administer your own account")
    user = db.get(User, user_id, populate_existing=True)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    # Admin accounts are deliberately outside these lifecycle endpoints, so the
    # last administrator can never be disabled or reset through this API.
    if user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only regular user accounts can be modified")
    return user


@router.post("/users/{user_id}/deactivate", response_model=UserResponse)
async def deactivate_user(
    user_id: int,
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """Administrators may deactivate regular users and revoke all their sessions."""
    user = _regular_user_for_admin(db, current_user, user_id)
    updated = db.query(User).filter(User.id == user_id, User.is_admin.is_(False)).update(
        {User.is_active: False}, synchronize_session=False,
    )
    if updated != 1:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Account changed; try again")
    db.query(AuthSession).filter(AuthSession.user_id == user_id).delete(synchronize_session=False)
    db.commit()
    db.refresh(user)
    logger.info("Authentication audit", extra={
        "auth_event": "deactivation_success", "actor_id": current_user.id, "user_id": user_id,
    })
    return UserResponse.model_validate(user)


@router.post("/users/{user_id}/password", response_model=UserResponse)
async def reset_user_password(
    user_id: int,
    credentials: PasswordReset,
    current_user: User = Depends(get_current_user_required),
    db: Session = Depends(get_db),
):
    """Administrators may reset regular users' passwords; all their sessions are revoked."""
    user = _regular_user_for_admin(db, current_user, user_id)
    error = validate_password_policy(credentials.new_password)
    if error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=error)
    updated = db.query(User).filter(User.id == user_id, User.is_admin.is_(False)).update(
        {User.hashed_password: hash_password(credentials.new_password)}, synchronize_session=False,
    )
    if updated != 1:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Account changed; try again")
    db.query(AuthSession).filter(AuthSession.user_id == user_id).delete(synchronize_session=False)
    db.commit()
    db.refresh(user)
    logger.info("Authentication audit", extra={
        "auth_event": "password_reset_success", "actor_id": current_user.id, "user_id": user_id,
    })
    return UserResponse.model_validate(user)


@router.post("/logout")
async def logout(
    current_user: User = Depends(get_current_user_required),
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
):
    """Revoke only the current token, across all API workers."""
    payload = decode_access_token(token)
    if not payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Could not validate credentials")
    db.query(AuthSession).filter(AuthSession.jti == payload["jti"]).delete(synchronize_session=False)
    db.commit()
    logger.info("Authentication audit", extra={"auth_event": "logout_success", "user_id": current_user.id})
    return {"message": "Successfully logged out", "email": current_user.email}
