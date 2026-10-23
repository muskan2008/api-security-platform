"""
JWT-based Authentication System
User registration, login and token validation backed by the database.
"""
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy import insert, inspect, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..core.config import settings
from ..core.database import SessionLocal, get_db
from ..core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    validate_password_policy,
    verify_password,
)
from ..models.models import User
from .models import AuthSession, LoginAttempt

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)

_DUMMY_HASH = hash_password("timing-equaliser-0")


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    full_name: str = Field(min_length=1, max_length=255)
    organization: Optional[str] = Field(default=None, max_length=255)


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class PasswordChange(BaseModel):
    old_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


class PasswordReset(BaseModel):
    new_password: str = Field(min_length=1, max_length=128)


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    full_name: Optional[str] = None
    organization: Optional[str] = None
    is_active: bool
    is_admin: bool = False
    created_at: datetime


class Token(BaseModel):
    access_token: str
    token_type: str
    expires_in: int
    user: UserResponse


def build_token_response(user: User, db: Session) -> Token:
    # Serialize issuance with password changes/deactivation. An authentication
    # performed before either change must not create a session afterwards.
    locked = db.query(User).filter(
        User.id == user.id, User.is_active.is_(True), User.hashed_password == user.hashed_password,
    ).update({User.is_active: User.is_active}, synchronize_session=False)
    if locked != 1:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Credentials changed; sign in again")
    token = create_access_token(user.email, user.id)
    payload = decode_access_token(token)
    if not payload or not payload.get("jti"):
        raise RuntimeError("Issued token is missing required session claims")
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    expired_sessions = select(AuthSession.jti).where(AuthSession.expires_at <= now).limit(100)
    db.query(AuthSession).filter(AuthSession.jti.in_(expired_sessions)).delete(synchronize_session=False)
    db.add(AuthSession(
        jti=payload["jti"],
        user_id=user.id,
        expires_at=datetime.fromtimestamp(payload["exp"], timezone.utc).replace(tzinfo=None),
    ))
    db.commit()
    return Token(
        access_token=token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=UserResponse.model_validate(user),
    )


def get_user_by_email(db: Session, email: str) -> Optional[User]:
    return db.query(User).filter(User.email == email.lower()).first()


def create_user(db: Session, user_data: UserCreate, is_admin: bool = False) -> User:
    error = validate_password_policy(user_data.password)
    if error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=error)
    if get_user_by_email(db, user_data.email):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email already registered")

    user = User(
        email=user_data.email.lower(),
        hashed_password=hash_password(user_data.password),
        full_name=user_data.full_name,
        organization=user_data.organization,
        is_active=True,
        is_admin=is_admin,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email already registered")
    db.refresh(user)
    return user


def authenticate_user(db: Session, email: str, password: str) -> Optional[User]:
    user = get_user_by_email(db, email)
    if not user or not user.is_active:
        # Equalise timing with a dummy verification to limit user enumeration.
        verify_password(password, _DUMMY_HASH)
        return None
    if not verify_password(password, user.hashed_password):
        return None
    return user


class LoginThrottle:
    """Database-shared fixed window with an atomic reservation before verification.

    Counting in-flight attempts prevents parallel requests from bypassing the limit.
    A successful login clears the bucket; failures retain the reserved attempt.
    """

    @staticmethod
    def _key(key: str) -> str:
        return hashlib.sha256(key.encode("utf-8")).hexdigest()

    def reserve(self, key: str, db: Session) -> bool:
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        cutoff = now - timedelta(seconds=settings.LOGIN_WINDOW_SECONDS)
        bucket_key = self._key(key)
        expired_keys = select(LoginAttempt.key).where(LoginAttempt.window_start <= cutoff).limit(100)
        db.query(LoginAttempt).filter(
            LoginAttempt.window_start <= cutoff,
            or_(LoginAttempt.key == bucket_key, LoginAttempt.key.in_(expired_keys)),
        ).delete(synchronize_session=False)
        # The savepoint makes first-request races safe without rolling back the
        # enclosing transaction on a duplicate primary key.
        try:
            with db.begin_nested():
                db.execute(insert(LoginAttempt).values(key=bucket_key, attempts=0, window_start=now))
        except IntegrityError:
            pass
        updated = db.query(LoginAttempt).filter(
            LoginAttempt.key == bucket_key,
            LoginAttempt.attempts < settings.LOGIN_MAX_ATTEMPTS,
        ).update({LoginAttempt.attempts: LoginAttempt.attempts + 1}, synchronize_session=False)
        db.commit()
        return updated == 1

    def is_blocked(self, key: str, db: Optional[Session] = None) -> bool:
        if db is None:
            with SessionLocal() as session:
                return self.is_blocked(key, session)
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=settings.LOGIN_WINDOW_SECONDS)
        row = db.get(LoginAttempt, self._key(key), populate_existing=True)
        return bool(row and row.window_start > cutoff and row.attempts >= settings.LOGIN_MAX_ATTEMPTS)

    def record_failure(self, key: str, db: Optional[Session] = None) -> None:
        if db is None:
            with SessionLocal() as session:
                self.reserve(key, session)
        else:
            self.reserve(key, db)

    def reset(self, key: Optional[str] = None, db: Optional[Session] = None) -> None:
        if db is None:
            with SessionLocal() as session:
                if inspect(session.get_bind()).has_table(LoginAttempt.__tablename__):
                    self.reset(key, session)
            return
        query = db.query(LoginAttempt)
        if key is not None:
            query = query.filter(LoginAttempt.key == self._key(key))
        query.delete(synchronize_session=False)
        db.commit()


login_throttle = LoginThrottle()

_credentials_exception = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Could not validate credentials",
    headers={"WWW-Authenticate": "Bearer"},
)


def _user_from_token(token: Optional[str], db: Session) -> Optional[User]:
    if not token:
        return None
    payload = decode_access_token(token)
    if not payload or not payload.get("jti"):
        return None
    session = db.get(AuthSession, payload["jti"], populate_existing=True)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    if session is None or session.expires_at <= now or session.user_id != payload.get("uid"):
        return None
    user = get_user_by_email(db, payload["sub"])
    if user is None or not user.is_active or user.id != payload.get("uid"):
        return None
    return user


async def get_current_user(
    token: Optional[str] = Depends(oauth2_scheme), db: Session = Depends(get_db)
) -> Optional[User]:
    """Current user if a valid token was supplied, otherwise None."""
    return _user_from_token(token, db)


async def get_current_user_required(
    token: Optional[str] = Depends(oauth2_scheme), db: Session = Depends(get_db)
) -> User:
    """Current user; raises 401 when the token is missing or invalid."""
    user = _user_from_token(token, db)
    if user is None:
        raise _credentials_exception
    return user


def seed_admin_user(db: Session) -> Optional[User]:
    """Create the bootstrap admin from SEED_ADMIN_EMAIL/SEED_ADMIN_PASSWORD, if configured."""
    if not settings.SEED_ADMIN_EMAIL or not settings.SEED_ADMIN_PASSWORD:
        return None
    existing = get_user_by_email(db, settings.SEED_ADMIN_EMAIL)
    if existing:
        if not existing.is_admin:
            existing.is_admin = True
            db.commit()
        return existing
    return create_user(
        db,
        UserCreate(
            email=settings.SEED_ADMIN_EMAIL,
            password=settings.SEED_ADMIN_PASSWORD,
            full_name="Administrator",
        ),
        is_admin=True,
    )
