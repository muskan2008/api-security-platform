"""Shared authentication state; registered when the authentication module loads."""
from sqlalchemy import Column, DateTime, ForeignKey, Integer, String

from ..core.database import Base


class AuthSession(Base):
    __tablename__ = "auth_sessions"

    jti = Column(String(64), primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)


class LoginAttempt(Base):
    __tablename__ = "login_attempts"

    key = Column(String(64), primary_key=True)
    attempts = Column(Integer, nullable=False, default=0)
    window_start = Column(DateTime, nullable=False, index=True)
