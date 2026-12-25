"""Password hashing and access tokens."""

import uuid
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.core.config import settings

ALGORITHM = "HS256"
_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    return _hasher.hash(password)


# Checked when a username does not exist, so that both cases take the same time.
_UNKNOWN_USER_HASH = hash_password(uuid.uuid4().hex)


def password_matches(password: str, password_hash: str | None) -> bool:
    """Check a password. Pass None as the hash when the user does not exist."""
    try:
        matches = _hasher.verify(password_hash or _UNKNOWN_USER_HASH, password)
    except (VerificationError, InvalidHashError, UnicodeEncodeError):
        # UnicodeEncodeError: JSON can hold characters that no real password contains.
        return False
    return matches and password_hash is not None


def create_token(user_id: uuid.UUID, now: datetime | None = None) -> str:
    """Sign a short-lived token. It names the user only; the role is read from the database."""
    now = now or datetime.now(UTC)
    claims = {
        "sub": str(user_id),
        "iat": now,
        "exp": now + timedelta(minutes=settings.token_minutes),
    }
    return jwt.encode(claims, settings.auth_secret.get_secret_value(), ALGORITHM)


def token_user_id(token: str) -> uuid.UUID | None:
    """Return the user a token was issued to, or None if it is altered, expired or malformed."""
    try:
        claims = jwt.decode(
            token,
            settings.auth_secret.get_secret_value(),
            # Fixed here. The token's own header must never choose the algorithm.
            algorithms=[ALGORITHM],
            options={"require": ["sub", "exp", "iat"]},
        )
        return uuid.UUID(claims["sub"])
    except (jwt.InvalidTokenError, ValueError):
        return None
