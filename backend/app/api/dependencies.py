"""Shared request dependencies: database session, current user, role check and safe inputs."""

from typing import Annotated

from fastapi import Depends, HTTPException, Query
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import AfterValidator
from sqlalchemy.orm import Session

from app.core.database import get_session
from app.core.security import token_user_id
from app.models import PlatformUser

SessionDep = Annotated[Session, Depends(get_session)]
bearer = HTTPBearer(auto_error=False, description="The access_token from POST /auth/login")


def current_user(
    session: SessionDep,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> PlatformUser:
    """Authentication: who is calling. The answer comes only from the verified token."""
    user_id = token_user_id(credentials.credentials) if credentials else None
    user = session.get(PlatformUser, user_id) if user_id else None
    if user is None:
        raise HTTPException(401, "Not authenticated", {"WWW-Authenticate": "Bearer"})
    return user


# For the API documentation of protected routes.
UNAUTHENTICATED = {401: {"description": "Token missing, changed or expired"}}

CurrentUser = Annotated[PlatformUser, Depends(current_user)]


def require_administrator(user: CurrentUser) -> PlatformUser:
    """Authorization: may this caller do it."""
    if user.role != "administrator":
        raise HTTPException(403, "Administrator role required")
    return user


def _no_null_character(value: str) -> str:
    if "\x00" in value:
        raise ValueError("must not contain a null character")
    return value


# PostgreSQL cannot compare text that has a null character, or use offsets over 64 bits.
FilterText = Annotated[str, AfterValidator(_no_null_character)]
Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0, le=1_000_000_000)]
