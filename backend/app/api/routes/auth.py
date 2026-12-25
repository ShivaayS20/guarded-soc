from fastapi import APIRouter, HTTPException
from sqlalchemy import select

from app.api.dependencies import UNAUTHENTICATED, CurrentUser, SessionDep
from app.core.config import settings
from app.core.security import create_token, password_matches
from app.models import AuditLog, PlatformUser
from app.schemas.auth import LoginRequest, Token, UserOut

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", responses={401: {"description": "Wrong username or password"}})
def login(request: LoginRequest, session: SessionDep) -> Token:
    """Exchange a username and password for a short-lived access token."""
    user = session.scalar(select(PlatformUser).where(PlatformUser.username == request.username))
    accepted = password_matches(
        request.password.get_secret_value(), user.password_hash if user else None
    )
    session.add(
        AuditLog(
            # People sometimes type a password as the username, so unknown names are not stored.
            actor=user.username if user else "unknown user",
            action="login",
            outcome="success" if accepted else "failure",
        )
    )
    session.commit()
    if not accepted:
        # The same answer for both causes, so that usernames cannot be guessed.
        raise HTTPException(401, "Wrong username or password", {"WWW-Authenticate": "Bearer"})
    return Token(access_token=create_token(user.id), expires_in=settings.token_minutes * 60)


@router.get("/me", responses=UNAUTHENTICATED)
def get_current_user(user: CurrentUser) -> UserOut:
    """Return the user the token belongs to."""
    return user
