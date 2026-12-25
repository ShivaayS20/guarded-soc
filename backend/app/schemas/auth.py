import uuid
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr


class LoginRequest(BaseModel):
    username: Annotated[str, Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")]
    # The limit stops very long passwords from using up the server's time.
    password: Annotated[SecretStr, Field(min_length=1, max_length=128)]


class Token(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: Annotated[int, Field(description="Seconds")]


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    username: str
    role: Literal["analyst", "administrator"]
