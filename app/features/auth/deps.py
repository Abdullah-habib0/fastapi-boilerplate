"""Reading the signed-in user off a request.

Any endpoint that needs a user adds this dependency:

    async def endpoint(user: User = Depends(get_current_user)):

The token arrives in the Authorization header, not the body:

    Authorization: Bearer eyJhbGci...
"""

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import Forbidden, Unauthorized
from app.core.security import decode_access_token
from app.db.session import get_db
from app.features.users.models import User
from app.features.users.repository import UserRepository

# auto_error=False so a missing header raises our own error shape rather than
# FastAPI's, keeping every failure in the one {"error": {...}} envelope.
bearer_scheme = HTTPBearer(auto_error=False, description="Bearer <access_token>")


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    if credentials is None:
        raise Unauthorized("Authentication is required.", code="MISSING_TOKEN")

    # Raises TOKEN_EXPIRED or INVALID_TOKEN, which the app treats differently:
    # expired means refresh, invalid means sign in again.
    user_id = decode_access_token(credentials.credentials)

    # Looked up every request rather than trusted from the token, so a deleted
    # or disabled account stops working immediately instead of when its
    # 15-minute token happens to expire.
    user = await UserRepository(db).get_by_id(user_id)
    if user is None:
        raise Unauthorized("Invalid token.", code="INVALID_TOKEN")

    if not user.is_active:
        raise Forbidden("This account has been disabled.", code="ACCOUNT_DISABLED")

    return user
