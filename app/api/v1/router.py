"""Version 1 of the API.

Every v1 route is registered here and nowhere else, so this file is the list of
what the API exposes. The "/api/v1" prefix itself is applied in main.py.

A future v2 gets its own file next to this one, re-registering the routers that
did not change and swapping in new ones for those that did.
"""

from fastapi import APIRouter

from app.features.auth.routes import router as auth_router
from app.features.health.routes import router as health_router
from app.features.users.routes import router as users_router

v1_router = APIRouter()
v1_router.include_router(health_router)
v1_router.include_router(auth_router)
v1_router.include_router(users_router)
