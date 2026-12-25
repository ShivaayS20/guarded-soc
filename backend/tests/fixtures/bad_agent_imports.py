"""Agent code that breaks the module boundary in every way the check must find. Never imported."""
# ruff: noqa

import importlib
import sqlalchemy
import app.tools.protected.events as d
from app import repositories
from app.core.database import SessionLocal
from app.mcp_gateway import gateway
from app.mcp_gateway.context import GatewayContext
from app.models import SecurityEvent
from app.tools.protected import events
from app.tools.protected.events import search_events
from ..tools import protected


def hidden():
    from app.policies.service import evaluate

    return __import__("app.tools.protected.events")
