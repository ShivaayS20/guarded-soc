"""All models are imported here so that Alembic sees every table."""

from app.models.audit_logs import AuditLog
from app.models.base import Base
from app.models.entities import Entity
from app.models.entity_relationships import EntityRelationship
from app.models.evaluation_runs import EvaluationRun
from app.models.incidents import Incident, IncidentEvent
from app.models.platform_users import PlatformUser
from app.models.security_events import SecurityEvent

__all__ = [
    "AuditLog",
    "Base",
    "Entity",
    "EntityRelationship",
    "EvaluationRun",
    "Incident",
    "IncidentEvent",
    "PlatformUser",
    "SecurityEvent",
]
