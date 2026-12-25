"""All models are imported here so that Alembic sees every table."""

from app.models.attack_techniques import AttackTechnique
from app.models.audit_logs import AuditLog
from app.models.base import Base
from app.models.entities import Entity
from app.models.entity_relationships import EntityRelationship
from app.models.evaluation_runs import EvaluationRun
from app.models.gateway import (
    AgentPermission,
    GatewayRequest,
    RegisteredAgent,
    RegisteredTool,
    SecurityPolicy,
)
from app.models.incidents import Incident, IncidentEvent
from app.models.investigations import AgentFinding, InvestigationRun
from app.models.platform_users import PlatformUser
from app.models.security_events import SecurityEvent
from app.models.technique_mappings import TechniqueMapping

__all__ = [
    "AgentFinding",
    "AgentPermission",
    "AttackTechnique",
    "AuditLog",
    "Base",
    "Entity",
    "EntityRelationship",
    "EvaluationRun",
    "GatewayRequest",
    "Incident",
    "IncidentEvent",
    "InvestigationRun",
    "PlatformUser",
    "RegisteredAgent",
    "RegisteredTool",
    "SecurityEvent",
    "SecurityPolicy",
    "TechniqueMapping",
]
