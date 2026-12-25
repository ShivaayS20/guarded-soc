"""Prepares each agent: what it is told and which tools it gets."""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy.orm import Session, sessionmaker

from app.agents import investigator
from app.agents.investigator import InvestigatorOutput
from app.agents.loop import AgentResult, Limits, run_agent
from app.llm.provider import LLMClient
from app.mcp_gateway.gateway import Gateway
from app.models import Incident

INVESTIGATOR = "threat_investigator"


@dataclass(frozen=True)
class Run:
    """One stored run, and what its agents need to work."""

    id: UUID
    incident_id: UUID
    sessions: sessionmaker[Session]
    clients: dict[str, LLMClient]
    limits: Limits


def run_investigator(run: Run) -> AgentResult:
    with run.sessions() as session:
        title = session.get(Incident, run.incident_id).title
    return run_agent(
        run.clients[INVESTIGATOR],
        investigator.SYSTEM,
        investigator.task(title),
        Gateway(run.sessions).handles_for(INVESTIGATOR, run.id),
        InvestigatorOutput,
        run.limits,
    )
