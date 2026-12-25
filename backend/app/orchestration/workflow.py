"""Runs an investigation and stores what was found and used."""

from dataclasses import asdict
from uuid import UUID

from sqlalchemy.orm import Session, sessionmaker

from app.agents.loop import AgentResult, Limits
from app.core.config import settings
from app.llm.provider import LLMClient
from app.models import InvestigationRun
from app.orchestration.agents import INVESTIGATOR, Run, run_investigator
from app.repositories.investigations import add_findings, finish_run


def start_run(
    session: Session,
    incident_id: UUID,
    sessions: sessionmaker[Session],
    clients: dict[str, LLMClient],
) -> Run:
    """Store the start of an investigation. The caller commits."""
    limits = Limits(
        tool_calls=settings.agent_max_tool_calls,
        tokens=settings.agent_max_tokens,
        seconds=settings.agent_max_seconds,
    )
    stored = InvestigationRun(
        incident_id=incident_id,
        models={agent_id: client.model for agent_id, client in clients.items()},
        limits=asdict(limits),
    )
    session.add(stored)
    session.flush()
    return Run(stored.id, incident_id, sessions, clients, limits)


def investigate(run: Run) -> AgentResult:
    """Let the agent work on a run that was started. It never stays `running`."""
    try:
        result = run_investigator(run)
        with run.sessions() as session:
            add_findings(session, run.id, INVESTIGATOR, result)
            finish_run(session, run.id, result.status)
            session.commit()
        return result
    except Exception:
        with run.sessions() as session:
            finish_run(session, run.id, "failed")
            session.commit()
        raise
