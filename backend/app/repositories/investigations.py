"""Stores investigation runs and the findings of their agents."""

from decimal import Decimal
from uuid import UUID

from sqlalchemy import func, update
from sqlalchemy.orm import Session

from app.agents.loop import AgentResult
from app.models import AgentFinding, InvestigationRun


def add_findings(session: Session, run_id: UUID, agent_id: str, result: AgentResult) -> None:
    """Store what one agent found, and add what it used to the run."""
    run, output = InvestigationRun, result.output
    # Add in the database, two agents can finish together
    session.execute(
        update(run)
        .where(run.id == run_id)
        .values(
            tool_calls=run.tool_calls + result.tool_calls,
            input_tokens=run.input_tokens + result.input_tokens,
            output_tokens=run.output_tokens + result.output_tokens,
            estimated_cost_usd=run.estimated_cost_usd + Decimal(str(result.cost_usd)),
        )
        .execution_options(synchronize_session=False)
    )
    session.add(
        AgentFinding(
            run_id=run_id,
            agent_id=agent_id,
            status=result.status,
            findings=output.model_dump(mode="json") if output else None,
            event_ids=sorted(output.cited_events()) if output else [],
            limit_hit=result.limit_hit,
            error=result.error,
            usage={
                "tool_calls": result.tool_calls,
                "llm_calls": result.llm_calls,
                "input_tokens": result.input_tokens,
                "output_tokens": result.output_tokens,
                "cost_usd": result.cost_usd,
                "seconds": result.seconds,
            },
        )
    )


def finish_run(session: Session, run_id: UUID, status: str) -> None:
    run = session.get(InvestigationRun, run_id)
    run.status, run.finished_at = status, func.now()
