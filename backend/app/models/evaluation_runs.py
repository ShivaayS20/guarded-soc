import uuid

from sqlalchemy import CheckConstraint, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, CreatedAt


class EvaluationRun(Base):
    """One evaluation result with everything needed to reproduce it."""

    __tablename__ = "evaluation_runs"
    __table_args__ = (
        CheckConstraint("track IN ('host', 'app_ai')", name="track"),
        CheckConstraint("split IN ('development', 'held_out')", name="split"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    module: Mapped[str] = mapped_column(String(64), index=True)
    track: Mapped[str] = mapped_column(String(16))
    split: Mapped[str] = mapped_column(String(16))
    scenario_ids: Mapped[list] = mapped_column(JSONB)
    dataset_version: Mapped[str] = mapped_column(Text)
    label_type: Mapped[str] = mapped_column(Text)
    code_commit: Mapped[str] = mapped_column(Text)
    # Models, prompt versions and rule settings used for the run.
    configuration: Mapped[dict] = mapped_column(JSONB)
    results: Mapped[dict] = mapped_column(JSONB)
    created_at: Mapped[CreatedAt]
