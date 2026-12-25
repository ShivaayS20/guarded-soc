from pathlib import Path

import app.agents
from tests.security.imports import violations

AGENTS = Path(app.agents.__file__).parent
BAD_FILE = Path(__file__).parents[1] / "fixtures/bad_agent_imports.py"


def test_agents_import_only_what_they_may():
    files = sorted(AGENTS.rglob("*.py"))
    assert any(file.name == "investigator.py" for file in files)
    found = []
    for file in files:
        package = ".".join(("app", "agents", *file.relative_to(AGENTS).parent.parts))
        found += violations(file, package)
    assert found == []


def test_check_finds_every_forbidden_import():
    found = {line.split(" ", 1)[1] for line in violations(BAD_FILE, "app.agents")}
    assert found == {
        "importlib",
        "sqlalchemy",
        "app.tools.protected.events",
        "app.repositories",
        "app.core.database.SessionLocal",
        "app.mcp_gateway.gateway",
        "app.mcp_gateway.context.GatewayContext",
        "app.models.SecurityEvent",
        "app.tools.protected.events.search_events",
        "app.tools.protected",
        "app.policies.service.evaluate",
        "app.<__import__>",
    } | {"app.tools.protected.events"}


def test_only_the_gateway_imports_protected_tools():
    root = AGENTS.parent
    allowed = {root / "mcp_gateway", root / "tools"}
    users = [
        file
        for file in root.rglob("*.py")
        if "app.tools.protected" in file.read_text("utf-8")
        and not any(folder in file.parents for folder in allowed)
    ]
    assert users == []
