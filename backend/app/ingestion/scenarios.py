"""Finds scenarios by ID and opens their raw records."""

import hashlib
import io
import zipfile
from collections.abc import Iterator
from pathlib import Path

import yaml

from app.ingestion.generators import generate


class ScenarioNotFound(Exception):
    pass


class ScenarioUnavailable(Exception):
    """The scenario is known, but its file is missing or was changed."""


def otrf_candidates(datasets_dir: Path) -> list[dict]:
    text = (datasets_dir / "metadata/candidates.yaml").read_text("utf-8")
    return yaml.safe_load(text)["candidates"]


def synthetic_scenarios(datasets_dir: Path) -> list[dict]:
    files = sorted((datasets_dir / "synthetic").glob("*.yaml"))
    return [yaml.safe_load(file.read_text("utf-8")) for file in files]


def read_otrf(path: Path, datasets_dir: Path, sha256: str) -> Iterator[tuple[str, dict]]:
    """Yield (line, raw_ref) for every non-empty line in an OTRF archive."""
    with zipfile.ZipFile(path) as archive:
        for member in archive.namelist():
            if member.endswith("/"):
                continue
            with archive.open(member) as binary:
                # Undecodable bytes become surrogates, which decode() rejects per event.
                lines = io.TextIOWrapper(binary, "utf-8", errors="surrogateescape", newline="\n")
                for number, line in enumerate(lines, start=1):
                    if line.strip():
                        yield line, {
                            "path": path.relative_to(datasets_dir).as_posix(),
                            "sha256": sha256,
                            "member": member,
                            "line": number,
                        }


def open_scenario(scenario_id: str, datasets_dir: Path) -> Iterator[tuple[str | dict, dict]]:
    for scenario in synthetic_scenarios(datasets_dir):
        if scenario["scenario_id"] == scenario_id:
            return generate(scenario)
    for candidate in otrf_candidates(datasets_dir):
        if candidate["scenario_id"] == scenario_id:
            path = datasets_dir / "raw/otrf" / Path(candidate["path"]).name
            if not path.exists():
                raise ScenarioUnavailable(f"{path.name} is missing; run scripts/fetch_otrf.py")
            sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
            if sha256 != candidate["sha256"]:
                raise ScenarioUnavailable(f"{path.name} does not match its recorded SHA-256")
            return read_otrf(path, datasets_dir, sha256)
    raise ScenarioNotFound(scenario_id)
