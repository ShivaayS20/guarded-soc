"""Reads the official MITRE ATT&CK Enterprise STIX 2.1 data into attack_techniques."""

import html
import json
import re
from collections import defaultdict
from pathlib import Path

import stix2
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import AttackTechnique

NEEDED = {"attack-pattern", "x-mitre-tactic", "x-mitre-collection"}


def _needed(item: dict) -> bool:
    if item["type"] == "relationship":
        return item["relationship_type"] == "subtechnique-of"
    return item["type"] in NEEDED


def _attack_reference(item: dict) -> dict:
    return next(r for r in item["external_references"] if r["source_name"] == "mitre-attack")


def _plain(text: str) -> str:
    """Remove citation marks and formatting tags, and keep only the text of links."""
    text = re.sub(r"\(Citation: [^)]*\)", "", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    return html.unescape(re.sub(r"</?(code|b|br)>", "", text)).strip()


def parse_bundle(bundle: dict) -> tuple[list[dict], dict]:
    """Read the current techniques. Revoked and deprecated ones are skipped."""
    items = [stix2.parse(item, allow_custom=True) for item in bundle["objects"] if _needed(item)]
    of_type = defaultdict(list)
    for item in items:
        if not (item.get("revoked") or item.get("x_mitre_deprecated")):
            of_type[item["type"]].append(item)

    version = of_type["x-mitre-collection"][0]["x_mitre_version"]
    tactics = {}
    for item in of_type["x-mitre-tactic"]:
        tactic_id = _attack_reference(item)["external_id"]
        tactics[item["x_mitre_shortname"]] = {"id": tactic_id, "name": item["name"]}
    ids = {}
    for item in of_type["attack-pattern"]:
        ids[item["id"]] = _attack_reference(item)["external_id"]
    parents = {}
    for link in of_type["relationship"]:
        parents[link["source_ref"]] = ids.get(link["target_ref"])

    rows = []
    for item in of_type["attack-pattern"]:
        phases = item.get("kill_chain_phases", [])
        names = [p["phase_name"] for p in phases if p["kill_chain_name"] == "mitre-attack"]
        rows.append(
            {
                "technique_id": ids[item["id"]],
                "parent_id": parents.get(item["id"]),
                "stix_id": item["id"],
                "name": item["name"],
                "description": _plain(item.get("description", "")),
                "url": _attack_reference(item)["url"],
                "tactics": [tactics[name] for name in names],
                "platforms": list(item.get("x_mitre_platforms", [])),
                "attack_version": version,
            }
        )
    rows.sort(key=lambda row: row["technique_id"])  # parents first
    total = sum(item["type"] == "attack-pattern" for item in items)
    counts = {"version": version, "techniques": len(rows), "skipped as outdated": total - len(rows)}
    return rows, counts


def load_attack(session: Session, file: Path) -> dict:
    """Make attack_techniques equal to a STIX file."""
    rows, counts = parse_bundle(json.loads(file.read_text("utf-8")))
    statement = insert(AttackTechnique)
    new_values = {
        column.name: statement.excluded[column.name]
        for column in AttackTechnique.__table__.columns
        if not column.primary_key
    }
    session.execute(
        statement.on_conflict_do_update(index_elements=["technique_id"], set_=new_values), rows
    )
    known = [row["technique_id"] for row in rows]
    session.execute(delete(AttackTechnique).where(AttackTechnique.technique_id.not_in(known)))
    return counts
