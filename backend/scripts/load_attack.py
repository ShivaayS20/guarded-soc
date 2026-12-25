"""Download the MITRE ATT&CK data and load it. Restart the API afterwards."""

import hashlib
import sys
import urllib.request
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings  # noqa: E402
from app.core.database import SessionLocal  # noqa: E402
from app.threat_intelligence.lookup import get_technique_details  # noqa: E402
from app.threat_intelligence.mapping import load_hints  # noqa: E402
from app.threat_intelligence.stix_ingest import load_attack  # noqa: E402


def fetch() -> Path:
    """Return the verified local file, downloading it if it is missing."""
    pinned = yaml.safe_load((settings.datasets_dir / "metadata/attack.yaml").read_text("utf-8"))
    file = settings.datasets_dir / "raw/attack" / Path(pinned["path"]).name
    if file.exists():
        content = file.read_bytes()
    else:
        url = f"{pinned['raw_base_url']}/{pinned['commit']}/{pinned['path']}"
        with urllib.request.urlopen(url, timeout=60) as response:
            content = response.read()
    if hashlib.sha256(content).hexdigest() != pinned["sha256"]:
        sys.exit(f"{file.name} does not match its recorded SHA-256")
    if not file.exists():
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(content)
    return file


def main() -> None:
    file = fetch()
    with SessionLocal() as session:
        counts = load_attack(session, file)
        for hint in load_hints():
            get_technique_details(session, hint.technique)  # fails for unknown IDs
        session.commit()
    for name, value in counts.items():
        print(f"{name}: {value}")


if __name__ == "__main__":
    main()
