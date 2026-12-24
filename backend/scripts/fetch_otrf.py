"""Download the OTRF candidate files listed in candidates.yaml and verify their SHA-256."""

import hashlib
import sys
import urllib.request
from pathlib import Path

import yaml

DATASETS = Path("/datasets")


def main() -> int:
    manifest = yaml.safe_load((DATASETS / "metadata/candidates.yaml").read_text("utf-8"))
    base_url = f"{manifest['raw_base_url']}/{manifest['commit']}"
    target = DATASETS / "raw/otrf"
    target.mkdir(parents=True, exist_ok=True)
    failures = 0
    for candidate in manifest["candidates"]:
        path = target / Path(candidate["path"]).name
        if path.exists():
            content = path.read_bytes()
        else:
            with urllib.request.urlopen(f"{base_url}/{candidate['path']}", timeout=60) as response:
                content = response.read()
        if hashlib.sha256(content).hexdigest() != candidate["sha256"]:
            print(f"SHA-256 MISMATCH {path.name}")
            failures += 1
            continue
        if not path.exists():
            path.write_bytes(content)
        print(f"ok {path.name}")
    print(f"{len(manifest['candidates']) - failures} verified, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
