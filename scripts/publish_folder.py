"""Publish a folder of Markdown files as a bundle version (what a CI job would run).

    uv run python scripts/publish_folder.py ../knowledge-mcp-server/knowledge/hr-policies \
        --bundle hr-policies --version v1 --token "$TOKEN"
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import httpx


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("folder", type=Path)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--version", required=True, help="e.g. the git commit SHA")
    parser.add_argument("--token", required=True)
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    args = parser.parse_args()

    files = {
        p.name: p.read_text(encoding="utf-8")
        for p in sorted(args.folder.iterdir())
        if p.is_file() and p.suffix in (".md", ".yaml")
    }
    response = httpx.post(
        f"{args.url}/bundles/{args.bundle}/versions",
        json={"version": args.version, "files": files},
        headers={"Authorization": f"Bearer {args.token}"},
        timeout=30,
    )
    print(response.status_code, json.dumps(response.json(), indent=2, ensure_ascii=False))
    return 0 if response.is_success else 1


if __name__ == "__main__":
    sys.exit(main())
