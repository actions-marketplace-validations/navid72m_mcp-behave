"""CLI entrypoint for updating external rankings, badges, README, and docs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .badges import generate_badges
from .collectors import collect_all
from .normalizer import (
    append_history,
    has_meaningful_changes,
    load_previous_rankings,
    merge_with_previous,
)
from .render import update_readme, write_rankings_doc


def run_update(
    repo_root: Path,
    timeout: float = 25.0,
    skip_history: bool = False,
    force: bool = False,
) -> tuple[dict, bool]:
    """Run all collectors, persist JSON/JSONL, generate badges, and update docs/README.

    Returns (normalized_data, changed). When no meaningful metrics/statuses changed
    and force is False, existing files and history are left untouched for idempotency.
    """
    rankings_path = repo_root / "data" / "rankings.json"
    history_path = repo_root / "data" / "ranking-history.jsonl"
    badges_dir = repo_root / "assets" / "badges"
    readme_path = repo_root / "README.md"
    docs_path = repo_root / "docs" / "RANKINGS.md"

    previous = load_previous_rankings(rankings_path)
    fresh = collect_all(timeout=timeout)
    normalized = merge_with_previous(fresh, previous)
    changed = force or has_meaningful_changes(previous, normalized)

    if not changed:
        return normalized, False

    rankings_path.parent.mkdir(parents=True, exist_ok=True)
    rankings_path.write_text(json.dumps(normalized, indent=2) + "\n", encoding="utf-8")

    if not skip_history:
        append_history(history_path, normalized)

    generate_badges(normalized, badges_dir)
    update_readme(readme_path, normalized)
    write_rankings_doc(docs_path, normalized, history_path)
    return normalized, True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Update mcp-behave external rankings and evaluations.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Path to the repository root.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=25.0,
        help="HTTP request timeout in seconds.",
    )
    parser.add_argument(
        "--skip-history",
        action="store_true",
        help="Do not append a snapshot to data/ranking-history.jsonl.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Rewrite outputs even if no meaningful metric changes were detected.",
    )
    args = parser.parse_args(argv)

    normalized, changed = run_update(
        repo_root=args.repo_root.resolve(),
        timeout=args.timeout,
        skip_history=args.skip_history,
        force=args.force,
    )
    summary = normalized["summary"]
    print(
        f"Rankings updated (changed={changed}): ok={summary['ok_count']} "
        f"stale={summary['stale_count']} unavailable={summary['unavailable_count']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
