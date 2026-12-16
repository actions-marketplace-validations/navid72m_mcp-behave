"""Normalization, percentile calculation, stale-data merging, and history persistence."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import SourceResult


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 Z format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_percentile(rank: int | None, total: int | None) -> tuple[float | None, float | None]:
    """Compute (percentile, top_percent) from 1-based rank and total ranked population.

    percentile: percentage of ranked population below this rank: ((total - rank) / total) * 100.
    top_percent: top-N% share: (rank / total) * 100.
    """
    if rank is None or total is None or total <= 0 or rank <= 0 or rank > total:
        return None, None
    percentile = round(((total - rank) / total) * 100.0, 2)
    top_percent = round((rank / total) * 100.0, 2)
    return percentile, top_percent


def load_previous_rankings(path: Path) -> dict[str, Any] | None:
    """Load previous rankings.json if present and valid."""
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def merge_with_previous(
    fresh_results: list[SourceResult],
    previous_data: dict[str, Any] | None,
    fetched_at: str | None = None,
) -> dict[str, Any]:
    """Merge fresh collector results with previous verified data on source failures."""
    ts = fetched_at or utc_now_iso()
    prev_by_id: dict[str, dict[str, Any]] = {}
    if previous_data and isinstance(previous_data.get("sources"), dict):
        prev_by_id = previous_data["sources"]

    merged_sources: dict[str, dict[str, Any]] = {}
    stale_sources: list[str] = []
    unavailable_sources: list[str] = []

    for result in fresh_results:
        if result.status == "ok":
            result.stale = False
            result.fetched_at = result.fetched_at or ts
            result.last_verified_at = result.fetched_at
            merged_sources[result.source_id] = result.to_dict()
            continue

        prev_entry = prev_by_id.get(result.source_id)
        if prev_entry and prev_entry.get("last_verified_at"):
            preserved = SourceResult.from_dict(prev_entry)
            preserved.status = "stale"
            preserved.stale = True
            preserved.error = result.error or "Source unavailable during latest check"
            preserved.fetched_at = ts
            merged_sources[result.source_id] = preserved.to_dict()
            stale_sources.append(result.source_id)
        else:
            result.status = "unavailable"
            result.stale = False
            result.fetched_at = ts
            result.last_verified_at = None
            merged_sources[result.source_id] = result.to_dict()
            unavailable_sources.append(result.source_id)

    return {
        "schema_version": "1.0",
        "project": "mcp-behave",
        "repository": "https://github.com/navid72m/mcp-behave",
        "generated_at": ts,
        "summary": {
            "total_sources": len(fresh_results),
            "ok_count": len(fresh_results) - len(stale_sources) - len(unavailable_sources),
            "stale_count": len(stale_sources),
            "unavailable_count": len(unavailable_sources),
            "stale_sources": stale_sources,
            "unavailable_sources": unavailable_sources,
        },
        "sources": merged_sources,
    }


def _comparable_source_state(sdata: dict[str, Any]) -> dict[str, Any]:
    """Extract comparable fields to detect meaningful ranking/status changes."""
    return {
        "status": sdata.get("status"),
        "stale": sdata.get("stale"),
        "score": sdata.get("score"),
        "score_max": sdata.get("score_max"),
        "score_label": sdata.get("score_label"),
        "rank": sdata.get("rank"),
        "total_population": sdata.get("total_population"),
        "percentile": sdata.get("percentile"),
        "top_percent": sdata.get("top_percent"),
        "sub_rankings": sdata.get("sub_rankings", []),
        "test_version": sdata.get("test_version"),
        "measurement_date": sdata.get("measurement_date"),
        "methodology_label": sdata.get("methodology_label", ""),
        "measurement_window": sdata.get("measurement_window", ""),
    }


def has_meaningful_changes(
    previous_data: dict[str, Any] | None,
    new_data: dict[str, Any],
) -> bool:
    """Return True if any source metrics, statuses, or populations changed."""
    if not previous_data or not isinstance(previous_data.get("sources"), dict):
        return True
    prev_sources = previous_data["sources"]
    new_sources = new_data.get("sources") or {}
    if set(prev_sources.keys()) != set(new_sources.keys()):
        return True
    for sid, sdata in new_sources.items():
        if _comparable_source_state(prev_sources[sid]) != _comparable_source_state(sdata):
            return True
    return False


def append_history(history_path: Path, normalized: dict[str, Any]) -> None:
    """Append a compact snapshot to data/ranking-history.jsonl."""
    history_path.parent.mkdir(parents=True, exist_ok=True)
    snapshot = {
        "timestamp": normalized["generated_at"],
        "summary": normalized["summary"],
        "sources": {
            sid: {
                "status": sdata.get("status"),
                "stale": sdata.get("stale"),
                "score": sdata.get("score"),
                "score_max": sdata.get("score_max"),
                "score_label": sdata.get("score_label"),
                "rank": sdata.get("rank"),
                "total_population": sdata.get("total_population"),
                "percentile": sdata.get("percentile"),
                "top_percent": sdata.get("top_percent"),
                "test_version": sdata.get("test_version"),
                "measurement_date": sdata.get("measurement_date"),
                "last_verified_at": sdata.get("last_verified_at"),
            }
            for sid, sdata in normalized.get("sources", {}).items()
        },
    }
    with history_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(snapshot, separators=(",", ":")) + "\n")
