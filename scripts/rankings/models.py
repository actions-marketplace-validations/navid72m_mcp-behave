"""Data models for external ranking and evaluation records."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class SubRanking:
    """A secondary or category-specific ranking reported by a source."""

    name: str
    rank: int | None
    total_population: int | None
    percentile: float | None = None
    top_percent: float | None = None
    value: float | int | None = None
    unit: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SubRanking:
        return cls(
            name=str(data["name"]),
            rank=data.get("rank"),
            total_population=data.get("total_population"),
            percentile=data.get("percentile"),
            top_percent=data.get("top_percent"),
            value=data.get("value"),
            unit=data.get("unit"),
        )


@dataclass
class SourceResult:
    """Normalized evaluation and ranking record for a single external source."""

    source_id: str
    source_name: str
    source_url: str
    api_url: str | None
    collection_method: str
    evaluation_type: str
    methodology_label: str = ""
    measurement_window: str = ""
    status: str = "unavailable"  # "ok" | "stale" | "unavailable"
    stale: bool = False
    error: str | None = None
    score: float | None = None
    score_max: float | None = None
    score_label: str | None = None
    rank: int | None = None
    total_population: int | None = None
    percentile: float | None = None
    top_percent: float | None = None
    sub_rankings: list[SubRanking] = field(default_factory=list)
    test_version: str | None = None
    measurement_date: str | None = None
    fetched_at: str | None = None
    last_verified_at: str | None = None
    official_badge_url: str | None = None
    generated_badge_path: str | None = None
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["sub_rankings"] = [sr.to_dict() for sr in self.sub_rankings]
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SourceResult:
        sub_rankings = [
            SubRanking.from_dict(item) for item in data.get("sub_rankings", [])
        ]
        return cls(
            source_id=str(data["source_id"]),
            source_name=str(data["source_name"]),
            source_url=str(data["source_url"]),
            api_url=data.get("api_url"),
            collection_method=str(data.get("collection_method", "unknown")),
            evaluation_type=str(data.get("evaluation_type", "unknown")),
            methodology_label=str(data.get("methodology_label", "")),
            measurement_window=str(data.get("measurement_window", "")),
            status=str(data.get("status", "unavailable")),
            stale=bool(data.get("stale", False)),
            error=data.get("error"),
            score=data.get("score"),
            score_max=data.get("score_max"),
            score_label=data.get("score_label"),
            rank=data.get("rank"),
            total_population=data.get("total_population"),
            percentile=data.get("percentile"),
            top_percent=data.get("top_percent"),
            sub_rankings=sub_rankings,
            test_version=data.get("test_version"),
            measurement_date=data.get("measurement_date"),
            fetched_at=data.get("fetched_at"),
            last_verified_at=data.get("last_verified_at"),
            official_badge_url=data.get("official_badge_url"),
            generated_badge_path=data.get("generated_badge_path"),
            notes=str(data.get("notes", "")),
        )
