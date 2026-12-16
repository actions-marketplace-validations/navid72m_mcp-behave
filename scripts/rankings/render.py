"""Render README.md managed section and docs/RANKINGS.md."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

BEGIN_MARKER = "<!-- BEGIN:EXTERNAL_RANKINGS -->"
END_MARKER = "<!-- END:EXTERNAL_RANKINGS -->"


def _short_date(value: str | None) -> str:
    if not value:
        return "—"
    return value[:10] if len(value) >= 10 else value


def _format_rank_cell(sdata: dict[str, Any]) -> str:
    rank = sdata.get("rank")
    total = sdata.get("total_population")
    if rank is None and total is not None:
        return f"— / {total:,}"
    if rank is None:
        return "—"
    if total is not None:
        if sdata.get("source_id") == "testedmcp":
            return f"#{rank:,} / {total:,} (low-token cost in Security)"
        return f"#{rank:,} / {total:,}"
    return f"#{rank:,}"


def _format_percentile_cell(sdata: dict[str, Any]) -> str:
    top_pct = sdata.get("top_percent")
    if top_pct is None:
        return "—"
    return f"Top {top_pct:.1f}%"


def _format_status_cell(sdata: dict[str, Any]) -> str:
    status = sdata.get("status", "unavailable")
    if status == "ok":
        return "Source confirmed"
    if status == "stale":
        last_ok = _short_date(sdata.get("last_verified_at"))
        return f"**Stale** (last confirmed {last_ok})"
    return "Unavailable"


def _format_methodology_cell(sdata: dict[str, Any]) -> str:
    meth = sdata.get("methodology_label") or sdata.get("evaluation_type") or "—"
    win = sdata.get("measurement_window")
    if win:
        return f"{meth} ({win})"
    return meth


def render_readme_section(normalized: dict[str, Any]) -> str:
    """Render the managed External Rankings & Evaluations markdown block."""
    sources = normalized.get("sources") or {}
    generated_at = _short_date(normalized.get("generated_at"))

    lines: list[str] = [
        BEGIN_MARKER,
        "## External Rankings & Evaluations",
        "",
        "Automated weekly tracker of third-party MCP directories, test runners, and registries "
        f"(snapshot retrieved {generated_at} UTC; unchanged weekly checks do not rewrite identical snapshots). "
        "See [Rankings & Methodologies](docs/RANKINGS.md) and "
        "[raw JSON](data/rankings.json) for full history, generated rank badges, formulas, and caveats.",
        "",
        "<p>",
    ]

    # Limit README section to three prominent official badges
    for sid in ("protocolprobe", "testedmcp", "agentrank"):
        sdata = sources.get(sid)
        if not sdata:
            continue
        badge_url = sdata.get("official_badge_url")
        source_url = sdata.get("source_url")
        name = sdata.get("source_name", sid)
        if badge_url and source_url:
            lines.append(
                f'  <a href="{source_url}"><img src="{badge_url}" alt="{name} official badge" /></a>'
            )

    lines.extend([
        "</p>",
        "",
        "| Source | Score / Metric | Rank & Population | Percentile | Methodology & Window | Evaluated Version | Evaluation Date | Snapshot Retrieved (UTC) | Status |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ])

    for sid in ("protocolprobe", "testedmcp", "agentrank", "getmcpindex"):
        sdata = sources.get(sid)
        if not sdata:
            continue
        name = sdata.get("source_name", sid)
        url = sdata.get("source_url", "")
        score_label = sdata.get("score_label") or "—"
        rank_cell = _format_rank_cell(sdata)
        pct_cell = _format_percentile_cell(sdata)
        meth_cell = _format_methodology_cell(sdata)
        ver = f"`{sdata['test_version']}`" if sdata.get("test_version") else "—"
        eval_date = _short_date(sdata.get("measurement_date"))
        retrieved = _short_date(sdata.get("fetched_at") or generated_at)
        status_cell = _format_status_cell(sdata)
        lines.append(
            f"| [{name}]({url}) | {score_label} | {rank_cell} | {pct_cell} | {meth_cell} | {ver} | {eval_date} | {retrieved} | {status_cell} |"
        )

    lines.extend([
        "",
        "> **Scope & caveats:** Automated install/handshake tests (TestedMCP), public-record checks (ProtocolProbe), "
        "and GitHub/download popularity indices (AgentRank, GetMCPIndex) are **not** security certifications or "
        "audits of `mcp-behave`'s runtime behavior. Package download counts reflect registry fetches and CI/automation "
        "activity, not unique users. Evaluation dates and versions reflect when each external tracker last tested or "
        "indexed the package, which may lag behind the latest release.",
        END_MARKER,
    ])
    return "\n".join(lines)


def update_readme(readme_path: Path, normalized: dict[str, Any]) -> None:
    """Insert or update the managed External Rankings section in README.md."""
    content = readme_path.read_text(encoding="utf-8")
    section = render_readme_section(normalized)

    if BEGIN_MARKER in content and END_MARKER in content:
        start = content.index(BEGIN_MARKER)
        end = content.index(END_MARKER) + len(END_MARKER)
        updated = content[:start] + section + content[end:]
    else:
        anchor = "## Contributing and license"
        if anchor in content:
            idx = content.index(anchor)
            updated = content[:idx] + section + "\n\n" + content[idx:]
        else:
            sep = "\n\n" if not content.endswith("\n\n") else ""
            updated = content + sep + section + "\n"

    readme_path.write_text(updated, encoding="utf-8")


def _load_history(history_path: Path, limit: int = 30) -> list[dict[str, Any]]:
    if not history_path.exists():
        return []
    entries: list[dict[str, Any]] = []
    for line in history_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return list(reversed(entries[-limit:]))


def render_rankings_doc(normalized: dict[str, Any], history_path: Path) -> str:
    """Render docs/RANKINGS.md with current metrics, history, methodologies, and limitations."""
    sources = normalized.get("sources") or {}
    generated_at = normalized.get("generated_at", "unknown")
    history = _load_history(history_path, limit=30)

    lines: list[str] = [
        "# External Rankings & Evaluations",
        "",
        f"Snapshot retrieved: `{generated_at}` (unchanged weekly checks do not rewrite identical snapshots).",
        "",
        "This document tracks third-party evaluations, directory rankings, and automated test scores for `mcp-behave`. "
        "Data is collected weekly by `.github/workflows/rankings.yml` and stored in "
        "[data/rankings.json](../data/rankings.json) and [data/ranking-history.jsonl](../data/ranking-history.jsonl).",
        "",
        "## Generated Ranking Badges",
        "",
        "For rankings that do not have official ranking badge endpoints, local SVG badges are generated in `assets/badges/`:",
        "",
        "- ![ProtocolProbe Downloads Rank](../assets/badges/protocolprobe-rank.svg)",
        "- ![AgentRank Rank](../assets/badges/agentrank-rank.svg)",
        "- ![GetMCPIndex Weekly npm Rank](../assets/badges/getmcpindex-rank.svg)",
        "",
        "## Current Snapshot",
        "",
        "| Source | Method | Score / Metric | Rank & Population | Percentile | Methodology & Window | Evaluated Version | Evaluation Date | Snapshot Retrieved (UTC) | Status |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    for sid in ("protocolprobe", "testedmcp", "agentrank", "getmcpindex"):
        sdata = sources.get(sid)
        if not sdata:
            continue
        name = sdata.get("source_name", sid)
        url = sdata.get("source_url", "")
        method = sdata.get("collection_method", "—")
        score_label = sdata.get("score_label") or "—"
        rank_cell = _format_rank_cell(sdata)
        pct_cell = _format_percentile_cell(sdata)
        meth_cell = _format_methodology_cell(sdata)
        ver = f"`{sdata['test_version']}`" if sdata.get("test_version") else "—"
        eval_date = _short_date(sdata.get("measurement_date"))
        retrieved = _short_date(sdata.get("fetched_at") or generated_at)
        status_cell = _format_status_cell(sdata)
        lines.append(
            f"| [{name}]({url}) | `{method}` | {score_label} | {rank_cell} | {pct_cell} | {meth_cell} | {ver} | {eval_date} | {retrieved} | {status_cell} |"
        )

    lines.extend([
        "",
        "### Additional Breakdowns",
        "",
    ])
    has_sub = False
    for sid in ("protocolprobe", "testedmcp", "getmcpindex"):
        sdata = sources.get(sid) or {}
        subs = sdata.get("sub_rankings") or []
        if subs:
            has_sub = True
            lines.append(f"**{sdata.get('source_name', sid)}:**")
            for sr in subs:
                sr_name = sr.get("name", "metric")
                sr_rank = sr.get("rank")
                sr_total = sr.get("total_population")
                sr_top = sr.get("top_percent")
                sr_val = sr.get("value")
                sr_unit = sr.get("unit") or ""
                parts = []
                if sr_rank is not None and sr_total is not None:
                    parts.append(f"#{sr_rank:,} of {sr_total:,}")
                elif sr_total is not None:
                    parts.append(f"{sr_total:,} total")
                if sr_top is not None:
                    parts.append(f"Top {sr_top:.1f}%")
                if sr_val is not None:
                    parts.append(f"{sr_val:,} {sr_unit}".strip())
                lines.append(f"- `{sr_name}`: " + (" · ".join(parts) if parts else "—"))
            lines.append("")
    if not has_sub:
        lines.append("No additional sub-rankings recorded in this snapshot.")
        lines.append("")

    lines.extend([
        "## Methodologies & Data Sources",
        "",
        "1. **ProtocolProbe** (`official_api`): Reads `/api/v1/servers/io.github.navid72m/mcp-behave` (CC-BY-4.0). "
        "Evaluates 9 public-record checks (registry listing, repository availability, recent activity, license, security policy) "
        "and ranks servers by monthly package downloads (`#620 / 26,107`) and all-checks subsets (`#182 / 2,227`). "
        "Uses ProtocolProbe's official record-check badge plus a generated SVG badge for download rank.",
        "2. **TestedMCP** (`structured_ld_json`): Extracts `SoftwareApplication` / `Review` JSON-LD from the tool page, "
        "category/overall low-token cost rankings (`#13 of 69` in Security, `#104 of 1,219` overall among recorded tests — "
        "measuring estimated context token cost, not security effectiveness), "
        "and listed server count (`4,676`) from `llms.txt`. Scores `0–100` based on automated install, MCP handshake, maintenance, "
        "documentation, and license checks. Uses TestedMCP's official SVG badge.",
        "3. **AgentRank** (`official_api_and_ld_json`): Reads `/api/v1/tool/navid72m--mcp-behave` for score and rank, "
        "and tool page metadata for ranked population (`24,850` indexed tools) and `dateModified`. Combines GitHub stars, "
        "commit freshness, issue health, contributors, dependents, description quality, and license health. "
        "Uses AgentRank's official score badge plus a generated SVG badge for positional rank.",
        "4. **GetMCPIndex** (`structured_ld_json_and_html`): Extracts `SoftwareApplication` JSON-LD, 7-day npm install ranking "
        "(`#1,023 / 3,179`) from the server page, and total listed servers (`39,803`) from `.well-known/ai.json`. "
        "Generates a local SVG badge because GetMCPIndex does not publish an official badge endpoint.",
        "",
        "### Notable Ranking Movements & Discrepancies",
        "",
        "- **AgentRank position (`#6,422` previously vs. `#17,351` currently):** AgentRank's index expanded and recalculated "
        "across `24,850` ranked tools (within a `119,966+` tool catalog). Additionally, AgentRank's live API weights assign "
        "`32%` to `issueHealth` (where `11` open issues and `0` closed issues yield `0.0`) and `12%` to `contributors` (`0`), "
        "resulting in a composite score of `53.2 / 100` compared to an ecosystem average of `59`.",
        "- **TestedMCP evaluated version lag (`0.4.2` vs. `0.8.0`):** TestedMCP's `100/100` score and `#13 / 69` Security "
        "low-token rank were measured on `v0.4.2` (`2026-11-20`), whereas the current package version is `0.8.0`.",
        "",
        "### Percentile Formula",
        "",
        "For any 1-based rank $r$ in a ranked population of size $N$ (with $1 \\le r \\le N$):",
        "- `percentile` $= \\frac{N - r}{N} \\times 100$ (percentage of ranked entries below this rank)",
        "- `top_percent` $= \\frac{r}{N} \\times 100$ (Top-N% share, displayed as `Top X.X%`)",
        "",
        "## Limitations & Interpretation",
        "",
        "- **Not security certifications:** Automated install/handshake tests (TestedMCP), public-record checks (ProtocolProbe), "
        "and ecosystem signal scores (AgentRank) do not audit `mcp-behave`'s runtime behavior or certify security.",
        "- **Downloads are not unique users:** ProtocolProbe and GetMCPIndex download rankings reflect npm/PyPI package fetches, "
        "which include CI pipelines, mirrors, bots, and repeated installs.",
        "- **Population & denominator separation:** Category/subset denominators (e.g., TestedMCP's `69` Security servers with "
        "recorded token estimates, or GetMCPIndex's `3,179` servers with weekly npm installs) are kept strictly separate from "
        "full catalog counts (`4,676` and `39,803`, respectively).",
        "- **Stale-data preservation:** If an upstream source is temporarily unreachable or returns malformed data, the tracker "
        "preserves the last confirmed measurement, sets `status: \"stale\"`, and marks it explicitly as stale rather than fabricating values.",
        "",
        "## Ranking History (Recent Snapshots)",
        "",
    ])

    if not history:
        lines.append("No historical snapshots recorded yet.")
    else:
        lines.append(
            "| Timestamp (UTC) | ProtocolProbe | TestedMCP | AgentRank | GetMCPIndex |"
        )
        lines.append("| --- | --- | --- | --- | --- |")
        for snap in history:
            ts = snap.get("timestamp", "—")
            ss = snap.get("sources") or {}

            def _cell(sid: str) -> str:
                d = ss.get(sid) or {}
                if not d:
                    return "—"
                parts = []
                if d.get("score_label"):
                    parts.append(str(d["score_label"]))
                if d.get("rank") is not None and d.get("total_population") is not None:
                    parts.append(f"#{d['rank']:,}/{d['total_population']:,}")
                elif d.get("rank") is not None:
                    parts.append(f"#{d['rank']:,}")
                if d.get("stale"):
                    parts.append("(stale)")
                elif d.get("status") == "unavailable":
                    parts.append("(unavailable)")
                return " ".join(parts) if parts else "—"

            lines.append(
                f"| `{ts}` | {_cell('protocolprobe')} | {_cell('testedmcp')} | {_cell('agentrank')} | {_cell('getmcpindex')} |"
            )

    lines.append("")
    return "\n".join(lines)


def write_rankings_doc(docs_path: Path, normalized: dict[str, Any], history_path: Path) -> None:
    """Write docs/RANKINGS.md."""
    docs_path.parent.mkdir(parents=True, exist_ok=True)
    docs_path.write_text(render_rankings_doc(normalized, history_path), encoding="utf-8")
