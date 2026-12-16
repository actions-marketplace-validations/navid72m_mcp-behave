"""Collectors for external MCP ranking and evaluation sources."""

from __future__ import annotations

import json
import re
from typing import Any

from .http import Fetcher, fetch_json, fetch_text
from .models import SourceResult, SubRanking
from .normalizer import compute_percentile, utc_now_iso

PROTOCOLPROBE_URL = "https://protocolprobe.com/mcp/servers/io.github.navid72m/mcp-behave"
PROTOCOLPROBE_API = "https://protocolprobe.com/api/v1/servers/io.github.navid72m/mcp-behave"
PROTOCOLPROBE_BADGE = "https://protocolprobe.com/api/v1/badge/io.github.navid72m/mcp-behave"

TESTEDMCP_URL = "https://testedmcp.com/tools/mcp-behave/"
TESTEDMCP_LLMS = "https://testedmcp.com/llms.txt"
TESTEDMCP_BADGE = "https://testedmcp.com/badge/mcp-behave.svg"

AGENTRANK_URL = "https://agentrank-ai.com/tool/navid72m--mcp-behave/"
AGENTRANK_API = "https://agentrank-ai.com/api/v1/tool/navid72m--mcp-behave"
AGENTRANK_BADGE = "https://agentrank-ai.com/api/v1/badge/navid72m--mcp-behave"

GETMCPINDEX_URL = "https://getmcpindex.com/s/io-github-navid72m-mcp-behave"
GETMCPINDEX_AI_JSON = "https://getmcpindex.com/.well-known/ai.json"

_LD_JSON_RE = re.compile(
    r'<script[^>]*type=["\']application/ld\+json["\'][^>]*>(.*?)</script>',
    re.DOTALL | re.IGNORECASE,
)


def _extract_ld_json_objects(html_text: str) -> list[dict[str, Any]]:
    """Extract all JSON-LD objects (flattening top-level lists) from HTML."""
    objects: list[dict[str, Any]] = []
    for raw_block in _LD_JSON_RE.findall(html_text):
        try:
            parsed = json.loads(raw_block.strip())
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            objects.append(parsed)
        elif isinstance(parsed, list):
            objects.extend(item for item in parsed if isinstance(item, dict))
    return objects


def _strip_tags(html_text: str) -> str:
    text = re.sub(r"<[^>]+>", " ", html_text)
    return re.sub(r"\s+", " ", text).strip()


def _parse_int(text: str) -> int:
    return int(text.replace(",", "").strip())


def collect_protocolprobe(fetcher: Fetcher = fetch_text, timeout: float = 15.0) -> SourceResult:
    """Collect record checks and download/check rankings from ProtocolProbe's official API."""
    fetched_at = utc_now_iso()
    try:
        payload = fetch_json(PROTOCOLPROBE_API, fetcher=fetcher, timeout=timeout)
        server = payload.get("server") or {}
        record_checks = server.get("recordChecks") or {}
        met = record_checks.get("met")
        of = record_checks.get("of")
        score = float(met) if met is not None else None
        score_max = float(of) if of is not None else None
        score_label = f"{met}/{of} record checks met" if met is not None and of is not None else None

        ranks = server.get("ranks") or {}
        sub_rankings: list[SubRanking] = []
        primary_rank: int | None = None
        primary_total: int | None = None

        dl = ranks.get("downloads")
        if isinstance(dl, dict) and dl.get("rank") and dl.get("of"):
            r_val = int(dl["rank"])
            t_val = int(dl["of"])
            pct, top_pct = compute_percentile(r_val, t_val)
            sub_rankings.append(
                SubRanking(
                    name="downloads",
                    rank=r_val,
                    total_population=t_val,
                    percentile=pct,
                    top_percent=top_pct,
                    value=dl.get("value"),
                    unit="package_downloads",
                )
            )
            primary_rank = r_val
            primary_total = t_val

        ac = ranks.get("allChecks")
        if isinstance(ac, dict) and ac.get("rank") and ac.get("of"):
            r_val = int(ac["rank"])
            t_val = int(ac["of"])
            pct, top_pct = compute_percentile(r_val, t_val)
            sub_rankings.append(
                SubRanking(
                    name="all_checks",
                    rank=r_val,
                    total_population=t_val,
                    percentile=pct,
                    top_percent=top_pct,
                    value=ac.get("value"),
                    unit="package_downloads",
                )
            )
            if primary_rank is None:
                primary_rank = r_val
                primary_total = t_val

        percentile, top_percent = compute_percentile(primary_rank, primary_total)
        as_of = server.get("asOf") or {}
        measurement_date = as_of.get("registry") or as_of.get("taxonomy")

        return SourceResult(
            source_id="protocolprobe",
            source_name="ProtocolProbe",
            source_url=server.get("page") or PROTOCOLPROBE_URL,
            api_url=PROTOCOLPROBE_API,
            collection_method="official_api",
            evaluation_type="registry_record_checks_and_downloads",
            methodology_label="Public-record checks (9/9) + monthly package downloads",
            measurement_window=f"Monthly download window as of {str(measurement_date)[:10]}" if measurement_date else "Monthly download window",
            status="ok",
            stale=False,
            score=score,
            score_max=score_max,
            score_label=score_label,
            rank=primary_rank,
            total_population=primary_total,
            percentile=percentile,
            top_percent=top_percent,
            sub_rankings=sub_rankings,
            test_version=server.get("version"),
            measurement_date=measurement_date,
            fetched_at=fetched_at,
            last_verified_at=fetched_at,
            official_badge_url=PROTOCOLPROBE_BADGE,
            generated_badge_path="assets/badges/protocolprobe-rank.svg",
            notes=(
                "Record checks read public records (MCP registry, npm/PyPI, GitHub, advisories); "
                "no tool was called and this is not a security certification. "
                "Download ranks reflect package registry downloads, not unique users."
            ),
        )
    except Exception as exc:
        return SourceResult(
            source_id="protocolprobe",
            source_name="ProtocolProbe",
            source_url=PROTOCOLPROBE_URL,
            api_url=PROTOCOLPROBE_API,
            collection_method="official_api",
            evaluation_type="registry_record_checks_and_downloads",
            status="unavailable",
            stale=False,
            error=str(exc),
            fetched_at=fetched_at,
            official_badge_url=PROTOCOLPROBE_BADGE,
            generated_badge_path="assets/badges/protocolprobe-rank.svg",
        )


def collect_testedmcp(fetcher: Fetcher = fetch_text, timeout: float = 15.0) -> SourceResult:
    """Collect automated install/handshake test score from TestedMCP structured JSON-LD."""
    fetched_at = utc_now_iso()
    try:
        html_text = fetcher(TESTEDMCP_URL, timeout)
        ld_objects = _extract_ld_json_objects(html_text)
        app = next((obj for obj in ld_objects if obj.get("@type") == "SoftwareApplication"), None)
        if not app:
            raise ValueError("SoftwareApplication JSON-LD not found on TestedMCP page")

        review = app.get("review") or {}
        rating = review.get("reviewRating") or {}
        raw_score = rating.get("ratingValue")
        best_rating = rating.get("bestRating", 100)
        if raw_score is None:
            raise ValueError("reviewRating.ratingValue missing from TestedMCP JSON-LD")

        score = float(raw_score)
        score_max = float(best_rating)
        score_label = f"{int(score) if score.is_integer() else score}/{int(score_max) if score_max.is_integer() else score_max}"
        test_version = app.get("softwareVersion")
        measurement_date = review.get("datePublished") or app.get("dateModified")

        total_listed: int | None = None
        try:
            llms_txt = fetcher(TESTEDMCP_LLMS, timeout)
            m = re.search(r"Servers tested:\s*([\d,]+)\s*;\s*listed:\s*([\d,]+)", llms_txt)
            if m:
                total_listed = _parse_int(m.group(2))
        except Exception:
            total_listed = None

        plain = _strip_tags(html_text)
        sub_rankings: list[SubRanking] = []
        sec_rank: int | None = None
        sec_total: int | None = None

        sec_match = re.search(
            r"Low-token\s+sort\s+#([\d,]+)\s+of\s+([\d,]+)\s+in\s+Security",
            plain,
            re.IGNORECASE,
        )
        if sec_match:
            sec_rank = _parse_int(sec_match.group(1))
            sec_total = _parse_int(sec_match.group(2))
            sec_pct, sec_top = compute_percentile(sec_rank, sec_total)
            sub_rankings.append(
                SubRanking(
                    name="low_token_security",
                    rank=sec_rank,
                    total_population=sec_total,
                    percentile=sec_pct,
                    top_percent=sec_top,
                    unit="security_category_servers",
                )
            )

        overall_match = re.search(
            r"in\s+Security\s*[·•]\s*#([\d,]+)\s+of\s+([\d,]+)\s+overall",
            plain,
            re.IGNORECASE,
        )
        if overall_match:
            ov_rank = _parse_int(overall_match.group(1))
            ov_total = _parse_int(overall_match.group(2))
            ov_pct, ov_top = compute_percentile(ov_rank, ov_total)
            sub_rankings.append(
                SubRanking(
                    name="low_token_overall",
                    rank=ov_rank,
                    total_population=ov_total,
                    percentile=ov_pct,
                    top_percent=ov_top,
                    unit="recorded_test_servers",
                )
            )

        if total_listed is not None:
            sub_rankings.append(
                SubRanking(
                    name="listed_servers_catalog",
                    rank=None,
                    total_population=total_listed,
                    unit="listed_servers",
                )
            )

        percentile, top_percent = compute_percentile(sec_rank, sec_total)
        mdate_str = str(measurement_date) if measurement_date is not None else None

        return SourceResult(
            source_id="testedmcp",
            source_name="TestedMCP",
            source_url=TESTEDMCP_URL,
            api_url=None,
            collection_method="structured_ld_json",
            evaluation_type="automated_install_handshake_test",
            methodology_label="Automated install/handshake/docs/maintenance/license score; Security category ranked by low-token cost",
            measurement_window=f"Point-in-time test ({mdate_str[:10]})" if mdate_str else "Point-in-time test",
            status="ok",
            stale=False,
            score=score,
            score_max=score_max,
            score_label=score_label,
            rank=sec_rank,
            total_population=sec_total,
            percentile=percentile,
            top_percent=top_percent,
            sub_rankings=sub_rankings,
            test_version=str(test_version) if test_version is not None else None,
            measurement_date=mdate_str,
            fetched_at=fetched_at,
            last_verified_at=fetched_at,
            official_badge_url=TESTEDMCP_BADGE,
            generated_badge_path=None,
            notes=(
                "Automated install, MCP handshake, maintenance, docs, and license test score; "
                "not a security certification. Security category rank (#13 of 69) reflects "
                "TestedMCP's low-token sort among recorded tests, separate from the 4,676-server catalog."
            ),
        )
    except Exception as exc:
        return SourceResult(
            source_id="testedmcp",
            source_name="TestedMCP",
            source_url=TESTEDMCP_URL,
            api_url=None,
            collection_method="structured_ld_json",
            evaluation_type="automated_install_handshake_test",
            status="unavailable",
            stale=False,
            error=str(exc),
            fetched_at=fetched_at,
            official_badge_url=TESTEDMCP_BADGE,
            generated_badge_path=None,
        )


def collect_agentrank(fetcher: Fetcher = fetch_text, timeout: float = 15.0) -> SourceResult:
    """Collect AgentRank score, rank, and ranked population via official API + page metadata."""
    fetched_at = utc_now_iso()
    try:
        payload = fetch_json(AGENTRANK_API, fetcher=fetcher, timeout=timeout)
        raw_score = payload.get("score")
        raw_rank = payload.get("rank")
        if raw_score is None or raw_rank is None:
            raise ValueError("Missing score or rank in AgentRank API response")

        score = float(raw_score)
        rank = int(raw_rank)
        total_population: int | None = None
        measurement_date: str | None = (payload.get("raw") or {}).get("lastCommitAt")

        try:
            html_text = fetcher(AGENTRANK_URL, timeout)
            ld_objects = _extract_ld_json_objects(html_text)
            app = next((obj for obj in ld_objects if obj.get("@type") == "SoftwareApplication"), None)
            if app and app.get("dateModified"):
                measurement_date = str(app["dateModified"])
            plain = _strip_tags(html_text)
            m = re.search(r"Ranked\s*#([\d,]+)\s+out\s+of\s+([\d,]+)\s+indexed\s+tools", plain, re.IGNORECASE)
            if m and _parse_int(m.group(1)) == rank:
                total_population = _parse_int(m.group(2))
        except Exception:
            pass

        percentile, top_percent = compute_percentile(rank, total_population)

        return SourceResult(
            source_id="agentrank",
            source_name="AgentRank",
            source_url=AGENTRANK_URL,
            api_url=AGENTRANK_API,
            collection_method="official_api_and_ld_json",
            evaluation_type="github_signal_index",
            methodology_label="Weighted GitHub & ecosystem signal composite (0-100)",
            measurement_window=f"Rolling GitHub snapshot ({str(measurement_date)[:10]})" if measurement_date else "Rolling GitHub snapshot",
            status="ok",
            stale=False,
            score=score,
            score_max=100.0,
            score_label=f"{score:.1f}/100",
            rank=rank,
            total_population=total_population,
            percentile=percentile,
            top_percent=top_percent,
            test_version=None,
            measurement_date=measurement_date,
            fetched_at=fetched_at,
            last_verified_at=fetched_at,
            official_badge_url=AGENTRANK_BADGE,
            generated_badge_path="assets/badges/agentrank-rank.svg",
            notes=(
                "Composite GitHub and ecosystem signal score (stars, freshness, issue health, "
                "contributors, dependents, description quality, license); not a security certification."
            ),
        )
    except Exception as exc:
        return SourceResult(
            source_id="agentrank",
            source_name="AgentRank",
            source_url=AGENTRANK_URL,
            api_url=AGENTRANK_API,
            collection_method="official_api_and_ld_json",
            evaluation_type="github_signal_index",
            status="unavailable",
            stale=False,
            error=str(exc),
            fetched_at=fetched_at,
            official_badge_url=AGENTRANK_BADGE,
            generated_badge_path="assets/badges/agentrank-rank.svg",
        )


def collect_getmcpindex(fetcher: Fetcher = fetch_text, timeout: float = 15.0) -> SourceResult:
    """Collect weekly npm install rank and registry metadata from GetMCPIndex."""
    fetched_at = utc_now_iso()
    try:
        html_text = fetcher(GETMCPINDEX_URL, timeout)
        ld_objects = _extract_ld_json_objects(html_text)
        app = next((obj for obj in ld_objects if obj.get("@type") == "SoftwareApplication"), None)
        test_version = str(app["softwareVersion"]) if app and app.get("softwareVersion") else None
        measurement_date = str(app["dateModified"]) if app and app.get("dateModified") else None

        plain = _strip_tags(html_text)
        rank_match = re.search(
            r"#([\d,]+)\s+of\s+([\d,]+)\s+by\s+weekly\s+npm\s+installs",
            plain,
            re.IGNORECASE,
        )
        if not rank_match:
            raise ValueError("Weekly npm install ranking not found on GetMCPIndex page")

        rank = _parse_int(rank_match.group(1))
        total_population = _parse_int(rank_match.group(2))
        percentile, top_percent = compute_percentile(rank, total_population)

        npm_weekly: int | None = None
        npm_match = re.search(r"([\d,]+)\s+npm\s*/\s*week", plain, re.IGNORECASE)
        if npm_match:
            npm_weekly = _parse_int(npm_match.group(1))

        ending_match = re.search(r"seven-day\s+weeks\s+ending\s+(\d{4}-\d{2}-\d{2})", plain, re.IGNORECASE)
        if ending_match:
            measurement_date = ending_match.group(1)

        sub_rankings: list[SubRanking] = [
            SubRanking(
                name="weekly_npm_installs",
                rank=rank,
                total_population=total_population,
                percentile=percentile,
                top_percent=top_percent,
                value=npm_weekly,
                unit="npm_downloads_per_week",
            )
        ]

        try:
            ai_json = fetch_json(GETMCPINDEX_AI_JSON, fetcher=fetcher, timeout=timeout)
            listed = (ai_json.get("counts") or {}).get("listedServers")
            if listed:
                sub_rankings.append(
                    SubRanking(
                        name="directory_listed_servers",
                        rank=None,
                        total_population=int(listed),
                        unit="listed_servers",
                    )
                )
        except Exception:
            pass

        score_label = f"{npm_weekly:,} npm/wk" if npm_weekly is not None else None

        return SourceResult(
            source_id="getmcpindex",
            source_name="GetMCPIndex",
            source_url=GETMCPINDEX_URL,
            api_url=None,
            collection_method="structured_ld_json_and_html",
            evaluation_type="registry_popularity_index",
            methodology_label="7-day npm package download count",
            measurement_window=f"7-day window ending {measurement_date}" if measurement_date else "7-day npm download window",
            status="ok",
            stale=False,
            score=float(npm_weekly) if npm_weekly is not None else None,
            score_max=None,
            score_label=score_label,
            rank=rank,
            total_population=total_population,
            percentile=percentile,
            top_percent=top_percent,
            sub_rankings=sub_rankings,
            test_version=test_version,
            measurement_date=measurement_date,
            fetched_at=fetched_at,
            last_verified_at=fetched_at,
            official_badge_url=None,
            generated_badge_path="assets/badges/getmcpindex-rank.svg",
            notes=(
                "Ranked by 7-day npm package download counts. Download counts include automated "
                "fetches and do not represent unique users; popularity is not a quality or safety review."
            ),
        )
    except Exception as exc:
        return SourceResult(
            source_id="getmcpindex",
            source_name="GetMCPIndex",
            source_url=GETMCPINDEX_URL,
            api_url=None,
            collection_method="structured_ld_json_and_html",
            evaluation_type="registry_popularity_index",
            status="unavailable",
            stale=False,
            error=str(exc),
            fetched_at=fetched_at,
            official_badge_url=None,
            generated_badge_path="assets/badges/getmcpindex-rank.svg",
        )


def collect_all(fetcher: Fetcher = fetch_text, timeout: float = 15.0) -> list[SourceResult]:
    """Run all external ranking and evaluation collectors."""
    return [
        collect_protocolprobe(fetcher=fetcher, timeout=timeout),
        collect_testedmcp(fetcher=fetcher, timeout=timeout),
        collect_agentrank(fetcher=fetcher, timeout=timeout),
        collect_getmcpindex(fetcher=fetcher, timeout=timeout),
    ]
