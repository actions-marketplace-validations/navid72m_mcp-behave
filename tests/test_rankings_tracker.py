"""Unit tests for the automated external ranking and evaluation tracker."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from scripts.rankings.badges import generate_badges, render_flat_badge
from scripts.rankings.collectors import (
    AGENTRANK_API,
    AGENTRANK_URL,
    GETMCPINDEX_AI_JSON,
    GETMCPINDEX_URL,
    PROTOCOLPROBE_API,
    TESTEDMCP_LLMS,
    TESTEDMCP_URL,
    collect_agentrank,
    collect_getmcpindex,
    collect_protocolprobe,
    collect_testedmcp,
)
from scripts.rankings.models import SourceResult
from scripts.rankings.normalizer import (
    append_history,
    compute_percentile,
    has_meaningful_changes,
    merge_with_previous,
)
from scripts.rankings.render import (
    BEGIN_MARKER,
    END_MARKER,
    render_rankings_doc,
    update_readme,
)


def _mock_fetcher(responses: dict[str, str | Exception]):
    def _fetch(url: str, timeout: float = 15.0) -> str:
        val = responses.get(url)
        if val is None:
            raise RuntimeError(f"Unexpected URL: {url}")
        if isinstance(val, Exception):
            raise val
        return val

    return _fetch


def test_compute_percentile_valid_and_edge_cases():
    pct, top = compute_percentile(1, 100)
    assert pct == 99.0
    assert top == 1.0

    pct, top = compute_percentile(620, 26107)
    assert pct == 97.63
    assert top == 2.37

    pct, top = compute_percentile(100, 100)
    assert pct == 0.0
    assert top == 100.0

    assert compute_percentile(None, 100) == (None, None)
    assert compute_percentile(1, None) == (None, None)
    assert compute_percentile(0, 100) == (None, None)
    assert compute_percentile(1, 0) == (None, None)
    assert compute_percentile(101, 100) == (None, None)


def test_collect_protocolprobe_official_api():
    payload = {
        "server": {
            "name": "io.github.navid72m/mcp-behave",
            "version": "0.8.0",
            "page": "https://protocolprobe.com/mcp/servers/io.github.navid72m/mcp-behave",
            "asOf": {"registry": "2026-12-07T12:39:01.351Z"},
            "recordChecks": {"met": 9, "of": 9},
            "ranks": {
                "downloads": {"rank": 620, "of": 26107, "value": 6482},
                "allChecks": {"rank": 182, "of": 2227, "value": 6482},
            },
        }
    }
    res = collect_protocolprobe(
        fetcher=_mock_fetcher({PROTOCOLPROBE_API: json.dumps(payload)})
    )
    assert res.status == "ok"
    assert res.stale is False
    assert res.score == 9.0
    assert res.score_max == 9.0
    assert res.score_label == "9/9 record checks met"
    assert res.rank == 620
    assert res.total_population == 26107
    assert res.percentile == 97.63
    assert res.top_percent == 2.37
    assert res.test_version == "0.8.0"
    assert res.measurement_date == "2026-12-07T12:39:01.351Z"
    assert res.methodology_label
    assert res.measurement_window
    assert len(res.sub_rankings) == 2


def test_collect_testedmcp_security_category_and_optional_llms():
    html = """
    <html><head>
    <script type="application/ld+json">
    {
      "@context": "https://schema.org",
      "@type": "SoftwareApplication",
      "name": "mcp-behave",
      "softwareVersion": "0.4.2",
      "dateModified": "2026-11-20",
      "review": {
        "@type": "Review",
        "datePublished": "2026-11-20",
        "reviewRating": {"@type": "Rating", "ratingValue": 100, "bestRating": 100}
      }
    }
    </script>
    </head><body>
    <p>Low-token sort #13 of 69 in Security · #104 of 1219 overall</p>
    </body></html>
    """
    res = collect_testedmcp(
        fetcher=_mock_fetcher(
            {
                TESTEDMCP_URL: html,
                TESTEDMCP_LLMS: "Servers tested: 4677; listed: 4676; test dates: 2026-10-27.",
            }
        )
    )
    assert res.status == "ok"
    assert res.score == 100.0
    assert res.score_max == 100.0
    assert res.score_label == "100/100"
    assert res.rank == 13
    assert res.total_population == 69
    assert res.percentile == 81.16
    assert res.top_percent == 18.84
    assert res.test_version == "0.4.2"
    assert res.measurement_date == "2026-11-20"
    assert any(sr.name == "low_token_overall" and sr.rank == 104 and sr.total_population == 1219 for sr in res.sub_rankings)
    assert any(sr.name == "listed_servers_catalog" and sr.total_population == 4676 for sr in res.sub_rankings)

    # Graceful when llms.txt fails
    res_no_llms = collect_testedmcp(
        fetcher=_mock_fetcher(
            {
                TESTEDMCP_URL: html,
                TESTEDMCP_LLMS: RuntimeError("timeout"),
            }
        )
    )
    assert res_no_llms.status == "ok"
    assert res_no_llms.rank == 13
    assert res_no_llms.total_population == 69


def test_collect_agentrank_api_and_population_consistency():
    api_payload = {
        "score": 53.2,
        "rank": 17351,
        "raw": {"lastCommitAt": "2026-12-12T07:16:53Z"},
    }
    html = """
    <html><head>
    <script type="application/ld+json">
    {"@type": "SoftwareApplication", "dateModified": "2026-12-12T07:16:53Z"}
    </script>
    </head><body><p>Ranked #17351 out of 24850 indexed tools.</p></body></html>
    """
    res = collect_agentrank(
        fetcher=_mock_fetcher(
            {
                AGENTRANK_API: json.dumps(api_payload),
                AGENTRANK_URL: html,
            }
        )
    )
    assert res.status == "ok"
    assert res.score == 53.2
    assert res.rank == 17351
    assert res.total_population == 24850
    assert res.percentile == 30.18
    assert res.top_percent == 69.82

    # If HTML rank mismatches API rank, denominator is not paired
    mismatched_html = "<p>Ranked #6422 out of 12000 indexed tools.</p>"
    res_mismatch = collect_agentrank(
        fetcher=_mock_fetcher(
            {
                AGENTRANK_API: json.dumps(api_payload),
                AGENTRANK_URL: mismatched_html,
            }
        )
    )
    assert res_mismatch.status == "ok"
    assert res_mismatch.rank == 17351
    assert res_mismatch.total_population is None


def test_collect_getmcpindex_ld_json_and_html():
    html = """
    <html><head>
    <script type="application/ld+json">
    [{"@type": "SoftwareApplication", "softwareVersion": "0.8.0", "dateModified": "2026-12-06T15:25:06Z"}]
    </script>
    </head><body>
    <p>431 npm / week · #1023 of 3,179 by weekly npm installs</p>
    <p>summed into seven-day weeks ending 2026-12-10.</p>
    </body></html>
    """
    ai_json = {"counts": {"listedServers": 39803}}
    res = collect_getmcpindex(
        fetcher=_mock_fetcher(
            {
                GETMCPINDEX_URL: html,
                GETMCPINDEX_AI_JSON: json.dumps(ai_json),
            }
        )
    )
    assert res.status == "ok"
    assert res.rank == 1023
    assert res.total_population == 3179
    assert res.percentile == 67.82
    assert res.top_percent == 32.18
    assert res.score == 431.0
    assert res.score_label == "431 npm/wk"
    assert res.test_version == "0.8.0"
    assert res.measurement_date == "2026-12-10"


def test_malformed_external_responses_and_failure_recovery():
    # Malformed JSON from ProtocolProbe / AgentRank
    pp_bad = collect_protocolprobe(fetcher=_mock_fetcher({PROTOCOLPROBE_API: "{not-json"}))
    assert pp_bad.status == "unavailable"
    assert pp_bad.error

    ar_bad = collect_agentrank(fetcher=_mock_fetcher({AGENTRANK_API: json.dumps({"score": 50})}))
    assert ar_bad.status == "unavailable"

    # Missing JSON-LD on TestedMCP
    tm_bad = collect_testedmcp(fetcher=_mock_fetcher({TESTEDMCP_URL: "<html><body>no ld+json</body></html>"}))
    assert tm_bad.status == "unavailable"

    # Missing ranking text on GetMCPIndex
    gm_bad = collect_getmcpindex(fetcher=_mock_fetcher({GETMCPINDEX_URL: "<html><body>no rank</body></html>"}))
    assert gm_bad.status == "unavailable"


def test_stale_data_preservation_and_meaningful_changes(tmp_path: Path):
    ok_src = SourceResult(
        source_id="protocolprobe",
        source_name="ProtocolProbe",
        source_url="https://protocolprobe.com/mcp/servers/io.github.navid72m/mcp-behave",
        api_url=PROTOCOLPROBE_API,
        collection_method="official_api",
        evaluation_type="registry_record_checks_and_downloads",
        methodology_label="Public-record checks (9/9) + cumulative package downloads",
        measurement_window="Cumulative snapshot as of 2026-12-07",
        status="ok",
        stale=False,
        score=9.0,
        score_max=9.0,
        score_label="9/9 record checks met",
        rank=620,
        total_population=26107,
        percentile=97.63,
        top_percent=2.37,
        test_version="0.8.0",
        measurement_date="2026-12-07",
        generated_badge_path="assets/badges/protocolprobe-rank.svg",
    )
    first = merge_with_previous([ok_src], None, fetched_at="2026-12-09T00:00:00Z")
    same_later = merge_with_previous([ok_src], first, fetched_at="2026-12-10T00:00:00Z")
    assert has_meaningful_changes(first, same_later) is False

    # Now ProtocolProbe fails, and GetMCPIndex fails with no prior history
    pp_fail = SourceResult(
        source_id="protocolprobe",
        source_name="ProtocolProbe",
        source_url="https://protocolprobe.com/mcp/servers/io.github.navid72m/mcp-behave",
        api_url=PROTOCOLPROBE_API,
        collection_method="official_api",
        evaluation_type="registry_record_checks_and_downloads",
        status="unavailable",
        stale=False,
        error="HTTP 503",
    )
    gm_fail = SourceResult(
        source_id="getmcpindex",
        source_name="GetMCPIndex",
        source_url=GETMCPINDEX_URL,
        api_url=None,
        collection_method="structured_ld_json_and_html",
        evaluation_type="registry_popularity_index",
        status="unavailable",
        stale=False,
        error="HTTP 502",
    )
    second = merge_with_previous([pp_fail, gm_fail], first, fetched_at="2026-12-16T00:00:00Z")
    assert has_meaningful_changes(first, second) is True
    assert second["summary"]["stale_count"] == 1
    assert second["summary"]["unavailable_count"] == 1

    preserved_pp = second["sources"]["protocolprobe"]
    assert preserved_pp["status"] == "stale"
    assert preserved_pp["stale"] is True
    assert preserved_pp["rank"] == 620
    assert preserved_pp["last_verified_at"] == "2026-12-09T00:00:00Z"
    assert preserved_pp["fetched_at"] == "2026-12-16T00:00:00Z"

    # Subsequent run where ProtocolProbe recovers
    recovered = merge_with_previous([ok_src, gm_fail], second, fetched_at="2026-12-17T00:00:00Z")
    assert recovered["sources"]["protocolprobe"]["status"] == "ok"
    assert recovered["sources"]["protocolprobe"]["stale"] is False
    assert has_meaningful_changes(second, recovered) is True

    history_file = tmp_path / "ranking-history.jsonl"
    append_history(history_file, second)
    lines = history_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["summary"]["stale_count"] == 1


def test_svg_badge_generation_and_xml_validity(tmp_path: Path):
    svg = render_flat_badge("Test & <Badge>", "#1 / 100")
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert "Test &amp; &lt;Badge&gt;" in svg

    normalized = {
        "sources": {
            "protocolprobe": {"status": "ok", "rank": 620, "total_population": 26107, "top_percent": 2.37},
            "agentrank": {"status": "stale", "rank": 17351, "total_population": 24850, "top_percent": 69.82},
            "getmcpindex": {"status": "unavailable", "rank": None, "total_population": None, "top_percent": None},
        }
    }
    paths = generate_badges(normalized, tmp_path)
    assert len(paths) == 3
    for p in paths:
        ET.fromstring(p.read_text(encoding="utf-8"))

    assert "(stale)" in (tmp_path / "agentrank-rank.svg").read_text(encoding="utf-8")
    assert "unavailable" in (tmp_path / "getmcpindex-rank.svg").read_text(encoding="utf-8")


def test_readme_three_badges_source_confirmed_and_docs_generation(tmp_path: Path):
    readme = tmp_path / "README.md"
    original_header = '<img src="https://img.shields.io/pypi/v/mcp-behave" alt="PyPI version" />\n\n## Existing\nKeep me.\n\n'
    readme.write_text(original_header + "## Contributing and license\nMIT\n", encoding="utf-8")

    normalized = {
        "generated_at": "2026-12-16T08:00:00Z",
        "summary": {"total_sources": 4, "ok_count": 4, "stale_count": 0, "unavailable_count": 0},
        "sources": {
            "protocolprobe": {
                "source_id": "protocolprobe",
                "source_name": "ProtocolProbe",
                "source_url": "https://protocolprobe.com/mcp/servers/io.github.navid72m/mcp-behave",
                "collection_method": "official_api",
                "methodology_label": "Public-record checks (9/9) + cumulative package downloads",
                "measurement_window": "Cumulative snapshot as of 2026-12-07",
                "status": "ok",
                "stale": False,
                "score_label": "9/9 record checks met",
                "rank": 620,
                "total_population": 26107,
                "percentile": 97.63,
                "top_percent": 2.37,
                "test_version": "0.8.0",
                "measurement_date": "2026-12-07T12:39:01Z",
                "fetched_at": "2026-12-16T08:00:00Z",
                "official_badge_url": "https://protocolprobe.com/api/v1/badge/io.github.navid72m/mcp-behave",
                "generated_badge_path": "assets/badges/protocolprobe-rank.svg",
            },
            "testedmcp": {
                "source_id": "testedmcp",
                "source_name": "TestedMCP",
                "source_url": "https://testedmcp.com/tools/mcp-behave/",
                "collection_method": "structured_ld_json",
                "methodology_label": "Automated install/handshake/docs/maintenance/license score + Security low-token rank",
                "measurement_window": "Point-in-time test (2026-11-20)",
                "status": "ok",
                "stale": False,
                "score_label": "100/100",
                "rank": 13,
                "total_population": 69,
                "percentile": 81.16,
                "top_percent": 18.84,
                "test_version": "0.4.2",
                "measurement_date": "2026-11-20",
                "fetched_at": "2026-12-16T08:00:00Z",
                "official_badge_url": "https://testedmcp.com/badge/mcp-behave.svg",
            },
            "agentrank": {
                "source_id": "agentrank",
                "source_name": "AgentRank",
                "source_url": "https://agentrank-ai.com/tool/navid72m--mcp-behave/",
                "collection_method": "official_api_and_ld_json",
                "methodology_label": "Weighted GitHub & ecosystem signal composite (0-100)",
                "measurement_window": "Rolling GitHub snapshot (2026-12-12)",
                "status": "ok",
                "stale": False,
                "score_label": "53.2/100",
                "rank": 17351,
                "total_population": 24850,
                "percentile": 30.18,
                "top_percent": 69.82,
                "test_version": None,
                "measurement_date": "2026-12-12T07:16:53Z",
                "fetched_at": "2026-12-16T08:00:00Z",
                "official_badge_url": "https://agentrank-ai.com/api/v1/badge/navid72m--mcp-behave",
            },
            "getmcpindex": {
                "source_id": "getmcpindex",
                "source_name": "GetMCPIndex",
                "source_url": "https://getmcpindex.com/s/io-github-navid72m-mcp-behave",
                "collection_method": "structured_ld_json_and_html",
                "methodology_label": "7-day npm package download count",
                "measurement_window": "7-day window ending 2026-12-10",
                "status": "ok",
                "stale": False,
                "score_label": "431 npm/wk",
                "rank": 1023,
                "total_population": 3179,
                "percentile": 67.82,
                "top_percent": 32.18,
                "test_version": "0.8.0",
                "measurement_date": "2026-12-10",
                "fetched_at": "2026-12-16T08:00:00Z",
            },
        },
    }

    update_readme(readme, normalized)
    first_content = readme.read_text(encoding="utf-8")
    assert "https://img.shields.io/pypi/v/mcp-behave" in first_content
    assert "Keep me." in first_content
    assert BEGIN_MARKER in first_content
    assert END_MARKER in first_content
    assert "Source confirmed" in first_content
    assert "Verified" not in first_content.split(BEGIN_MARKER)[1]
    assert "Top 2.4%" in first_content
    assert "Top 18.8%" in first_content

    # Exactly 3 badges inside the managed README section
    managed = first_content.split(BEGIN_MARKER)[1].split(END_MARKER)[0]
    assert managed.count("<img src=") == 3

    # Idempotent update
    update_readme(readme, normalized)
    assert readme.read_text(encoding="utf-8") == first_content

    history_path = tmp_path / "ranking-history.jsonl"
    append_history(history_path, normalized)
    doc = render_rankings_doc(normalized, history_path)
    assert "# External Rankings & Evaluations" in doc
    assert "Notable Ranking Movements & Discrepancies" in doc
    assert "#6,422" in doc
    assert "#17,351" in doc
