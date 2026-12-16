"""Clean SVG badge generator for rankings without official ranking badges."""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any


def _estimate_text_width(text: str) -> int:
    """Estimate pixel width for 11px Verdana/DejaVu Sans badge text."""
    return max(24, int(round(len(text) * 6.6)) + 12)


def render_flat_badge(
    label: str,
    value: str,
    color: str = "#2f6aa8",
    label_color: str = "#3a3f47",
) -> str:
    """Render a clean, accessible flat SVG badge."""
    left_w = _estimate_text_width(label)
    right_w = _estimate_text_width(value)
    total_w = left_w + right_w

    esc_label = escape(label)
    esc_value = escape(value)
    aria = escape(f"{label}: {value}")

    left_x = left_w / 2.0
    right_x = left_w + (right_w / 2.0)

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" '
        f'role="img" aria-label="{aria}">\n'
        f"  <title>{aria}</title>\n"
        f'  <linearGradient id="s" x2="0" y2="100%">\n'
        f'    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>\n'
        f'    <stop offset="1" stop-opacity=".1"/>\n'
        f"  </linearGradient>\n"
        f'  <clipPath id="r">\n'
        f'    <rect width="{total_w}" height="20" rx="3" fill="#fff"/>\n'
        f"  </clipPath>\n"
        f'  <g clip-path="url(#r)">\n'
        f'    <rect width="{left_w}" height="20" fill="{escape(label_color)}"/>\n'
        f'    <rect x="{left_w}" width="{right_w}" height="20" fill="{escape(color)}"/>\n'
        f'    <rect width="{total_w}" height="20" fill="url(#s)"/>\n'
        f"  </g>\n"
        f'  <g fill="#fff" text-anchor="middle" '
        f'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">\n'
        f'    <text x="{left_x:.1f}" y="14" fill="#010101" fill-opacity=".3">{esc_label}</text>\n'
        f'    <text x="{left_x:.1f}" y="13.5">{esc_label}</text>\n'
        f'    <text x="{right_x:.1f}" y="14" fill="#010101" fill-opacity=".3">{esc_value}</text>\n'
        f'    <text x="{right_x:.1f}" y="13.5">{esc_value}</text>\n'
        f"  </g>\n"
        f"</svg>\n"
    )


def _format_rank_value(source_data: dict[str, Any], suffix: str = "") -> tuple[str, str]:
    """Format badge value text and color based on status and rank/population."""
    status = source_data.get("status", "unavailable")
    rank = source_data.get("rank")
    total = source_data.get("total_population")
    top_pct = source_data.get("top_percent")

    if status == "unavailable" or rank is None:
        return "unavailable", "#6b7280"

    rank_str = f"#{rank:,}"
    if total is not None:
        rank_str = f"{rank_str} / {total:,}"
    if top_pct is not None:
        rank_str = f"{rank_str} (Top {top_pct:.1f}%)"
    if suffix:
        rank_str = f"{rank_str} {suffix}"

    if status == "stale":
        return f"{rank_str} (stale)", "#b45309"

    if top_pct is not None and top_pct <= 10.0:
        color = "#15803d"
    elif top_pct is not None and top_pct <= 40.0:
        color = "#2f6aa8"
    else:
        color = "#4b5563"
    return rank_str, color


def generate_badges(normalized: dict[str, Any], badges_dir: Path) -> list[Path]:
    """Generate SVG badges for rankings that do not have official ranking badges."""
    badges_dir.mkdir(parents=True, exist_ok=True)
    sources = normalized.get("sources") or {}
    generated: list[Path] = []

    specs = [
        ("protocolprobe", "protocolprobe-rank.svg", "ProtocolProbe Downloads", ""),
        ("agentrank", "agentrank-rank.svg", "AgentRank Rank", ""),
        ("getmcpindex", "getmcpindex-rank.svg", "GetMCPIndex npm", ""),
    ]

    for source_id, filename, label, suffix in specs:
        sdata = sources.get(source_id)
        if not sdata:
            continue
        value, color = _format_rank_value(sdata, suffix=suffix)
        svg = render_flat_badge(label=label, value=value, color=color)
        out_path = badges_dir / filename
        out_path.write_text(svg, encoding="utf-8")
        generated.append(out_path)

    return generated
