"""HTTP helpers for ranking collectors."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Callable

DEFAULT_USER_AGENT = "mcp-behave-ranking-tracker/1.0 (+https://github.com/navid72m/mcp-behave)"
Fetcher = Callable[[str, float], str]


def fetch_text(url: str, timeout: float = 15.0) -> str:
    """Fetch a URL and return decoded UTF-8 text."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "application/json, text/html, text/plain;q=0.9, */*;q=0.8",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def fetch_json(url: str, fetcher: Fetcher = fetch_text, timeout: float = 15.0) -> Any:
    """Fetch a URL and parse its response as JSON."""
    raw = fetcher(url, timeout)
    return json.loads(raw)
