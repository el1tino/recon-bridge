"""HTTP(S) fingerprint — a polite GET to read response metadata.

Collects status, server banner, security headers, title, and a few technology
hints from response headers. No crawling, no fuzzing. Redirects are followed
only while they stay in scope; see ``recon_bridge/fetch.py`` for how.
"""

from __future__ import annotations

import re
from typing import Any

from ..context import Context
from ..fetch import fetch
from ..leaks import without_keys
from ..outcome import gap, outcome

_SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _short(text: str | None) -> str | None:
    # The keys first: a key that is cut in two is not recognised any more.
    return without_keys(text or "").strip()[:200] or None


def http_fingerprint(ctx: Context, url: str) -> dict[str, Any]:
    page = fetch(ctx, tool="http_fingerprint", url=url)
    if page is None:
        return {"url": url, "dry_run": True}

    if page.problem:
        gaps = [] if page.no_server else [gap(page.url, page.problem)]
        if gaps:
            ctx.engagement.record_failure("http_fingerprint", page.asked_host, page.problem)
        else:
            ctx.engagement.record_http(page.asked_host, {"reachable": False})
        return {
            "url": page.url,
            **outcome(False, gaps),
            "reachable": False,
            "error": page.problem,
            "redirect_chain": page.redirects,
            "redirect_stopped": None,
        }

    # A redirect that was not followed says nothing about the page behind it.
    seen = page.stopped is None
    title_match = _TITLE_RE.search(page.text[:20000]) if seen else None
    gaps = [] if seen else [gap(f"The page at {page.stopped['to']}", page.stopped["why"])]
    result = {
        "url": page.url,
        **outcome(True, gaps),
        "final_status": page.status,
        "reachable": True,
        "server": _short(page.headers.get("server")),
        "powered_by": _short(page.headers.get("x-powered-by")),
        "title": _short(title_match.group(1)) if title_match else None,
        "security_headers_present": (
            [h for h in _SECURITY_HEADERS if h in page.headers] if seen else None
        ),
        "security_headers_missing": (
            [h for h in _SECURITY_HEADERS if h not in page.headers] if seen else None
        ),
        "redirect_chain": page.redirects,
        "redirect_stopped": page.stopped,
    }
    ctx.engagement.record_http(page.asked_host, result, seen_on=page.host)
    if not seen:
        ctx.engagement.record_failure(
            "http_fingerprint",
            page.asked_host,
            f"It redirects to {page.stopped['to']}, which was not followed. {page.stopped['why']}",
        )
    return result
