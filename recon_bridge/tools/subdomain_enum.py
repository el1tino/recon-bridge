"""Passive subdomain enumeration via Certificate Transparency logs (crt.sh).

Passive by design: it reads public CT log data rather than probing the target,
so it is low-impact. Every discovered name is checked against scope before it is
returned — names that fall outside the engagement are dropped and counted, so
the operator sees that the apex has broader attack surface without the tool
reaching outside its authorization.
"""

from __future__ import annotations

from typing import Any

import httpx

from ..context import Context
from ..outcome import gap, outcome
from ..scope import is_host_name, spelled

_CRT_SH = "https://crt.sh/"


def subdomain_enum(ctx: Context, domain: str) -> dict[str, Any]:
    # The search asks crt.sh and sends nothing to the domain itself, so permission
    # for "*.acme.example" is enough to look for names below acme.example.
    domain = spelled(domain)
    if not is_host_name(domain):
        raise ctx.refuse(
            tool="subdomain_enum", target=domain, arguments={"domain": domain},
            reason="Give one domain name, such as acme.example, without https:// or a star.",
        )
    with ctx.guard(
        tool="subdomain_enum",
        target=domain if ctx.scope.allows(domain) else f"*.{domain}",
        arguments={"domain": domain, "source": "crt.sh"},
    ) as record:
        if ctx.config.dry_run:
            record.complete({"dry_run": True})
            return {"domain": domain, "dry_run": True, "subdomains": []}

        try:
            names = _query_crtsh(domain)
        except (httpx.HTTPError, ValueError) as exc:
            why = str(exc) or type(exc).__name__
            answer = outcome(False, [gap("The certificate log service crt.sh", why)])
            record.complete({"outcome": answer["outcome"], "why": why[:200]})
            ctx.engagement.record_failure("subdomain_enum", domain, f"crt.sh: {why}")
            return {"domain": domain, **answer, "subdomains": [], "dropped_out_of_scope": 0}

        in_scope = [name for name in sorted(names) if ctx.scope.allows(name)]
        out_of_scope = len(names) - len(in_scope)

        answer = outcome(bool(in_scope), [])
        record.complete(
            {
                "outcome": answer["outcome"],
                "found_total": len(names),
                "in_scope": len(in_scope),
                "dropped_out_of_scope": out_of_scope,
            }
        )
        ctx.engagement.record_subdomains(domain, in_scope)
        return {
            "domain": domain,
            **answer,
            "source": "crt.sh (Certificate Transparency)",
            "subdomains": in_scope,
            "dropped_out_of_scope": out_of_scope,
            "note": (
                f"{out_of_scope} discovered name(s) were outside the engagement "
                f"scope and withheld." if out_of_scope else None
            ),
        }


def _query_crtsh(domain: str) -> set[str]:
    """Ask crt.sh for names under ``domain``. Raises if there is no usable answer,
    so that an outage never looks like a domain without subdomains."""
    resp = httpx.get(
        _CRT_SH,
        params={"q": f"%.{domain}", "output": "json"},
        timeout=30.0,
        # crt.sh is the only outside service we ask. Never go where it points.
        follow_redirects=False,
    )
    resp.raise_for_status()
    try:
        rows = resp.json()
    except ValueError as exc:
        raise ValueError("the answer was not the expected JSON") from exc
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("the answer was not a list of certificates")

    names: set[str] = set()
    for row in rows:
        for line in str(row.get("name_value") or "").splitlines():
            line = line.strip().lstrip("*.").lower()
            if not is_host_name(line):
                continue  # anyone can put text in a public log
            if line == domain or line.endswith(f".{domain}"):
                names.add(line)
    return names
