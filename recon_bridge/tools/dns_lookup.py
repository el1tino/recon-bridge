"""DNS lookup — pure Python, no external binary required.

Returns common record types for a host. Scope is enforced on the host (and on
the addresses it resolves to) before any query runs.
"""

from __future__ import annotations

from typing import Any

import dns.exception
import dns.resolver

from ..context import Context
from ..lookup import why_failed
from ..outcome import COULD_NOT_CHECK, gap, outcome

_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


def dns_lookup(ctx: Context, host: str, record_types: list[str] | None = None) -> dict[str, Any]:
    types = record_types or _RECORD_TYPES

    with ctx.guard(
        tool="dns_lookup",
        target=host,
        arguments={"host": host, "record_types": types},
        resolve=True,
        dns_only=True,
    ) as record:
        host = record.target
        ips = record.addresses.found
        if ctx.config.dry_run:
            record.complete({"dry_run": True})
            return {"host": host, "dry_run": True, "records": {}}

        resolver = dns.resolver.Resolver()
        resolver.lifetime = 5.0
        records: dict[str, list[str]] = {}
        gaps: list[dict[str, str]] = []
        aliases = record.addresses.aliases
        exists = True
        for rtype in types:
            try:
                records[rtype] = [str(a) for a in resolver.resolve(host, rtype)]
            except dns.resolver.NoAnswer:
                continue
            except dns.resolver.NXDOMAIN:
                if aliases:
                    continue  # this name exists; the one it points to does not
                exists = False
                break
            except dns.exception.DNSException as exc:
                gaps.append(gap(f"{rtype} records of {host}", why_failed(exc)))

        answer = outcome(bool(records), gaps)
        record.complete({"outcome": answer["outcome"], "record_types_found": list(records)})
        if answer["outcome"] == COULD_NOT_CHECK:
            ctx.engagement.record_failure("dns_lookup", host, gaps[0]["why"])
        else:
            ctx.engagement.record_dns(host, ips, list(records), aliases)
        return {
            "host": host,
            **answer,
            "exists": exists,
            "resolved_ips": ips,
            "points_to": aliases,
            "outside_service": ctx.scope.outside_service(aliases),
            "records": records,
        }
