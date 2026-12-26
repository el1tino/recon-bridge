"""Find the addresses behind a name, and say clearly when that did not work.

"This name has no address" and "we could not ask" are different answers. The
first is a fact about the target. The second means nothing was learned, so
nobody may act as if the name had been checked.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

import dns.exception
import dns.resolver


@dataclass
class Addresses:
    """The addresses a name points to, and what went wrong while asking."""

    found: list[str] = field(default_factory=list)
    exists: bool = True
    problems: list[str] = field(default_factory=list)

    @property
    def why_empty(self) -> str:
        if self.problems:
            return "the address could not be looked up: " + "; ".join(self.problems)
        if not self.exists:
            return "the name does not exist"
        return "the name has no address"


def lookup_addresses(host: str, timeout: float = 5.0) -> Addresses:
    """Look up the A and AAAA records of ``host``. An IP address is its own answer."""
    try:
        return Addresses(found=[str(ipaddress.ip_address(host))])
    except ValueError:
        pass

    result = Addresses()
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    for rtype in ("A", "AAAA"):
        try:
            result.found.extend(str(answer) for answer in resolver.resolve(host, rtype))
        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NXDOMAIN:
            result.exists = False
            break
        except dns.exception.DNSException as exc:
            result.problems.append(f"{rtype}: {exc}")
    return result
