"""Find the addresses behind a name, and say clearly when that did not work.

"This name has no address" and "we could not ask" are different answers. The
first is a fact about the target. The second means nothing was learned, so
nobody may act as if the name had been checked.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

import dns.exception
import dns.message
import dns.resolver


@dataclass
class Addresses:
    """The addresses a name points to, and what went wrong while asking."""

    found: list[str] = field(default_factory=list)
    # The names it goes through on the way, when it is an alias (CNAME).
    aliases: list[str] = field(default_factory=list)
    exists: bool = True
    problems: list[str] = field(default_factory=list)

    @property
    def why_empty(self) -> str:
        if self.problems:
            return "the address could not be looked up: " + "; ".join(self.problems)
        if not self.exists and self.aliases:
            return f"it points to {self.aliases[-1]}, which does not exist"
        if not self.exists:
            return "the name does not exist"
        return "the name has no address"


def why_failed(exc: dns.exception.DNSException) -> str:
    """Our own words. The text of the library names the name server that you use,
    and a report is made to be shared."""
    if isinstance(exc, dns.exception.Timeout):
        return "the name server did not answer in time"
    if isinstance(exc, dns.resolver.NoNameservers):
        return "the name server gave an error"
    return f"the lookup did not work ({type(exc).__name__})"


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
            answer = resolver.resolve(host, rtype)
            result.found.extend(map(str, answer))
            replies = [answer.response]
        except dns.resolver.NoAnswer as exc:
            replies = [exc.kwargs["response"]]
        except dns.resolver.NXDOMAIN as exc:
            result.exists = False
            replies = list(exc.kwargs["responses"].values())
        except dns.exception.DNSException as exc:
            result.problems.append(f"{rtype}: {why_failed(exc)}")
            continue
        for reply in replies:
            for alias in _aliases(reply):
                if alias not in result.aliases:
                    result.aliases.append(alias)
        if not result.exists:
            break
    return result


def _aliases(reply: dns.message.QueryMessage) -> list[str]:
    chain = reply.resolve_chaining().cnames
    return [link[0].target.to_text(omit_final_dot=True).lower() for link in chain]


@dataclass
class Text:
    """The TXT records of one name."""

    found: list[str] = field(default_factory=list)
    alias: bool = False
    problem: str | None = None


def lookup_text(name: str, timeout: float = 5.0) -> Text:
    """Look up the TXT records of ``name``. Records behind an alias are not returned."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    try:
        answer = resolver.resolve(name, "TXT")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return Text()
    except dns.exception.DNSException as exc:
        return Text(problem=why_failed(exc))
    if answer.chaining_result.cnames:
        return Text(alias=True)
    # A long record comes in parts that belong together.
    return Text(found=[b"".join(record.strings).decode("utf-8", errors="replace") for record in answer])
