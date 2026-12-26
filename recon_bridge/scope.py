"""Scope enforcement — the heart of the authorization model.

No tool is allowed to touch a target unless that target matches an allow rule
in the engagement scope file, is not caught by a hard denylist, and the
engagement has not expired. Every tool calls ``enforce()`` before doing work.

Scope file (YAML) shape::

    engagement: "Acme Corp external assessment"
    authorized_by: "jane.doe@acme.example"      # who signed off
    expires: "2026-12-31"                         # inclusive, ISO date
    allow:
      hosts:
        - app.acme.example
        - "*.staging.acme.example"               # wildcard: one label
      cidrs:
        - 203.0.113.0/24
    deny:                                          # optional; overrides allow
      hosts:
        - admin.acme.example
      cidrs:
        - 203.0.113.1/32
    ports:                                         # optional; empty = any port
      - 80
      - 443
      - 8080

A built-in denylist (loopback, link-local, cloud metadata, RFC1918 private
space) is always applied *unless* a matching allow rule explicitly opts the
range in — this stops an operator from accidentally pointing the toolkit at
localhost, their own LAN, or a cloud metadata endpoint.
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import ipaddress
import itertools
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

# Ranges we refuse by default. An allow rule whose CIDR falls inside one of
# these opts that specific range back in (useful for authorized internal work).
_DEFAULT_DENY_NETS = [
    ipaddress.ip_network("0.0.0.0/8"),        # "this computer"; reaches localhost
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("127.0.0.0/8"),      # loopback
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("169.254.0.0/16"),   # link-local / cloud metadata
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("10.0.0.0/8"),       # RFC1918 private
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),    # shared provider space, some cloud metadata
    ipaddress.ip_network("fc00::/7"),         # unique local
]


def _parse_ip(text: str) -> ipaddress._BaseAddress | None:
    """Parse an address, or return None. An IPv4 address that is written as IPv6
    (``::ffff:10.0.0.5``) comes back as IPv4, so the IPv4 rules apply to it."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def spelled(host: str) -> str:
    """One spelling for a name: lower case, no end dot, and letters such as ä in
    the ``xn--`` form that DNS uses."""
    labels = host.lower().rstrip(".").split(".")
    try:
        return ".".join(label.encode("idna").decode("ascii") for label in labels)
    except UnicodeError:
        return host.lower()


_WILDCARD = re.compile(r"[*?\[]")
_HOST_NAME = re.compile(r"[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+")


def is_host_name(text: str) -> bool:
    """True for a full name in the ``spelled`` form, such as ``app.acme.example``."""
    return bool(_HOST_NAME.fullmatch(text)) and _parse_ip(text) is None


def _below(name: str, domain: str) -> bool:
    return name == domain or name.endswith(f".{domain}")


# A mistake in the scope file must stop the tool. If it were ignored, a
# misspelled deny rule would silently allow what it was meant to forbid.


def _section(value: Any, name: str, known: set[str]) -> dict[str, Any]:
    if value is None:
        return {}
    where = name or "The scope file"
    if not isinstance(value, dict):
        raise ScopeError(f"The scope file is wrong: {where} must have named entries: {sorted(known)}.")
    for key in value:
        if key not in known:
            full = f"{name}.{key}" if name else key
            raise ScopeError(f"The scope file has an unknown entry {full!r}. Known: {sorted(known)}.")
    return value


def _list(section: dict[str, Any], key: str, name: str) -> list[Any]:
    value = section.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise ScopeError(f"{name} must be a list. Write [{value}] or use lines that start with '-'.")
    return value


def _hosts(section: dict[str, Any], name: str) -> list[str]:
    hosts = [str(h).lower() for h in _list(section, "hosts", f"{name}.hosts")]
    for host in hosts:
        if re.search(r"[\s/:@]", host):
            raise ScopeError(
                f"{name}.hosts: {host!r} is not a host name. Leave out https://, ports and paths, "
                f"and put addresses under cidrs."
            )
    return hosts


def _networks(section: dict[str, Any], name: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    try:
        return [ipaddress.ip_network(str(c)) for c in _list(section, "cidrs", f"{name}.cidrs")]
    except ValueError as exc:
        raise ScopeError(f"{name}.cidrs: {exc}.") from exc


def _ports(data: dict[str, Any]) -> list[int]:
    ports = _list(data, "ports", "ports")
    for port in ports:
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ScopeError(f"ports: {port!r} is not a port number.")
    return ports


class ScopeError(Exception):
    """Raised when a target is out of scope, denied, or the engagement lapsed."""


@dataclass
class Scope:
    engagement: str
    authorized_by: str
    expires: _dt.date | None
    allow_hosts: list[str] = field(default_factory=list)
    allow_nets: list[ipaddress._BaseNetwork] = field(default_factory=list)
    deny_hosts: list[str] = field(default_factory=list)
    deny_nets: list[ipaddress._BaseNetwork] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)

    # ---- loading -------------------------------------------------------

    @classmethod
    def load(cls, path: Path) -> Scope:
        if not path.exists():
            raise ScopeError(
                f"No scope file at {path}. Refusing to run without an "
                f"explicit list of authorized targets. Copy examples/scope.example.yaml."
            )
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise ScopeError(f"The scope file is not valid YAML: {exc}") from exc
        data = _section(data, "", {"engagement", "authorized_by", "expires", "allow", "deny", "ports"})
        allow = _section(data.get("allow"), "allow", {"hosts", "cidrs"})
        deny = _section(data.get("deny"), "deny", {"hosts", "cidrs"})

        expires = data.get("expires")
        try:
            expires_date = _dt.date.fromisoformat(str(expires)) if expires is not None else None
        except ValueError as exc:
            raise ScopeError(f"expires must be a date like 2027-01-31, not {expires!r}.") from exc

        scope = cls(
            engagement=str(data.get("engagement", "unnamed engagement")),
            authorized_by=str(data.get("authorized_by", "UNSPECIFIED")),
            expires=expires_date,
            allow_hosts=_hosts(allow, "allow"),
            allow_nets=_networks(allow, "allow"),
            deny_hosts=_hosts(deny, "deny"),
            deny_nets=_networks(deny, "deny"),
            ports=_ports(data),
        )
        for pattern in scope.allow_hosts:
            labels = pattern.split(".")
            if _WILDCARD.search(".".join(labels[-2:])):
                raise ScopeError(
                    f"allow.hosts: {pattern!r} is too wide. Name the domain, like '*.acme.example'."
                )
        if not scope.allow_hosts and not scope.allow_nets:
            raise ScopeError(
                "Scope file has no allowed hosts or CIDRs. Nothing is in scope."
            )
        return scope

    # ---- checks --------------------------------------------------------

    def _expired(self) -> bool:
        return self.expires is not None and _dt.date.today() > self.expires

    def _net_default_denied(self, ip: ipaddress._BaseAddress) -> bool:
        """True if ip is in a built-in deny net and not *specifically* allowed.

        A protected range (loopback/private/metadata) is only opted back in by
        an allow rule that is itself a subnet of that protected range — a
        deliberate carve-out. A broad catch-all like 0.0.0.0/0 does NOT count,
        so it can never silently re-enable the metadata endpoint or localhost.
        """
        for deny_net in _DEFAULT_DENY_NETS:
            if ip not in deny_net:
                continue
            for allow_net in self.allow_nets:
                if allow_net.version != deny_net.version:
                    continue
                if ip in allow_net and allow_net.subnet_of(deny_net):
                    return False  # specific carve-out opts this range in
            return True  # in a protected range, no specific allow
        return False

    def _host_allowed(self, host: str) -> bool:
        """A wildcard covers one label: ``*.acme.example`` allows
        ``app.acme.example`` but not ``a.b.acme.example``."""
        labels = spelled(host).split(".")
        for pattern in self.allow_hosts:
            wanted = spelled(pattern).split(".")
            if len(wanted) == len(labels) and all(map(fnmatch.fnmatchcase, labels, wanted)):
                return True
        return False

    def _ip_allowed(self, ip: ipaddress._BaseAddress) -> bool:
        return any(ip in n for n in self.allow_nets)

    def _denied(self, host: str, ips: Iterable[ipaddress._BaseAddress]) -> str | None:
        """Unlike an allow rule, a deny wildcard covers every level below it."""
        for pattern in self.deny_hosts:
            if fnmatch.fnmatchcase(spelled(host), spelled(pattern)):
                return f"host {host} matches an explicit deny rule"
        for ip in ips:
            if any(ip in n for n in self.deny_nets):
                return f"{ip} matches an explicit deny rule"
            if self._net_default_denied(ip):
                return (
                    f"{ip} is in a protected range (loopback/private/metadata) "
                    f"and not explicitly allowed in scope"
                )
        return None

    def enforce(self, target: str, port: int | None = None) -> None:
        """Raise ScopeError unless ``target`` (and optional port) is authorized.

        ``target`` may be a hostname or an IP literal. Hostnames are matched
        against allow/deny host rules; IP literals against CIDR rules. DNS is
        resolved lazily by the caller when it needs to validate resolved IPs;
        here we validate what we were given plus any IPs the caller passes via
        ``resolved_ips`` is handled in enforce_resolved below.
        """
        if self._expired():
            raise ScopeError(
                f"Engagement '{self.engagement}' expired on {self.expires}. "
                f"Update the scope file's authorization before continuing."
            )

        ip_literal = _parse_ip(target)

        # Deny rules first — they always win.
        ips_to_check = [ip_literal] if ip_literal is not None else []
        reason = self._denied(target, ips_to_check)
        if reason:
            raise ScopeError(f"Target refused: {reason}.")

        # Allow check.
        if ip_literal is not None:
            allowed = self._ip_allowed(ip_literal)
        else:
            allowed = self._host_allowed(target)
        if not allowed:
            raise ScopeError(
                f"Target '{target}' is not in scope for '{self.engagement}'. "
                f"Add it to the scope file's allow list if you are authorized."
            )

        if port is not None and self.ports and port not in self.ports:
            raise ScopeError(
                f"Port {port} is outside the authorized port list for this engagement."
            )

    def allows(self, target: str, port: int | None = None) -> bool:
        """The same check as ``enforce``, as a yes or no."""
        try:
            self.enforce(target, port)
        except ScopeError:
            return False
        return True

    def enforce_resolved(
        self, target: str, resolved_ips: Iterable[str], port: int | None = None
    ) -> None:
        """Like enforce(), but also validates the IPs a hostname resolves to.

        Call this after DNS resolution so a scoped-looking hostname cannot be
        used to reach a denied or protected IP.
        """
        self.enforce(target, port)
        parsed = [ip for ip in map(_parse_ip, resolved_ips) if ip is not None]
        reason = self._denied(target, parsed)
        if reason:
            raise ScopeError(f"Target '{target}' resolves to a refused address: {reason}.")

    def outside_service(self, aliases: Iterable[str]) -> str | None:
        """The first name in a chain of aliases (CNAME records) that belongs to
        somebody else, or None. A name belongs here if it is in or below a
        domain that the scope file names."""
        own = [
            ".".join(itertools.takewhile(lambda label: not _WILDCARD.search(label), labels[::-1])).split(".")
            for labels in (spelled(pattern).split(".") for pattern in self.allow_hosts)
        ]
        domains = [".".join(labels[::-1]) for labels in own]
        for alias in map(spelled, aliases):
            if not any(_below(alias, domain) for domain in domains):
                return alias
        return None

    def enforce_aliases(self, target: str, aliases: Iterable[str]) -> None:
        """Refuse a name that leads to a denied host, or to another company's
        service that the scope file does not list by its exact name."""
        aliases = list(aliases)
        for alias in aliases:
            if self._denied(alias, []):
                raise ScopeError(f"'{target}' is another name for {alias}, which matches a deny rule.")
        service = self.outside_service(aliases)
        if service and spelled(target) not in map(spelled, self.allow_hosts):
            raise ScopeError(
                f"'{target}' points to {service}, which looks like another company's service. "
                f"A wildcard does not cover that, so nothing was sent. If you may test it, "
                f"list the exact host '{spelled(target)}' under allow.hosts."
            )

    def may_contact(self, target: str, aliases: Iterable[str]) -> bool:
        """The same check as ``enforce_aliases``, as a yes or no."""
        try:
            self.enforce_aliases(target, aliases)
        except ScopeError:
            return False
        return True

    def summary(self) -> dict:
        warnings = []
        if self.expires is None:
            warnings.append("The scope file has no 'expires' date, so the permission never ends.")
        elif self._expired():
            warnings.append(f"The permission ended on {self.expires}. Every tool refuses.")
        if self.authorized_by == "UNSPECIFIED":
            warnings.append("The scope file does not say who gave permission ('authorized_by').")
        return {
            "engagement": self.engagement,
            "authorized_by": self.authorized_by,
            "expires": self.expires.isoformat() if self.expires else None,
            "allow_hosts": self.allow_hosts,
            "allow_cidrs": [str(n) for n in self.allow_nets],
            "deny_hosts": self.deny_hosts,
            "deny_cidrs": [str(n) for n in self.deny_nets],
            "ports": self.ports or "any",
            "warnings": warnings,
        }
