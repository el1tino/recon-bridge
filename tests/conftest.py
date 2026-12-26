"""A small fake internet, so the safety tests run the real network code.

Web servers and a DNS server run on loopback addresses. A tripwire sits under
every test: it notes each address the tool tries to connect to, and blocks
anything that is not loopback. A test can then say exactly what was contacted
instead of trusting what the tool reports about itself.
"""

from __future__ import annotations

import http.server
import json
import socket
import textwrap
import threading
from dataclasses import dataclass, field

import dns.resolver
import httpx
import pytest

from recon_bridge import exposure
from recon_bridge.audit import AuditLog
from recon_bridge.config import Config
from recon_bridge.context import Context
from recon_bridge.engagement import Engagement
from recon_bridge.practice_town import NameServer, Town
from recon_bridge.ratelimit import RateLimiter
from recon_bridge.scope import Scope
from recon_bridge.tools.check_exposure import check_exposure
from recon_bridge.tools.prove_ownership import prove_ownership

# --- tripwire -----------------------------------------------------------------


@dataclass
class Network:
    """What the code under test tried to reach over TCP, in order."""

    contacted: list[tuple[str, int]] = field(default_factory=list)

    @property
    def hosts(self) -> set[str]:
        return {host for host, _ in self.contacted}


@pytest.fixture(autouse=True)
def network(monkeypatch):
    net = Network()
    real_connect = socket.socket.connect

    def connect(sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6) and sock.type & socket.SOCK_STREAM:
            net.contacted.append((address[0], address[1]))
            if not address[0].startswith("127.") and address[0] != "::1":
                raise ConnectionRefusedError(f"tripwire: blocked connection to {address[0]}")
        return real_connect(sock, address)

    monkeypatch.setattr(socket.socket, "connect", connect)
    return net


# --- DNS ----------------------------------------------------------------------


@pytest.fixture
def dns_server(monkeypatch):
    server = NameServer()
    monkeypatch.setattr(dns.resolver, "Resolver", server.resolver)

    # The computer's own resolver knows the same names. Code that connects by
    # name, without using the checked address, gets there through this door.
    real_getaddrinfo = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        name = server.end_of_chain(host.decode() if isinstance(host, bytes) else host)
        known = server.records.get((name, "A")) or server.records.get((name, "AAAA"))
        return real_getaddrinfo(known[0] if known else host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    yield server
    server.close()


# --- web servers --------------------------------------------------------------


@dataclass
class Site:
    """One web server. ``pages`` maps a path to (status, headers, body)."""

    address: str
    port: int
    pages: dict[str, tuple[int, dict[str, str], str]] = field(default_factory=dict)
    requests: list[tuple[str, dict[str, str]]] = field(default_factory=list)

    def redirect(self, path: str, to: str, status: int = 302) -> None:
        self.pages[path] = (status, {"Location": to}, "")

    def page(self, path: str, body: str = "", **headers: str) -> None:
        self.pages[path] = (200, headers, body)


@pytest.fixture
def web():
    """Start a site on a loopback address: ``web()`` or ``web("127.0.0.2")``."""
    servers = []

    def start(address: str = "127.0.0.1", ssl_context=None) -> Site:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                site.requests.append((self.path, dict(self.headers)))
                status, headers, body = site.pages.get(self.path, (404, {}, "not here"))
                payload = body.encode()
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args):
                pass

        server = http.server.ThreadingHTTPServer((address, 0), Handler)
        if ssl_context is not None:
            server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
        site = Site(address, server.server_address[1])
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        servers.append(server)
        return site

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


# --- the toolkit --------------------------------------------------------------


@dataclass
class Bench:
    """A ready Context plus an easy way to read back what it recorded."""

    ctx: Context
    audit_path: object

    def audit(self, status: str | None = None) -> list[dict]:
        if not self.audit_path.exists():
            return []
        rows = [json.loads(line) for line in self.audit_path.read_text().splitlines()]
        return [row for row in rows if status is None or row["status"] == status]


@pytest.fixture
def bench(tmp_path):
    """Build a Context from a scope file body: ``bench('''allow: ...''')``."""

    def build(scope_yaml: str, *, rate_per_min: int = 1000, dry_run: bool = False) -> Bench:
        scope_path = tmp_path / "scope.yaml"
        scope_path.write_text(textwrap.dedent(scope_yaml), encoding="utf-8")
        config = Config(
            scope_path=scope_path,
            audit_log_path=tmp_path / "audit.jsonl",
            engagement_path=tmp_path / "engagement.json",
            ownership_path=tmp_path / "ownership.json",
            rate_per_min=rate_per_min,
            dry_run=dry_run,
        )
        ctx = Context(
            config,
            Scope.load(scope_path),
            AuditLog(config.audit_log_path),
            RateLimiter(rate_per_min),
            Engagement.load(config.engagement_path),
        )
        return Bench(ctx, config.audit_log_path)

    return build


# --- a whole company to check --------------------------------------------------

ALLOW = """
    expires: "2099-01-01"
    allow:
      hosts: [{0}, "*.{0}"]
      cidrs: [127.0.0.0/8]
"""


@pytest.fixture
def town(dns_server, monkeypatch):
    made = Town(dns_server)
    monkeypatch.setattr(exposure, "ADDRESSES", made.addresses)
    monkeypatch.setattr(httpx, "get", made.certificate_log)
    yield made
    made.close()


@pytest.fixture
def proved(bench, dns_server):
    """A context with a valid DNS proof for ``domain``."""

    def make(domain="acme.example", scope=None, **options):
        b = bench(scope or ALLOW.format(domain), rate_per_min=1_000_000, **options)
        record = prove_ownership(b.ctx, domain)
        if record["status"] == "code_ready":
            dns_server.text(record["record_name"], record["record_value"])
            assert prove_ownership(b.ctx, domain)["status"] == "proved"
        return b

    return make


def run_check(b, domain="acme.example", **options):
    for _ in range(200):
        result = check_exposure(b.ctx, domain, **options)
        options = {}
        if result["status"] == "done":
            return result
    raise AssertionError("the check never finished")
