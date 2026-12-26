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
from urllib.parse import urlsplit

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.rrset
import httpx
import pytest

from recon_bridge import exposure, practice
from recon_bridge.audit import AuditLog
from recon_bridge.config import Config
from recon_bridge.context import Context
from recon_bridge.engagement import Engagement
from recon_bridge.practice import Answer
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


class FakeDNS:
    """A real UDP name server on loopback that answers from ``records``.

    ``records`` maps (name, type) to a list of values. ``broken`` holds names
    that get a server failure, which is what an outage looks like. A name that
    is in neither does not exist. A CNAME record is followed, as a real name
    server does, and the reply holds the whole chain.
    """

    def __init__(self):
        self.records: dict[tuple[str, str], list[str]] = {}
        self.broken: set[str] = set()
        self.queries: list[str] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def add(self, name: str, *addresses: str) -> None:
        for address in addresses:
            rtype = "AAAA" if ":" in address else "A"
            self.records.setdefault((name, rtype), []).append(address)

    def alias(self, name: str, target: str) -> None:
        self.records[(name, "CNAME")] = [target]

    def end_of_chain(self, name: str) -> str:
        while target := self.records.get((name, "CNAME")):
            name = target[0]
        return name

    def _serve(self) -> None:
        while True:
            try:
                wire, peer = self._sock.recvfrom(4096)
            except OSError:
                return
            query = dns.message.from_wire(wire)
            question = query.question[0]
            name = question.name.to_text(omit_final_dot=True).lower()
            rtype = dns.rdatatype.to_text(question.rdtype)
            self.queries.append(name)
            reply = dns.message.make_response(query)
            reply.flags |= dns.flags.RA
            if name in self.broken:
                reply.set_rcode(dns.rcode.SERVFAIL)
            else:
                while rtype != "CNAME" and (target := self.records.get((name, "CNAME"))):
                    reply.answer.append(dns.rrset.from_text(name + ".", 60, "IN", "CNAME", target[0] + "."))
                    name = target[0]
                if values := self.records.get((name, rtype)):
                    if rtype == "CNAME":
                        values = [f"{values[0]}."]
                    reply.answer.append(dns.rrset.from_text(name + ".", 60, "IN", rtype, *values))
                elif not any(known == name for known, _ in self.records):
                    reply.set_rcode(dns.rcode.NXDOMAIN)
            self._sock.sendto(reply.to_wire(), peer)

    def close(self) -> None:
        self._sock.close()


@pytest.fixture
def dns_server(monkeypatch):
    server = FakeDNS()
    real_resolver = dns.resolver.Resolver

    def resolver(*_args, **_kwargs):
        made = real_resolver(configure=False)
        made.nameservers = ["127.0.0.1"]
        made.port = server.port
        return made

    monkeypatch.setattr(dns.resolver, "Resolver", resolver)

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


class Town:
    """All sites of a company on one local web server, told apart by host name."""

    def __init__(self, dns_server, monkeypatch):
        self.sites: dict[str, practice.Site] = {}
        self.requests: list[tuple[str, str, str, dict]] = []  # method, host, path, headers
        self.certificates: object = []
        self._dns = dns_server
        town = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self):
                host = self.headers["Host"].split(":")[0]
                town.requests.append((self.command, host, self.path, dict(self.headers)))
                site = town.sites[host]
                answer = site(self.path) if callable(site) else site.get(self.path, Answer("no", 404))
                body = answer.body.encode() if isinstance(answer.body, str) else answer.body
                self.send_response_only(answer.status)
                headers = dict(answer.headers)
                if headers.get("Location", "").startswith("http://"):  # keep to our own port
                    parts = urlsplit(headers["Location"])
                    headers["Location"] = f"http://{parts.hostname}:{town.port}{parts.path}"
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = _answer

            def version_string(self):
                return "practice"

            def log_message(self, *_args):
                pass

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, args=(0.01,), daemon=True).start()
        monkeypatch.setattr(exposure, "ADDRESSES", (f"http://{{host}}:{self.port}",))
        monkeypatch.setattr(httpx, "get", self._certificate_log)

    def move_in(self, company: dict) -> None:
        self.sites.update(company)
        for host in company:
            self._dns.add(host, "127.0.0.1")
        self.certificates = [{"name_value": host} for host in self.sites]

    def _certificate_log(self, url, **_options):
        assert httpx.URL(url).host == "crt.sh"
        if isinstance(self.certificates, Exception):
            raise self.certificates
        return httpx.Response(200, json=self.certificates, request=httpx.Request("GET", url))

    def paths(self, host: str) -> list[str]:
        return [path for _, h, path, _ in self.requests if h == host]

    def close(self):
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def town(dns_server, monkeypatch):
    made = Town(dns_server, monkeypatch)
    yield made
    made.close()


@pytest.fixture
def proved(bench, dns_server):
    """A context with a valid DNS proof for ``domain``."""

    def make(domain="acme.example", scope=None, **options):
        b = bench(scope or ALLOW.format(domain), rate_per_min=1_000_000, **options)
        record = prove_ownership(b.ctx, domain)
        if record["status"] == "code_ready":
            dns_server.records[(record["record_name"], "TXT")] = [f'"{record["record_value"]}"']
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
