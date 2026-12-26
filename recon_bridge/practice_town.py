"""Open the made-up companies of ``practice`` on this computer.

A small name server and a web server run on the address 127.0.0.1, which never
leaves the computer. The demo and the tests use them, so both run the real
network code of recon-bridge.
"""

from __future__ import annotations

import http.server
import os
import socket
import socketserver
import threading
from typing import Any
from urllib.parse import urlsplit

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.rrset
import httpx

from .practice import Answer, Site

HERE = "127.0.0.1"
_Resolver = dns.resolver.Resolver


class NameServer:
    """A real UDP name server that answers from ``records``.

    ``records`` maps (name, type) to a list of values. ``broken`` holds names
    that get a server failure, which is what an outage looks like. A name that
    is in neither does not exist. A CNAME record is followed, as a real name
    server does, and the reply holds the whole chain.
    """

    def __init__(self) -> None:
        self.records: dict[tuple[str, str], list[str]] = {}
        self.broken: set[str] = set()
        self.queries: list[str] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((HERE, 0))
        self.port = self._sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def resolver(self, *_args: Any, **_kwargs: Any) -> dns.resolver.Resolver:
        """A resolver that asks only this server. Use it in place of
        ``dns.resolver.Resolver``."""
        made = _Resolver(configure=False)
        made.nameservers = [HERE]
        made.port = self.port
        return made

    def add(self, name: str, *addresses: str) -> None:
        for address in addresses:
            rtype = "AAAA" if ":" in address else "A"
            self.records.setdefault((name, rtype), []).append(address)

    def alias(self, name: str, target: str) -> None:
        self.records[(name, "CNAME")] = [target]

    def text(self, name: str, value: str) -> None:
        self.records[(name, "TXT")] = [f'"{value}"']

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


class _WebServer(socketserver.ThreadingTCPServer):
    # Not http.server.HTTPServer: that one looks up its own name when it starts,
    # and such a question can leave this computer.
    daemon_threads = True
    allow_reuse_address = os.name == "posix"


class Town:
    """All websites of a company on one web server, told apart by host name."""

    def __init__(self, names: NameServer, port: int = 0) -> None:
        self.sites: dict[str, Site] = {}
        self.requests: list[tuple[str, str, str, dict[str, str]]] = []  # method, host, path, headers
        self.certificates: Any = []
        self.names = names
        town = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self) -> None:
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

            def log_message(self, *_args: Any) -> None:
                pass

        self._server = _WebServer((HERE, port), Handler)
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, args=(0.01,), daemon=True).start()

    @property
    def addresses(self) -> tuple[str]:
        """What ``exposure.ADDRESSES`` must be to find these websites."""
        return (f"http://{{host}}:{self.port}",)

    def move_in(self, company: dict[str, Site]) -> None:
        self.sites.update(company)
        for host in company:
            self.names.add(host, HERE)
        self.certificates = [{"name_value": host} for host in self.sites]

    def certificate_log(self, url: str, **_options: Any) -> httpx.Response:
        """Answers in place of crt.sh. Use it in place of ``httpx.get``."""
        if httpx.URL(url).host != "crt.sh":
            raise AssertionError(f"only crt.sh may be asked, not {url}")
        if isinstance(self.certificates, Exception):
            raise self.certificates
        return httpx.Response(200, json=self.certificates, request=httpx.Request("GET", url))

    def paths(self, host: str) -> list[str]:
        return [path for _, h, path, _ in self.requests if h == host]

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
