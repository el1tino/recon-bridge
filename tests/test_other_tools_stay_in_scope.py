"""The port scan, the DNS lookup and the certificate log search stay in scope too."""

import socket
import stat
import textwrap

import httpx
import pytest

from recon_bridge.context import ToolRefused
from recon_bridge.scope import Scope, ScopeError
from recon_bridge.tools.dns_lookup import dns_lookup
from recon_bridge.tools.port_scan import port_scan
from recon_bridge.tools.subdomain_enum import subdomain_enum

SCOPE = """
    engagement: t
    expires: "2099-01-01"
    allow:
      hosts: [app.acme.example, acme.example]
      cidrs: [127.0.0.1/32]
"""


@pytest.fixture
def no_nmap(monkeypatch):
    monkeypatch.setenv("PATH", "")


@pytest.fixture
def fake_nmap(tmp_path, monkeypatch):
    """An nmap on the PATH that notes its arguments and prints a fixed answer."""

    def install(output: str = "", exit_code: int = 0):
        folder = tmp_path / "bin"
        folder.mkdir()
        (folder / "answer").write_text(output)
        script = folder / "nmap"
        script.write_text(
            f'#!/bin/sh\necho "$@" > {folder}/arguments\ncat {folder}/answer\nexit {exit_code}\n'
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        monkeypatch.setenv("PATH", str(folder), prepend=":")
        return lambda: (folder / "arguments").read_text().split()

    return install


# --- port scan ------------------------------------------------------------------


def test_port_scan_connects_to_the_checked_address(bench, web, dns_server, network, no_nmap, monkeypatch):
    # The name changes its answer after the check (DNS rebinding).
    site = web("127.0.0.1")
    dns_server.add("app.acme.example", "127.0.0.1")
    real = socket.getaddrinfo
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, *a, **k: real("127.0.0.2" if "example" in str(host) else host, *a, **k),
    )

    result = port_scan(bench(SCOPE).ctx, "app.acme.example", ports=[site.port])

    assert network.hosts == {"127.0.0.1"}
    assert [p["port"] for p in result["open_ports"]] == [site.port]


def test_nmap_gets_the_checked_address_not_the_name(bench, dns_server, fake_nmap):
    arguments = fake_nmap("80/tcp open http\n")
    dns_server.add("app.acme.example", "127.0.0.1")

    port_scan(bench(SCOPE).ctx, "app.acme.example", ports=[80])

    assert arguments()[-1] == "127.0.0.1"
    assert "app.acme.example" not in arguments()


def test_nmap_is_told_when_the_address_is_ipv6(bench, dns_server, fake_nmap):
    arguments = fake_nmap("80/tcp open http\n")
    dns_server.add("app.acme.example", "2001:db8::5")

    port_scan(bench(SCOPE).ctx, "app.acme.example", ports=[80])

    assert "-6" in arguments()
    assert arguments()[-1] == "2001:db8::5"


def test_port_scan_does_nothing_when_the_address_could_not_be_checked(
    bench, dns_server, network, no_nmap
):
    dns_server.add("app.acme.example", "127.0.0.1")
    dns_server.broken.add("app.acme.example")

    port_scan(bench(SCOPE).ctx, "app.acme.example", ports=[80])

    assert network.contacted == []


def test_port_scan_of_a_name_with_a_metadata_address_is_refused(bench, dns_server, network, no_nmap):
    dns_server.add("app.acme.example", "169.254.169.254")

    with pytest.raises(ToolRefused):
        port_scan(bench(SCOPE).ctx, "app.acme.example", ports=[80])

    assert network.contacted == []


# --- DNS lookup -----------------------------------------------------------------


def test_dns_lookup_does_not_ask_about_a_name_outside_the_scope(bench, dns_server):
    with pytest.raises(ToolRefused):
        dns_lookup(bench(SCOPE).ctx, "elsewhere.example")

    assert dns_server.queries == []


# --- certificate log search -----------------------------------------------------


def test_certificate_log_search_does_not_follow_redirects(bench, monkeypatch):
    asked = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.host)
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/"})

    monkeypatch.setattr(httpx, "get", _get_from(answer))

    subdomain_enum(bench(SCOPE).ctx, "acme.example")

    assert asked == ["crt.sh"]


def _get_from(answer):
    """httpx.get, answered by a function instead of the internet."""

    def get(url, *, params=None, **options):
        with httpx.Client(transport=httpx.MockTransport(answer), **options) as client:
            return client.get(url, params=params)

    return get


# --- the scope rules themselves -------------------------------------------------


def _scope(tmp_path, body: str) -> Scope:
    path = tmp_path / "scope.yaml"
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    return Scope.load(path)


def _allowed(scope: Scope, host: str) -> bool:
    try:
        scope.enforce(host)
    except ScopeError:
        return False
    return True


@pytest.mark.parametrize(
    ("host", "allowed"),
    [
        ("api.acme.example", True),
        ("API.Acme.Example", True),
        ("a.b.acme.example", False),  # two labels; the docs promise one
        ("acme.example", False),
        ("evilacme.example", False),
        ("api.acme.example.evil.example", False),
    ],
)
def test_an_allow_wildcard_covers_exactly_one_label(tmp_path, host, allowed):
    scope = _scope(tmp_path, """
        expires: "2099-01-01"
        allow:
          hosts: ["*.acme.example"]
    """)
    assert _allowed(scope, host) is allowed


def test_a_deny_wildcard_covers_everything_below(tmp_path):
    # Denying too much is a nuisance. Denying too little is an accident.
    scope = _scope(tmp_path, """
        expires: "2099-01-01"
        allow:
          hosts: [a.b.acme.example]
        deny:
          hosts: ["*.acme.example"]
    """)
    assert not _allowed(scope, "a.b.acme.example")


@pytest.mark.parametrize(
    "spelling",
    ["kauppa.hämeen.example", "kauppa.xn--hmeen-gra.example", "kauppa.HÄMEEN.example."],
)
def test_every_spelling_of_a_denied_name_is_denied(tmp_path, spelling):
    scope = _scope(tmp_path, """
        expires: "2099-01-01"
        allow:
          hosts: ["*.hämeen.example"]
        deny:
          hosts: [kauppa.hämeen.example]
    """)
    assert not _allowed(scope, spelling)
    assert _allowed(scope, "www.xn--hmeen-gra.example")
    assert _allowed(scope, "www.hämeen.example")
