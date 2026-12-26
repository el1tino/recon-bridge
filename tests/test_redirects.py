"""The web check must never be led out of scope, by a redirect or by DNS."""

import socket
import ssl

import pytest
import trustme

from recon_bridge.context import ToolRefused
from recon_bridge.tools.http_fingerprint import http_fingerprint

# app and www are in scope and live on 127.0.0.1. payments is on the deny list.
SCOPE = """
    engagement: t
    expires: "2099-01-01"
    allow:
      hosts: [app.acme.example, www.acme.example, "*.shop.example"]
      cidrs: [127.0.0.1/32]
    deny:
      hosts: [payments.shop.example]
"""


@pytest.fixture
def app(web, dns_server):
    site = web("127.0.0.1")
    dns_server.add("app.acme.example", "127.0.0.1")
    dns_server.add("www.acme.example", "127.0.0.1")
    return site


def _url(site, host="app.acme.example", path="/"):
    return f"http://{host}:{site.port}{path}"


# --- redirects that must not be followed ---------------------------------------


def test_redirect_to_a_denied_host_is_not_followed(bench, web, dns_server, app, network):
    denied = web("127.0.0.2")
    denied.page("/", "<title>payments</title>")
    dns_server.add("payments.shop.example", "127.0.0.2")
    app.redirect("/", _url(denied, "payments.shop.example"))
    b = bench(SCOPE)

    result = http_fingerprint(b.ctx, _url(app))

    assert denied.requests == []
    assert network.contacted == [("127.0.0.1", app.port)]
    assert result["final_status"] == 302
    assert "payments.shop.example" in result["redirect_stopped"]["to"]
    assert "deny" in result["redirect_stopped"]["why"]


def test_redirect_to_a_denied_host_is_written_to_the_audit_log(bench, dns_server, app):
    dns_server.add("payments.shop.example", "127.0.0.2")
    app.redirect("/", "http://payments.shop.example/")
    b = bench(SCOPE)

    http_fingerprint(b.ctx, _url(app))

    refused = b.audit("refused")
    assert [row["target"] for row in refused] == ["payments.shop.example"]


def test_a_denied_host_is_not_even_looked_up(bench, dns_server, app):
    # A DNS question reaches the name servers of the domain, so it is contact too.
    dns_server.add("payments.shop.example", "127.0.0.2")
    app.redirect("/", "http://payments.shop.example/")

    http_fingerprint(bench(SCOPE).ctx, _url(app))

    assert "payments.shop.example" not in dns_server.queries


@pytest.mark.parametrize(
    "address",
    [
        "169.254.169.254",  # cloud metadata
        "10.0.0.5",
        "192.168.1.1",
        "127.0.0.2",
        "[::1]",
        "[::ffff:169.254.169.254]",  # metadata again, written as IPv6
        "2852039166",  # and again, as one number
    ],
)
def test_redirect_to_a_private_or_metadata_address_is_not_followed(bench, app, network, address):
    app.redirect("/", f"http://{address}/latest/meta-data/")

    result = http_fingerprint(bench(SCOPE).ctx, _url(app))

    assert network.contacted == [("127.0.0.1", app.port)]
    assert result["redirect_stopped"]["why"]


@pytest.mark.parametrize(
    "address", ["169.254.169.254", "10.0.0.5", "::ffff:169.254.169.254", "0.0.0.0", "100.100.100.200"]
)
def test_redirect_to_an_allowed_name_with_a_private_address_is_not_followed(
    bench, dns_server, app, network, address
):
    dns_server.add("trap.shop.example", address)
    app.redirect("/", "http://trap.shop.example/")

    result = http_fingerprint(bench(SCOPE).ctx, _url(app))

    assert network.contacted == [("127.0.0.1", app.port)]
    assert result["redirect_stopped"]["why"]


def test_the_second_redirect_is_checked_too(bench, web, dns_server, app, network):
    denied = web("127.0.0.2")
    dns_server.add("payments.shop.example", "127.0.0.2")
    app.redirect("/", "/next")
    app.redirect("/next", _url(denied, "payments.shop.example"))

    result = http_fingerprint(bench(SCOPE).ctx, _url(app))

    assert [path for path, _ in app.requests] == ["/", "/next"]
    assert denied.requests == []
    assert network.hosts == {"127.0.0.1"}
    assert "payments.shop.example" in result["redirect_stopped"]["to"]


def test_redirect_to_a_port_outside_the_list_is_not_followed(bench, web, app, network):
    other = web("127.0.0.1")
    app.redirect("/", _url(other))
    b = bench(SCOPE + f"\n    ports: [{app.port}]\n")

    result = http_fingerprint(b.ctx, _url(app))

    assert other.requests == []
    assert "Port" in result["redirect_stopped"]["why"]


@pytest.mark.parametrize("target", ["ftp://app.acme.example/", "file:///etc/passwd"])
def test_redirect_to_something_that_is_not_the_web_is_not_followed(bench, app, target):
    app.redirect("/", target)

    result = http_fingerprint(bench(SCOPE).ctx, _url(app))

    assert result["final_status"] == 302
    assert result["redirect_stopped"]["why"]


def test_an_endless_redirect_stops(bench, app):
    app.redirect("/", "/")

    result = http_fingerprint(bench(SCOPE).ctx, _url(app))

    assert len(app.requests) < 25
    assert "too many" in result["redirect_stopped"]["why"].lower()


def test_each_redirect_uses_up_the_rate_limit(bench, app):
    app.redirect("/", "/next")
    app.page("/next", "<title>end</title>")

    result = http_fingerprint(bench(SCOPE, rate_per_min=1).ctx, _url(app))

    assert [path for path, _ in app.requests] == ["/"]
    assert "Rate limit" in result["redirect_stopped"]["why"]


# --- redirects that are fine ---------------------------------------------------


def test_redirect_inside_the_scope_is_followed(bench, app):
    app.redirect("/", _url(app, "www.acme.example", "/home"))
    app.page("/home", "<title>Welcome</title>")

    result = http_fingerprint(bench(SCOPE).ctx, _url(app))

    assert result["title"] == "Welcome"
    assert result["final_status"] == 200
    assert result["url"] == _url(app, "www.acme.example", "/home")
    assert result["redirect_chain"] == [_url(app)]
    assert result["redirect_stopped"] is None
    assert app.requests[1][1]["Host"] == f"www.acme.example:{app.port}"


def test_every_step_is_in_the_audit_log(bench, app):
    app.redirect("/", _url(app, "www.acme.example", "/home"))
    app.page("/home")
    b = bench(SCOPE)

    http_fingerprint(b.ctx, _url(app))

    assert [row["target"] for row in b.audit("allowed")] == ["app.acme.example", "www.acme.example"]


def test_findings_belong_to_the_host_that_showed_them(bench, app):
    app.redirect("/", _url(app, "www.acme.example", "/home"))
    app.page("/home", "<title>Welcome</title>")
    b = bench(SCOPE)

    http_fingerprint(b.ctx, _url(app))

    gaps = [f.target for f in b.ctx.engagement.findings if f.category == "header-gap"]
    assert gaps == ["www.acme.example"]


def test_a_stopped_redirect_is_not_reported_as_missing_headers(bench, app):
    # The page behind the redirect was never seen, so nothing is known about it.
    app.redirect("/", "http://elsewhere.example/")
    b = bench(SCOPE)

    result = http_fingerprint(b.ctx, _url(app))

    assert result["security_headers_missing"] is None
    assert [f for f in b.ctx.engagement.findings if f.category == "header-gap"] == []


# --- the address that was checked is the address that is used -------------------


def test_the_connection_goes_to_the_checked_address(bench, web, app, monkeypatch):
    # The name changes its answer after the check (DNS rebinding).
    trap = web("127.0.0.2")
    app.page("/", "<title>real</title>")
    real = socket.getaddrinfo

    def rebound(host, *args, **kwargs):
        name = host.decode() if isinstance(host, bytes) else host
        return real("127.0.0.2" if "example" in name else host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", rebound)

    result = http_fingerprint(bench(SCOPE).ctx, _url(app))

    assert trap.requests == []
    assert result["title"] == "real"


def test_no_request_when_the_address_could_not_be_checked(bench, dns_server, app, network):
    # The system resolver might still know the name, but nobody checked that answer.
    dns_server.broken.add("app.acme.example")

    result = http_fingerprint(bench(SCOPE).ctx, _url(app))

    assert network.contacted == []
    assert result["reachable"] is False


def test_a_proxy_setting_does_not_reroute_the_request(bench, web, app, monkeypatch):
    # A proxy looks the name up again by itself, after our check.
    proxy = web("127.0.0.2")
    app.page("/", "<title>direct</title>")
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, f"http://127.0.0.2:{proxy.port}")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)

    result = http_fingerprint(bench(SCOPE).ctx, _url(app))

    assert proxy.requests == []
    assert result["title"] == "direct"


# --- never log in ---------------------------------------------------------------


def test_a_password_in_a_redirect_is_never_sent_or_written_down(bench, app):
    app.redirect("/", f"http://admin:hunter2@www.acme.example:{app.port}/home?token=abc123")
    app.page("/home?token=abc123")
    b = bench(SCOPE)

    result = http_fingerprint(b.ctx, _url(app))

    assert all("Authorization" not in headers for _, headers in app.requests)
    written = str(result) + b.audit_path.read_text() + b.ctx.config.engagement_path.read_text()
    assert "hunter2" not in written
    assert "abc123" not in written


def test_a_password_in_the_first_address_is_never_sent_or_written_down(bench, app):
    app.page("/")
    b = bench(SCOPE)

    result = http_fingerprint(b.ctx, f"http://admin:hunter2@app.acme.example:{app.port}/")

    assert "Authorization" not in app.requests[0][1]
    assert "hunter2" not in str(result) + b.audit_path.read_text()


# --- the first address ----------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://payments.shop.example/",
        "http://169.254.169.254/latest/meta-data/",
        "ftp://app.acme.example/",
        "http:///",
        "http://app.acme.example\\@payments.shop.example/",
    ],
)
def test_a_bad_first_address_is_refused_and_logged(bench, dns_server, app, network, url):
    b = bench(SCOPE)

    with pytest.raises(ToolRefused):
        http_fingerprint(b.ctx, url)

    assert network.contacted == []
    assert dns_server.queries == []
    assert len(b.audit("refused")) == 1


def test_dry_run_sends_nothing(bench, app, network):
    result = http_fingerprint(bench(SCOPE, dry_run=True).ctx, _url(app))

    assert result["dry_run"] is True
    assert network.contacted == []


# --- https ----------------------------------------------------------------------


@pytest.fixture
def https_app(web, dns_server, tmp_path, monkeypatch):
    """A site on 127.0.0.1 whose certificate is only valid for app.acme.example."""
    ca = trustme.CA()
    server_side = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ca.issue_cert("app.acme.example").configure_cert(server_side)
    ca_file = tmp_path / "ca.pem"
    ca.cert_pem.write_to_path(ca_file)
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_file))
    dns_server.add("app.acme.example", "127.0.0.1")
    dns_server.add("www.acme.example", "127.0.0.1")
    return web("127.0.0.1", ssl_context=server_side)


def test_https_is_checked_against_the_name_not_the_address(bench, https_app):
    https_app.page("/", "<title>secure page</title>")

    result = http_fingerprint(bench(SCOPE).ctx, f"https://app.acme.example:{https_app.port}/")

    assert result["title"] == "secure page"


def test_https_with_a_certificate_for_another_name_is_not_accepted(bench, https_app):
    https_app.page("/", "<title>secure page</title>")

    result = http_fingerprint(bench(SCOPE).ctx, f"https://www.acme.example:{https_app.port}/")

    assert result["reachable"] is False
    assert "certificate" in result["error"].lower()
    assert https_app.requests == []


def test_the_web_library_does_not_print_full_addresses(bench, web, caplog):
    # A query can hold a token. The audit log leaves it out, so this must too.
    site = web("127.0.0.1")
    site.page("/")

    with caplog.at_level("INFO"):
        http_fingerprint(
            bench('expires: "2099-01-01"\nallow:\n  cidrs: [127.0.0.1/32]\n').ctx,
            f"http://127.0.0.1:{site.port}/?token=made-up",
        )

    assert "made-up" not in caplog.text
