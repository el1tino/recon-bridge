"""A name can point to another company's service, such as a help desk. Permission
for "*.acme.example" is not permission to test that company."""

import pytest

from recon_bridge.context import ToolRefused
from recon_bridge.tools.dns_lookup import dns_lookup
from recon_bridge.tools.engagement_tools import next_steps
from recon_bridge.tools.http_fingerprint import http_fingerprint
from recon_bridge.tools.port_scan import port_scan

WILDCARD = """
    expires: "2099-01-01"
    allow:
      hosts: ["*.acme.example"]
      cidrs: [127.0.0.0/8]
"""
EXACT = """
    expires: "2099-01-01"
    allow:
      hosts: ["*.acme.example", help.acme.example]
      cidrs: [127.0.0.0/8]
"""


@pytest.fixture
def help_desk(dns_server, web):
    """help.acme.example is an alias for a desk at another company."""
    dns_server.alias("help.acme.example", "acme.desk.example")
    dns_server.add("acme.desk.example", "127.0.0.1")
    return web()


@pytest.mark.parametrize(
    "contact",
    [
        lambda ctx, port: http_fingerprint(ctx, f"http://help.acme.example:{port}/"),
        lambda ctx, port: port_scan(ctx, "help.acme.example", ports=[port]),
    ],
    ids=["web", "ports"],
)
def test_an_outside_service_is_not_contacted(bench, help_desk, network, contact):
    b = bench(WILDCARD)

    with pytest.raises(ToolRefused) as refusal:
        contact(b.ctx, help_desk.port)

    assert "acme.desk.example" in str(refusal.value)
    assert "'help.acme.example'" in str(refusal.value)  # what to list, if allowed
    assert network.contacted == []
    assert len(b.audit("refused")) == 1


def test_an_outside_service_is_contacted_when_the_exact_host_is_listed(bench, help_desk):
    result = http_fingerprint(bench(EXACT).ctx, f"http://help.acme.example:{help_desk.port}/")
    assert result["reachable"]


def test_the_dns_information_is_noted(bench, help_desk, network):
    b = bench(WILDCARD)

    result = dns_lookup(b.ctx, "help.acme.example")

    assert result["points_to"] == ["acme.desk.example"]
    assert result["outside_service"] == "acme.desk.example"
    assert network.contacted == []
    assert b.ctx.engagement.assets["help.acme.example"]["points_to"] == ["acme.desk.example"]
    assert "acme.desk.example" in b.ctx.engagement.report_markdown({})


def test_a_redirect_to_an_outside_service_is_stopped(bench, dns_server, web, help_desk):
    site = web("127.0.0.2")
    dns_server.add("www.acme.example", "127.0.0.2")
    site.redirect("/", f"http://help.acme.example:{help_desk.port}/")

    result = http_fingerprint(bench(WILDCARD).ctx, f"http://www.acme.example:{site.port}/")

    assert "acme.desk.example" in result["redirect_stopped"]["why"]
    assert help_desk.requests == []


def test_an_alias_inside_the_domain_is_not_an_outside_service(bench, dns_server, web):
    site = web()
    dns_server.alias("app.acme.example", "lb1.eu.acme.example")
    dns_server.add("lb1.eu.acme.example", "127.0.0.1")
    b = bench(WILDCARD)

    assert http_fingerprint(b.ctx, f"http://app.acme.example:{site.port}/")["reachable"]
    assert dns_lookup(b.ctx, "app.acme.example")["outside_service"] is None


def test_a_long_chain_that_leaves_and_comes_back_is_an_outside_service(bench, dns_server, web, network):
    dns_server.alias("app.acme.example", "acme.cdn.example")
    dns_server.alias("acme.cdn.example", "origin.acme.example")
    dns_server.add("origin.acme.example", "127.0.0.1")
    with pytest.raises(ToolRefused):
        http_fingerprint(bench(WILDCARD).ctx, f"http://app.acme.example:{web().port}/")
    assert network.contacted == []


@pytest.mark.parametrize("target", ["evilacme.example", "acme.example.evil.example"])
def test_a_lookalike_domain_is_an_outside_service(bench, dns_server, web, network, target):
    dns_server.alias("app.acme.example", target)
    dns_server.add(target, "127.0.0.1")
    with pytest.raises(ToolRefused):
        http_fingerprint(bench(WILDCARD).ctx, f"http://app.acme.example:{web().port}/")
    assert network.contacted == []


def test_another_name_for_a_denied_host_is_refused(bench, dns_server, web, network):
    dns_server.alias("shop.acme.example", "pay.acme.example")
    dns_server.add("pay.acme.example", "127.0.0.1")
    b = bench("""
        expires: "2099-01-01"
        allow:
          hosts: ["*.acme.example", shop.acme.example]
          cidrs: [127.0.0.0/8]
        deny:
          hosts: [pay.acme.example]
    """)
    with pytest.raises(ToolRefused) as refusal:
        http_fingerprint(b.ctx, f"http://shop.acme.example:{web().port}/")
    assert "pay.acme.example" in str(refusal.value)
    assert network.contacted == []


def test_no_next_step_contacts_an_outside_service(bench, help_desk):
    b = bench(WILDCARD)
    dns_lookup(b.ctx, "help.acme.example")
    assert next_steps(b.ctx)["suggestions"] == []

    listed = bench(EXACT)
    dns_lookup(listed.ctx, "help.acme.example")
    assert {s["tool"] for s in next_steps(listed.ctx)["suggestions"]} == {"port_scan", "http_fingerprint"}


def test_an_alias_to_a_name_that_is_gone_is_still_noted(bench, dns_server):
    dns_server.alias("old.acme.example", "gone.desk.example")

    result = dns_lookup(bench(WILDCARD).ctx, "old.acme.example")

    assert result["points_to"] == ["gone.desk.example"]
    assert result["exists"] is True  # the name exists; what it points to does not
    assert result["records"] == {"CNAME": ["gone.desk.example."]}
    assert result["outcome"] == "found"
