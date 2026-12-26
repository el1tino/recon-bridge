"""The report may only touch a server after its owner has proved control of it."""

import datetime
import json

import httpx
import pytest

from recon_bridge import ownership
from recon_bridge.context import ToolRefused
from recon_bridge.tools.dns_lookup import dns_lookup
from recon_bridge.tools.engagement_tools import explain_scope
from recon_bridge.tools.http_fingerprint import http_fingerprint
from recon_bridge.tools.port_scan import port_scan
from recon_bridge.tools.prove_ownership import prove_ownership
from recon_bridge.tools.subdomain_enum import subdomain_enum

SCOPE = """
    expires: "2099-01-01"
    allow:
      hosts: [acme.example, "*.acme.example"]
      cidrs: [127.0.0.0/8]
"""
RECORD = "_recon-bridge-challenge.acme.example"
FILE = "/.well-known/recon-bridge.txt"


@pytest.fixture
def clock(monkeypatch):
    """Move time forward: ``clock(days=30)``."""
    real_now = ownership._now
    shift = datetime.timedelta()

    def move(**by):
        nonlocal shift
        shift += datetime.timedelta(**by)

    monkeypatch.setattr(ownership, "_now", lambda: real_now() + shift)
    return move


@pytest.fixture
def use_port(monkeypatch):
    """Look for the ownership file on the port of a local site."""

    def use(*ports):
        addresses = tuple(f"http://{{host}}:{port}{FILE}" for port in ports)
        monkeypatch.setattr(ownership, "FILE_ADDRESSES", addresses)

    return use


def _prove_by_dns(b, dns_server, domain="acme.example"):
    code = prove_ownership(b.ctx, domain)["record_value"]
    dns_server.records[(f"_recon-bridge-challenge.{domain}", "TXT")] = [f'"{code}"']
    result = prove_ownership(b.ctx, domain)
    assert result["status"] == "proved", result
    return result


def _prove_by_file(b, site, host):
    site.page(FILE, prove_ownership(b.ctx, host, method="file")["file_content"] + "\n")
    result = prove_ownership(b.ctx, host, method="file")
    assert result["status"] == "proved", result
    return result


# --- the pass mark: without proof, nothing reaches the target ---------------------


@pytest.mark.parametrize(
    "use_tool",
    [
        lambda ctx, port: dns_lookup(ctx, "app.acme.example"),
        lambda ctx, port: port_scan(ctx, "app.acme.example", ports=[port]),
        lambda ctx, port: port_scan(ctx, "127.0.0.1", ports=[port]),
        lambda ctx, port: http_fingerprint(ctx, f"http://app.acme.example:{port}/"),
        lambda ctx, port: http_fingerprint(ctx, f"http://127.0.0.1:{port}/"),
        lambda ctx, port: subdomain_enum(ctx, "acme.example"),
    ],
    ids=["dns", "ports by name", "ports by address", "web by name", "web by address", "subdomains"],
)
@pytest.mark.parametrize("proof", ["none", "code not placed", "expired", "damaged file", "other domain"])
def test_without_valid_proof_a_report_contacts_nothing(
    bench, dns_server, web, network, clock, monkeypatch, use_tool, proof
):
    monkeypatch.setattr(httpx, "get", lambda *a, **k: pytest.fail("asked an outside service"))
    site = web()
    dns_server.add("app.acme.example", "127.0.0.1")
    b = bench(SCOPE)
    if proof == "code not placed":
        prove_ownership(b.ctx, "acme.example")
    elif proof == "expired":
        _prove_by_dns(b, dns_server)
        clock(days=30)
    elif proof == "damaged file":
        _prove_by_dns(b, dns_server)
        b.ctx.config.ownership_path.write_text("[{")
    elif proof == "other domain":
        _prove_by_dns(b, dns_server, "other.acme.example")
    dns_server.queries.clear()

    with pytest.raises(ToolRefused) as refusal:
        use_tool(b.ctx.for_report(), site.port)

    assert "ownership" in str(refusal.value)
    assert network.contacted == []
    assert dns_server.queries == []
    assert site.requests == []
    assert "ownership" in b.audit("refused")[-1]["detail"]


def test_with_proof_a_report_may_look(bench, dns_server, web):
    site = web()
    dns_server.add("app.acme.example", "127.0.0.1")
    b = bench(SCOPE)
    _prove_by_dns(b, dns_server)

    result = http_fingerprint(b.ctx.for_report(), f"http://app.acme.example:{site.port}/")

    assert result["reachable"]


def test_proof_does_not_replace_the_scope_file(bench, dns_server, network):
    b = bench("""
        expires: "2099-01-01"
        allow:
          hosts: [acme.example]
        deny:
          hosts: [pay.acme.example]
    """)
    _prove_by_dns(b, dns_server)

    for host in ("pay.acme.example", "app.acme.example"):  # denied, and not listed
        with pytest.raises(ToolRefused):
            http_fingerprint(b.ctx.for_report(), f"http://{host}/")

    assert network.contacted == []


def test_the_lock_is_only_for_the_report(bench, dns_server, web):
    # The other tools still work with written permission alone.
    site = web()
    dns_server.add("app.acme.example", "127.0.0.1")
    assert http_fingerprint(bench(SCOPE).ctx, f"http://app.acme.example:{site.port}/")["reachable"]


# --- what a proof covers ------------------------------------------------------------


def test_a_dns_record_covers_the_domain_and_everything_below(bench, dns_server):
    b = bench(SCOPE)
    _prove_by_dns(b, dns_server)

    covered = ["acme.example", "ACME.example.", "app.acme.example", "a.b.acme.example"]
    not_covered = ["evilacme.example", "acme.example.evil.example", "example", "127.0.0.1"]

    assert all(b.ctx.ownership.covering(host) for host in covered)
    assert not any(b.ctx.ownership.covering(host) for host in not_covered)


def test_a_record_for_a_subdomain_does_not_cover_its_parent(bench, dns_server):
    b = bench(SCOPE)
    _prove_by_dns(b, dns_server, "app.acme.example")
    assert b.ctx.ownership.covering("x.app.acme.example")
    assert not b.ctx.ownership.covering("acme.example")
    assert not b.ctx.ownership.covering("www.acme.example")


def test_a_file_covers_only_its_own_host(bench, dns_server, web, use_port):
    site = web("127.0.0.1")
    other = web("127.0.0.2")
    use_port(site.port)
    dns_server.add("app.acme.example", "127.0.0.1")
    dns_server.add("www.acme.example", "127.0.0.2")
    b = bench(SCOPE)
    _prove_by_file(b, site, "app.acme.example")
    # The host with proof sends the report to a host without it.
    site.redirect("/", f"http://www.acme.example:{other.port}/")

    result = http_fingerprint(b.ctx.for_report(), f"http://app.acme.example:{site.port}/")

    assert "ownership" in result["redirect_stopped"]["why"]
    assert other.requests == []
    for host in ("x.app.acme.example", "acme.example", "www.acme.example"):
        assert not b.ctx.ownership.covering(host)


# --- the DNS method -----------------------------------------------------------------


def test_asking_for_a_code_sends_nothing(bench, dns_server, network):
    result = prove_ownership(bench(SCOPE).ctx, "acme.example")

    assert result["status"] == "code_ready"
    assert result["record_name"] == RECORD
    assert result["record_type"] == "TXT"
    assert result["record_value"].startswith("token=")
    assert len(result["record_value"]) >= len("token=") + 32  # 128 random bits
    assert "every name below it" in result["covers"]
    assert dns_server.queries == []
    assert network.contacted == []


def test_the_code_stays_the_same_until_it_is_used(bench, dns_server):
    b = bench(SCOPE)
    first = prove_ownership(b.ctx, "acme.example")
    second = prove_ownership(b.ctx, "acme.example")
    assert second["status"] == "not_found"
    assert second["record_value"] == first["record_value"]
    assert dns_server.queries == [RECORD]


def test_every_domain_and_method_gets_its_own_code(bench):
    ctx = bench(SCOPE).ctx
    codes = {
        prove_ownership(ctx, "acme.example")["record_value"],
        prove_ownership(ctx, "app.acme.example")["record_value"],
        prove_ownership(ctx, "acme.example", method="file")["file_content"],
    }
    assert len(codes) == 3


@pytest.mark.parametrize(
    "records",
    [
        ['"token=00000000000000000000000000000000"'],
        ['"v=spf1 -all"'],
        ['"the code is CODE"'],
        ['"token=CODEx"'],
    ],
    ids=["another code", "other text", "code inside text", "code with extra letters"],
)
def test_a_wrong_record_is_not_proof(bench, dns_server, records):
    b = bench(SCOPE)
    code = prove_ownership(b.ctx, "acme.example")["record_value"].removeprefix("token=")
    dns_server.records[(RECORD, "TXT")] = [text.replace("CODE", code) for text in records]

    result = prove_ownership(b.ctx, "acme.example")

    assert result["status"] == "not_found"
    assert not b.ctx.ownership.covering("acme.example")


@pytest.mark.parametrize(
    "records",
    [
        ['"CODE"'],  # without "token="
        ['"token=CODE expiry=2099-01-01"'],
        ['"token=old"', '"token=CODE"'],
    ],
    ids=["bare", "with a note", "next to an old one"],
)
def test_other_correct_ways_to_write_the_record(bench, dns_server, records):
    b = bench(SCOPE)
    code = prove_ownership(b.ctx, "acme.example")["record_value"].removeprefix("token=")
    dns_server.records[(RECORD, "TXT")] = [text.replace("CODE", code) for text in records]
    assert prove_ownership(b.ctx, "acme.example")["status"] == "proved"


def test_a_long_record_in_two_parts_is_read_as_one(bench, dns_server):
    b = bench(SCOPE)
    value = prove_ownership(b.ctx, "acme.example")["record_value"]
    dns_server.records[(RECORD, "TXT")] = [f'"{value[:20]}" "{value[20:]}"']
    assert prove_ownership(b.ctx, "acme.example")["status"] == "proved"


def test_a_record_behind_an_alias_is_not_proof(bench, dns_server):
    # "*.acme.example" may point to a company that rents out space. A record
    # there says nothing about who controls acme.example.
    b = bench(SCOPE)
    value = prove_ownership(b.ctx, "acme.example")["record_value"]
    dns_server.alias(RECORD, "tenant.host.example")
    dns_server.records[("tenant.host.example", "TXT")] = [f'"{value}"']

    result = prove_ownership(b.ctx, "acme.example")

    assert result["status"] == "not_found"
    assert "alias" in result["what_we_saw"]


def test_a_broken_name_server_is_not_a_missing_record(bench, dns_server):
    b = bench(SCOPE)
    prove_ownership(b.ctx, "acme.example")
    dns_server.broken.add(RECORD)

    result = prove_ownership(b.ctx, "acme.example")

    assert result["status"] == "could_not_check"
    assert not b.ctx.ownership.covering("acme.example")


# --- the file method ----------------------------------------------------------------


def test_the_ownership_check_is_the_only_request(bench, dns_server, web, use_port):
    site = web()
    use_port(site.port)
    dns_server.add("app.acme.example", "127.0.0.1")
    b = bench(SCOPE)

    asked = prove_ownership(b.ctx, "app.acme.example", method="file")
    assert site.requests == []
    assert asked["file_address"].endswith(FILE)
    assert "only app.acme.example" in asked["covers"]
    prove_ownership(b.ctx, "app.acme.example", method="file")

    assert [path for path, _ in site.requests] == [FILE]


@pytest.mark.parametrize("body", ["token=CODEx", "<html>token=CODE</html>", "", "not found: CODE"])
def test_a_page_that_only_contains_the_code_is_not_proof(bench, dns_server, web, use_port, body):
    # Many sites answer every address, and some repeat what they were asked.
    site = web()
    use_port(site.port)
    dns_server.add("app.acme.example", "127.0.0.1")
    b = bench(SCOPE)
    asked = prove_ownership(b.ctx, "app.acme.example", method="file")
    site.page(FILE, body.replace("CODE", asked["file_content"].removeprefix("token=")))
    assert prove_ownership(b.ctx, "app.acme.example", method="file")["status"] == "not_found"


def test_the_right_file_with_an_error_status_is_not_proof(bench, dns_server, web, use_port):
    site = web()
    use_port(site.port)
    dns_server.add("app.acme.example", "127.0.0.1")
    b = bench(SCOPE)
    asked = prove_ownership(b.ctx, "app.acme.example", method="file")
    site.pages[FILE] = (404, {}, asked["file_content"])
    assert prove_ownership(b.ctx, "app.acme.example", method="file")["status"] == "not_found"


def test_a_file_on_another_host_is_not_proof_and_is_not_requested(bench, dns_server, web, use_port):
    site = web("127.0.0.1")
    other = web("127.0.0.2")
    use_port(site.port)
    dns_server.add("app.acme.example", "127.0.0.1")
    dns_server.add("www.acme.example", "127.0.0.2")
    b = bench(SCOPE)
    asked = prove_ownership(b.ctx, "app.acme.example", method="file")
    other.page(FILE, asked["file_content"])
    site.redirect(FILE, f"http://www.acme.example:{other.port}{FILE}")

    result = prove_ownership(b.ctx, "app.acme.example", method="file")

    assert result["status"] == "not_found"
    assert "www.acme.example" in result["what_we_saw"]
    assert other.requests == []


def test_a_redirect_on_the_same_host_is_fine(bench, dns_server, web, use_port):
    first, second = web(), web()
    use_port(first.port)
    dns_server.add("app.acme.example", "127.0.0.1")
    b = bench(SCOPE)
    asked = prove_ownership(b.ctx, "app.acme.example", method="file")
    first.redirect(FILE, f"http://app.acme.example:{second.port}{FILE}")
    second.page(FILE, asked["file_content"])
    assert prove_ownership(b.ctx, "app.acme.example", method="file")["status"] == "proved"


def test_the_second_address_is_tried_when_the_first_does_not_answer(bench, dns_server, web, use_port):
    site = web()
    use_port(1, site.port)
    dns_server.add("app.acme.example", "127.0.0.1")
    _prove_by_file(bench(SCOPE), site, "app.acme.example")


def test_a_site_that_does_not_answer_could_not_be_checked(bench, dns_server, use_port):
    use_port(1)
    dns_server.add("app.acme.example", "127.0.0.1")
    b = bench(SCOPE)
    prove_ownership(b.ctx, "app.acme.example", method="file")
    assert prove_ownership(b.ctx, "app.acme.example", method="file")["status"] == "could_not_check"


# --- 30 days --------------------------------------------------------------------------


def test_proof_ends_after_30_days_and_needs_a_new_code(bench, dns_server, clock):
    b = bench(SCOPE)
    _prove_by_dns(b, dns_server)
    old = dns_server.records[(RECORD, "TXT")]

    clock(days=29, hours=23)
    assert b.ctx.ownership.covering("acme.example")
    clock(hours=1)
    assert not b.ctx.ownership.covering("acme.example")

    # The old record is still there. The owner has to act again.
    again = prove_ownership(b.ctx, "acme.example")
    assert again["status"] == "code_ready"
    assert f'"{again["record_value"]}"' not in old
    assert prove_ownership(b.ctx, "acme.example")["status"] == "not_found"


def test_checking_again_does_not_extend_the_proof(bench, dns_server, clock):
    b = bench(SCOPE)
    until = _prove_by_dns(b, dns_server)["valid_until"]
    clock(days=20)
    assert prove_ownership(b.ctx, "acme.example")["valid_until"] == until


def test_an_unused_code_also_ends_after_30_days(bench, dns_server, clock):
    b = bench(SCOPE)
    first = prove_ownership(b.ctx, "acme.example")["record_value"]
    dns_server.records[(RECORD, "TXT")] = [f'"{first}"']
    clock(days=30)
    again = prove_ownership(b.ctx, "acme.example")
    assert again["status"] == "code_ready"
    assert again["record_value"] != first


def test_a_proof_from_the_future_does_not_count(bench, dns_server, clock):
    b = bench(SCOPE)
    clock(days=100)
    _prove_by_dns(b, dns_server)
    clock(days=-100)
    assert not b.ctx.ownership.covering("acme.example")


# --- asking for proof -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("domain", "method"),
    [
        ("elsewhere.example", "dns"),
        ("example", "dns"),
        ("*.acme.example", "dns"),
        ("https://acme.example/", "dns"),
        ("127.0.0.1", "dns"),
        ("", "dns"),
        ("acme.example", "phone call"),
        ("a.b.acme.example", "file"),  # not in the scope file
    ],
)
def test_impossible_requests_are_refused(bench, dns_server, network, domain, method):
    b = bench(SCOPE)
    with pytest.raises(ToolRefused):
        prove_ownership(b.ctx, domain, method=method)
    assert dns_server.queries == []
    assert network.contacted == []
    assert not b.ctx.config.ownership_path.exists()


def test_permission_for_the_subdomains_is_enough_to_prove_the_domain(bench, dns_server):
    b = bench("""
        expires: "2099-01-01"
        allow:
          hosts: ["*.acme.example"]
    """)
    _prove_by_dns(b, dns_server)
    assert b.ctx.ownership.covering("app.acme.example")


def test_a_domain_that_is_already_covered_needs_no_new_code(bench, dns_server):
    b = bench(SCOPE)
    _prove_by_dns(b, dns_server)
    for method in ("dns", "file"):
        result = prove_ownership(b.ctx, "app.acme.example", method=method)
        assert result["status"] == "proved"
        assert result["proved_for"] == "acme.example"


def test_the_code_is_not_written_to_the_audit_log(bench, dns_server):
    b = bench(SCOPE)
    _prove_by_dns(b, dns_server)
    code = dns_server.records[(RECORD, "TXT")][0].strip('"').removeprefix("token=")
    assert code not in b.audit_path.read_text()
    assert code not in json.dumps(b.ctx.engagement.status())


def test_explain_scope_shows_what_is_proved(bench, dns_server):
    b = bench(SCOPE)
    assert explain_scope(b.ctx)["ownership"] == []
    _prove_by_dns(b, dns_server)
    (proof,) = explain_scope(b.ctx)["ownership"]
    assert proof["proved_for"] == "acme.example"
    assert proof["valid_until"]
    assert "token" not in json.dumps(proof)


def test_a_dry_run_asks_nobody(bench, dns_server, network):
    b = bench(SCOPE, dry_run=True)
    prove_ownership(b.ctx, "acme.example")
    result = prove_ownership(b.ctx, "acme.example")
    assert result["dry_run"] is True
    assert dns_server.queries == []
    assert network.contacted == []
