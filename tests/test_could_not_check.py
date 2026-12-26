""""Found nothing" and "could not check" are different answers, everywhere."""

import socket

import httpx
import pytest

from recon_bridge.engagement import Engagement
from recon_bridge.tools.dns_lookup import dns_lookup
from recon_bridge.tools.engagement_tools import engagement_status, next_steps
from recon_bridge.tools.http_fingerprint import http_fingerprint
from recon_bridge.tools.port_scan import port_scan
from recon_bridge.tools.subdomain_enum import subdomain_enum

SCOPE = """
    engagement: t
    expires: "2099-01-01"
    allow:
      hosts: [acme.example, app.acme.example]
      cidrs: [127.0.0.1/32]
"""


@pytest.fixture
def crtsh(monkeypatch):
    """Let crt.sh answer with a given response, or fail with a given error."""

    def answer(outcome):
        def get(url, *, params=None, **options):
            def handle(_request):
                if isinstance(outcome, Exception):
                    raise outcome
                return outcome

            with httpx.Client(transport=httpx.MockTransport(handle), **options) as client:
                return client.get(url, params=params)

        monkeypatch.setattr(httpx, "get", get)

    return answer


def _task(b, title):
    return next(t for t in b.ctx.engagement.tasks if t.title == title)


# --- certificate log search -----------------------------------------------------


@pytest.mark.parametrize(
    "outcome",
    [
        httpx.ConnectError("no route"),
        httpx.ReadTimeout("too slow"),
        httpx.Response(503, text="busy"),
        httpx.Response(302, headers={"Location": "https://elsewhere.example/"}),
        httpx.Response(200, text="<html>Sorry, something went wrong</html>"),
        httpx.Response(200, json={"error": "try later"}),
        httpx.Response(200, json=["try later"]),
    ],
    ids=["no connection", "timeout", "503", "redirect", "html", "not a list", "not certificates"],
)
def test_a_broken_certificate_log_is_not_an_empty_result(bench, crtsh, outcome):
    crtsh(outcome)
    b = bench(SCOPE)

    result = subdomain_enum(b.ctx, "acme.example")

    assert result["outcome"] == "could_not_check"
    assert "crt.sh" in result["could_not_check"][0]["what"]
    assert result["could_not_check"][0]["why"]
    assert _task(b, "Enumerate subdomains of acme.example").status == "could_not_check"
    assert b.audit("completed")[0]["result_summary"]["outcome"] == "could_not_check"


def test_an_empty_certificate_log_is_a_real_answer(bench, crtsh):
    crtsh(httpx.Response(200, json=[]))
    b = bench(SCOPE)

    result = subdomain_enum(b.ctx, "acme.example")

    assert result["outcome"] == "nothing_found"
    assert result["could_not_check"] == []
    assert _task(b, "Enumerate subdomains of acme.example").status == "done"


def test_found_subdomains_are_found(bench, crtsh):
    crtsh(httpx.Response(200, json=[{"name_value": "app.acme.example\n*.acme.example"}]))

    result = subdomain_enum(bench(SCOPE).ctx, "acme.example")

    assert result["outcome"] == "found"
    assert "app.acme.example" in result["subdomains"]


# --- DNS lookup -----------------------------------------------------------------


def test_a_broken_name_server_is_not_an_empty_result(bench, dns_server):
    dns_server.broken.add("app.acme.example")
    b = bench(SCOPE)

    result = dns_lookup(b.ctx, "app.acme.example")

    assert result["outcome"] == "could_not_check"
    assert len(result["could_not_check"]) == 7  # one for each record type
    assert result["records"] == {}
    assert _task(b, "DNS lookup for app.acme.example").status == "could_not_check"
    assert b.ctx.engagement.findings == []


def test_a_name_that_does_not_exist_is_a_real_answer(bench, dns_server):
    b = bench(SCOPE)

    result = dns_lookup(b.ctx, "app.acme.example")

    assert result["outcome"] == "nothing_found"
    assert result["exists"] is False
    assert result["could_not_check"] == []
    assert _task(b, "DNS lookup for app.acme.example").status == "done"
    assert b.ctx.engagement.findings == []  # above all, no "Resolved via DNS"


def test_a_partly_failed_lookup_says_both(bench, dns_server):
    dns_server.add("app.acme.example", "127.0.0.1")

    result = dns_lookup(bench(SCOPE).ctx, "app.acme.example", record_types=["A", "NOT-A-TYPE"])

    assert result["outcome"] == "found"
    assert result["records"] == {"A": ["127.0.0.1"]}
    assert "NOT-A-TYPE" in result["could_not_check"][0]["what"]


# --- web check ------------------------------------------------------------------


def test_a_web_server_that_does_not_answer_is_not_checked(bench, dns_server, web):
    dns_server.add("app.acme.example", "127.0.0.1")
    with socket.create_server(("127.0.0.1", 0)) as closed:
        port = closed.getsockname()[1]
    b = bench(SCOPE)

    result = http_fingerprint(b.ctx, f"http://app.acme.example:{port}/")

    assert result["outcome"] == "could_not_check"
    assert result["could_not_check"][0]["why"]
    assert _task(b, "Fingerprint app.acme.example").status == "could_not_check"
    assert b.ctx.engagement.assets["app.acme.example"]["fingerprinted"] is False


def test_no_web_check_when_the_name_server_is_broken(bench, dns_server):
    dns_server.broken.add("app.acme.example")

    result = http_fingerprint(bench(SCOPE).ctx, "http://app.acme.example/")

    assert result["outcome"] == "could_not_check"


def test_no_web_server_when_the_name_does_not_exist(bench, dns_server):
    b = bench(SCOPE)

    result = http_fingerprint(b.ctx, "http://app.acme.example/")

    assert result["outcome"] == "nothing_found"
    assert result["could_not_check"] == []
    assert _task(b, "Fingerprint app.acme.example").status == "done"


def test_the_page_behind_a_stopped_redirect_was_not_checked(bench, dns_server, web):
    site = web("127.0.0.1")
    dns_server.add("app.acme.example", "127.0.0.1")
    site.redirect("/", "https://elsewhere.example/login")
    b = bench(SCOPE)

    result = http_fingerprint(b.ctx, f"http://app.acme.example:{site.port}/")

    assert result["outcome"] == "found"
    assert "elsewhere.example" in result["could_not_check"][0]["what"]
    task = _task(b, "Fingerprint app.acme.example")
    assert task.status == "could_not_check"
    assert "elsewhere.example" in task.detail


# --- port scan ------------------------------------------------------------------


@pytest.fixture
def no_nmap(monkeypatch):
    monkeypatch.setenv("PATH", "")


@pytest.fixture
def nmap_says(tmp_path, monkeypatch):
    def install(output: str, exit_code: int = 0):
        (tmp_path / "answer").write_text(output)
        script = tmp_path / "nmap"
        script.write_text(f"#!/bin/sh\n/bin/cat {tmp_path}/answer\nexit {exit_code}\n")
        script.chmod(0o755)
        monkeypatch.setenv("PATH", str(tmp_path))

    return install


def _scan(b, ports):
    return port_scan(b.ctx, "127.0.0.1", ports=ports)


def _timeout(*_args, **_kwargs):
    raise TimeoutError("timed out")


def test_silence_from_every_port_is_not_a_clean_scan(bench, no_nmap, monkeypatch):
    monkeypatch.setattr(socket, "create_connection", _timeout)
    b = bench(SCOPE)

    result = _scan(b, [80, 443])

    assert result["outcome"] == "could_not_check"
    assert "2 of 2 ports" in result["could_not_check"][0]["what"]
    assert _task(b, "Port scan 127.0.0.1").status == "could_not_check"


def test_closed_ports_are_a_real_answer(bench, no_nmap):
    with socket.create_server(("127.0.0.1", 0)) as closed:
        port = closed.getsockname()[1]
    b = bench(SCOPE)

    result = _scan(b, [port])

    assert result["outcome"] == "nothing_found"
    assert result["could_not_check"] == []
    assert _task(b, "Port scan 127.0.0.1").status == "done"


# Real output of nmap 7.94, shortened.
NMAP_FILTERED = """\
Nmap scan report for 127.0.0.1
Host is up.

PORT    STATE    SERVICE
80/tcp  filtered http
443/tcp filtered https
"""
NMAP_CLOSED = """\
Nmap scan report for 127.0.0.1
Host is up (0.000030s latency).

PORT   STATE  SERVICE
80/tcp closed http
"""
NMAP_MIXED = """\
Nmap scan report for 127.0.0.1
Host is up (0.000030s latency).
Not shown: 23 filtered tcp ports (no-response)
PORT   STATE SERVICE VERSION
80/tcp open  http    nginx 1.24.0
"""


def test_nmap_silence_is_not_a_clean_scan(bench, nmap_says):
    nmap_says(NMAP_FILTERED)
    assert _scan(bench(SCOPE), [80, 443])["outcome"] == "could_not_check"


def test_nmap_closed_ports_are_a_real_answer(bench, nmap_says):
    nmap_says(NMAP_CLOSED)
    assert _scan(bench(SCOPE), [80])["outcome"] == "nothing_found"


def test_nmap_partly_silent_says_both(bench, nmap_says):
    nmap_says(NMAP_MIXED)

    result = _scan(bench(SCOPE), list(range(80, 104)))

    assert result["outcome"] == "found"
    assert result["open_ports"][0]["version"] == "nginx 1.24.0"
    assert "23 of 24 ports" in result["could_not_check"][0]["what"]


def test_nmap_crash_is_not_a_clean_scan(bench, nmap_says):
    nmap_says("", exit_code=1)
    b = bench(SCOPE)

    assert _scan(b, [80])["outcome"] == "could_not_check"
    assert _task(b, "Port scan 127.0.0.1").status == "could_not_check"


# --- task tree, report and audit log --------------------------------------------


def test_the_report_lists_what_could_not_be_checked(bench, crtsh):
    crtsh(httpx.ConnectError("no route"))
    b = bench(SCOPE)
    subdomain_enum(b.ctx, "acme.example")

    report = b.ctx.engagement.report_markdown(b.ctx.scope.summary())

    section = report.split("## What we could not check")[1].split("\n## ")[0]
    assert "Enumerate subdomains of acme.example" in section
    assert "no route" in section
    assert "[x] Enumerate subdomains" not in report


def test_the_status_lists_what_could_not_be_checked(bench, crtsh):
    crtsh(httpx.ConnectError("no route"))
    b = bench(SCOPE)
    subdomain_enum(b.ctx, "acme.example")

    status = engagement_status(b.ctx)

    assert status["tasks_could_not_check"][0]["title"] == "Enumerate subdomains of acme.example"
    assert status["tasks_done"] == 0


def test_a_later_success_replaces_the_failure(bench, crtsh):
    b = bench(SCOPE)
    crtsh(httpx.ConnectError("no route"))
    subdomain_enum(b.ctx, "acme.example")
    crtsh(httpx.Response(200, json=[]))
    subdomain_enum(b.ctx, "acme.example")

    assert _task(b, "Enumerate subdomains of acme.example").status == "done"


def test_a_failed_check_is_suggested_again(bench, dns_server):
    dns_server.broken.add("app.acme.example")
    b = bench(SCOPE)
    dns_lookup(b.ctx, "app.acme.example")

    again = {(s["tool"], s["target"]) for s in next_steps(b.ctx)["suggestions"]}

    assert ("dns_lookup", "app.acme.example") in again


def test_a_scan_that_found_nothing_is_not_suggested_again(bench):
    b = bench(SCOPE)
    b.ctx.engagement.record_ports("app.acme.example", [])

    tools = {s["tool"] for s in next_steps(b.ctx)["suggestions"]}

    assert "port_scan" not in tools
    assert "http_fingerprint" not in tools  # no web port is open


def test_a_damaged_engagement_file_is_kept_and_reported(tmp_path):
    path = tmp_path / "engagement.json"
    path.write_text('{"findings": [')

    loaded = Engagement.load(path)
    loaded.save()

    assert loaded.status()["tasks_could_not_check"]
    kept = [p for p in tmp_path.iterdir() if p.name != "engagement.json"]
    assert [p.read_text() for p in kept] == ['{"findings": [']


def test_a_crash_is_not_logged_as_completed(bench):
    b = bench(SCOPE)

    with pytest.raises(ZeroDivisionError), b.ctx.guard(
        tool="t", target="app.acme.example", arguments={}
    ):
        raise ZeroDivisionError

    assert [row["status"] for row in b.audit()] == ["allowed", "error"]
