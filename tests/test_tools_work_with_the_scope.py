"""The tools must be usable with the scope files that the docs recommend."""

import socket

import httpx
import pytest

from recon_bridge.context import ToolRefused
from recon_bridge.tools.engagement_tools import export_report, next_steps
from recon_bridge.tools.port_scan import port_scan
from recon_bridge.tools.subdomain_enum import subdomain_enum

WILDCARD_ONLY = """
    expires: "2099-01-01"
    allow:
      hosts: ["*.acme.example"]
"""


def _certificates(monkeypatch, *names):
    def get(url, **_options):
        rows = [{"name_value": name} for name in names]
        return httpx.Response(200, json=rows, request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx, "get", get)


def _suggested(b):
    return {(s["tool"], s["target"]) for s in next_steps(b.ctx)["suggestions"]}


# --- certificate log search -----------------------------------------------------


def test_permission_for_the_subdomains_is_enough_to_search_for_them(bench, monkeypatch):
    # The search asks crt.sh. It sends nothing to acme.example itself.
    _certificates(monkeypatch, "app.acme.example", "acme.example")

    result = subdomain_enum(bench(WILDCARD_ONLY).ctx, "acme.example")

    assert result["subdomains"] == ["app.acme.example"]
    assert result["dropped_out_of_scope"] == 1


@pytest.mark.parametrize("domain", ["other.example", "app.acme.example.other.example", "example"])
def test_a_search_under_another_domain_is_still_refused(bench, monkeypatch, domain):
    _certificates(monkeypatch)
    with pytest.raises(ToolRefused):
        subdomain_enum(bench(WILDCARD_ONLY).ctx, domain)


def test_a_certificate_name_that_is_not_a_host_name_is_ignored(bench, monkeypatch):
    # Anyone can put text in a public certificate log.
    _certificates(monkeypatch, "<img src=x>.acme.example", "a b.acme.example", "ok.acme.example")

    result = subdomain_enum(bench(WILDCARD_ONLY).ctx, "acme.example")

    assert result["subdomains"] == ["ok.acme.example"]


def test_a_failed_search_is_suggested_again(bench, monkeypatch):
    def down(url, **_options):
        raise httpx.ConnectError("no route")

    monkeypatch.setattr(httpx, "get", down)
    b = bench(WILDCARD_ONLY)
    subdomain_enum(b.ctx, "acme.example")

    assert ("subdomain_enum", "acme.example") in _suggested(b)


# --- port scan ------------------------------------------------------------------


def test_a_scan_without_a_port_list_uses_the_ports_in_the_scope(bench, monkeypatch, network):
    monkeypatch.setenv("PATH", "")
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        b = bench(f"""
            expires: "2099-01-01"
            allow:
              cidrs: [127.0.0.1/32]
            ports: [{port}]
        """)

        result = port_scan(b.ctx, "127.0.0.1")

    assert [p["port"] for p in result["open_ports"]] == [port]
    assert network.contacted == [("127.0.0.1", port)]


# --- suggestions ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("port", "address"),
    [
        (443, "https://app.acme.example"),
        (80, "http://app.acme.example"),
        (8080, "http://app.acme.example:8080"),
        (8443, "https://app.acme.example:8443"),
    ],
)
def test_a_suggested_web_check_goes_to_the_open_port(bench, port, address):
    b = bench(WILDCARD_ONLY)
    b.ctx.engagement.record_ports("app.acme.example", [{"port": port, "service": "http"}])

    assert ("http_fingerprint", address) in _suggested(b)


def test_a_web_check_on_a_port_outside_the_scope_is_not_suggested(bench):
    b = bench(WILDCARD_ONLY + "    ports: [8080]\n")
    b.ctx.engagement.record_subdomains("acme.example", ["app.acme.example"])

    assert "http_fingerprint" not in {tool for tool, _ in _suggested(b)}


# --- report file ----------------------------------------------------------------


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    folder = tmp_path / "work"
    folder.mkdir()
    monkeypatch.chdir(folder)
    return folder


def test_a_report_can_be_written_again(bench, workdir):
    b = bench(WILDCARD_ONLY)
    export_report(b.ctx)
    export_report(b.ctx)
    export_report(b.ctx, "reports/recon-report-first.md")

    assert (workdir / "recon-report.md").read_text().startswith("# Recon report")
    assert (workdir / "reports" / "recon-report-first.md").exists()


@pytest.mark.parametrize("path", ["../outside.md", "/tmp/outside.md", "scope.yaml", "notes.txt", "link/x.md"])
def test_a_report_is_only_written_as_markdown_in_this_folder(bench, workdir, path):
    # A model chooses this path, and it may have read a hostile web page.
    (workdir / "link").symlink_to(workdir.parent)
    before = sorted(workdir.parent.rglob("*"))
    b = bench(WILDCARD_ONLY)

    with pytest.raises(ToolRefused):
        export_report(b.ctx, path)

    after = [p for p in sorted(workdir.parent.rglob("*")) if p.name not in ("audit.jsonl", "scope.yaml")]
    assert [p for p in after if p not in before] == []
    assert len(b.audit("refused")) == 1


def test_a_report_never_replaces_another_document(bench, workdir):
    (workdir / "README.md").write_text("my own text")

    with pytest.raises(ToolRefused):
        export_report(bench(WILDCARD_ONLY).ctx, "README.md")

    assert (workdir / "README.md").read_text() == "my own text"
