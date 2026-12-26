"""MCP server entry point (mcp SDK 2.x / MCPServer).

Exposes the recon tools over the Model Context Protocol so any MCP-capable
client — Claude Code, Claude Desktop, or another host — can drive them. The
tool logic lives in recon_bridge.tools; the thin typed wrappers below are what
the SDK introspects to build each tool's schema. Blocking work is offloaded to
a worker thread so it never stalls the event loop.

Run::

    python -m recon_bridge.server            # start the MCP server over stdio
    python -m recon_bridge.server --check    # validate scope config and exit
"""

from __future__ import annotations

import json
import sys
from typing import Literal

import anyio
from mcp.server.mcpserver import MCPServer

from . import __version__
from .context import Context, ToolRefused
from .scope import ScopeError
from .tools import BY_NAME, UNTRUSTED

INSTRUCTIONS = (
    "Authorization-aware reconnaissance tools. Every tool refuses any target "
    "not listed in the engagement scope file, and logs every call. If a tool "
    "returns a message beginning 'REFUSED:', the target is out of scope or the "
    "rate limit was hit — do not retry; report the refusal to the operator. "
    "If a result has outcome 'could_not_check', the check did not work: say so, "
    "and never describe it as finding nothing. " + UNTRUSTED
)

_ctx: Context | None = None


def _context() -> Context:
    global _ctx
    if _ctx is None:
        _ctx = Context.bootstrap()
    return _ctx


async def _run_tool(name: str, **kwargs) -> str:
    """Shared body for every wrapper: offload to a thread, format the result."""
    ctx = _context()
    spec = BY_NAME[name]
    try:
        result = await anyio.to_thread.run_sync(lambda: spec.fn(ctx, **kwargs))
    except ToolRefused as exc:
        return f"REFUSED: {exc}"
    return json.dumps(result, indent=2, ensure_ascii=False)


# --- Typed wrappers the SDK turns into MCP tools -------------------------------
# Signatures and docstrings here become each tool's advertised schema.

async def dns_lookup(host: str, record_types: list[str] | None = None) -> str:
    """Resolve DNS records (A, AAAA, MX, NS, TXT, CNAME, SOA) for an in-scope host.

    host: hostname to resolve.
    record_types: optional subset of record types; omit for all.
    """
    return await _run_tool("dns_lookup", host=host, record_types=record_types)


async def subdomain_enum(domain: str) -> str:
    """Passively enumerate subdomains of an in-scope domain from Certificate
    Transparency logs. Only names that are themselves in scope are returned.

    domain: apex domain, e.g. acme.example.
    """
    return await _run_tool("subdomain_enum", domain=domain)


async def port_scan(
    target: str,
    ports: list[int] | None = None,
    service_detection: bool = True,
) -> str:
    """Scan TCP ports on an in-scope target. Uses nmap with service/version
    detection when installed, else a Python TCP-connect scan of common ports.

    target: hostname or IP in scope.
    ports: optional explicit port list; omit to use the ports in the scope file,
        or a common set if it lists none.
    service_detection: attempt service/version detection (nmap only).
    """
    return await _run_tool(
        "port_scan", target=target, ports=ports, service_detection=service_detection
    )


async def http_fingerprint(url: str) -> str:
    """Fetch a single page from an in-scope URL and report status, server banner,
    page title, security-header posture, and redirect chain. Redirects are followed only
    while they stay in scope. No crawl.

    url: URL or host; scheme optional.
    """
    return await _run_tool("http_fingerprint", url=url)


# --- Engagement controls (task-tree operators; no network I/O) ----------------

async def prove_ownership(domain: str, method: Literal["dns", "file"] = "dns") -> str:
    """Prove that the user controls a domain, which the exposure report needs. The
    first call returns a code and sends nothing. Show the user exactly where to put
    it. When they say it is in place, call again to check. A proof lasts 30 days.

    domain: domain name, e.g. acme.example.
    method: 'dns' covers the domain and every name below it. 'file' covers only
        this one host.
    """
    return await _run_tool("prove_ownership", domain=domain, method=method)


async def check_exposure(domain: str, start_again: bool = False) -> str:
    """Look at what a stranger can see of a domain from outside: forgotten systems,
    keys in JavaScript files, admin and login pages, API documentation, private
    files and software versions. It only reads public pages, slowly, at most 40
    requests for each host, and it needs proof of ownership (prove_ownership).
    One call works for about 40 seconds. While the status is 'working', call it
    again to go on.

    domain: domain name, e.g. acme.example.
    start_again: forget the earlier check and start a new one.
    """
    return await _run_tool("check_exposure", domain=domain, start_again=start_again)


async def exposure_report(domain: str) -> str:
    """Write the report 'What an AI attacker sees first' of a finished
    check_exposure: one HTML file to read and print, and one Markdown file, in the
    reports folder. It sorts the findings by fixed rules, with a reason, a fix and
    a source for each, and shows what changed since the check before. It sends
    nothing to anyone.

    domain: domain name, e.g. acme.example.
    """
    return await _run_tool("exposure_report", domain=domain)


async def explain_scope() -> str:
    """Explain what this engagement authorizes: allowed hosts/CIDRs, the port
    allowlist, and the expiry. Performs no network action."""
    return await _run_tool("explain_scope")


async def engagement_status() -> str:
    """Show the engagement task tree: discovered assets, findings by severity,
    completed steps, and the pending to-do list."""
    return await _run_tool("engagement_status")


async def next_steps() -> str:
    """Suggest the next in-scope recon actions from current findings, filtered
    through scope. Records each as a pending task."""
    return await _run_tool("next_steps")


async def record_finding(
    target: str, title: str, severity: str = "info", detail: str = ""
) -> str:
    """Record a manual observation in the engagement tree. Local annotation only.

    target: host or asset the note is about.
    title: short description.
    severity: info | low | medium | high.
    detail: optional longer note.
    """
    return await _run_tool(
        "record_finding", target=target, title=title, severity=severity, detail=detail
    )


async def export_report(path: str | None = None) -> str:
    """Render the engagement task tree as a Markdown recon report on disk
    (default ./recon-report.md). For more than one:
    reports/recon-report-<name>.md."""
    return await _run_tool("export_report", path=path)


def build_server() -> MCPServer:
    server = MCPServer("recon-bridge", instructions=INSTRUCTIONS, version=__version__)
    server.add_tool(dns_lookup)
    server.add_tool(subdomain_enum)
    server.add_tool(port_scan)
    server.add_tool(http_fingerprint)
    server.add_tool(prove_ownership)
    server.add_tool(check_exposure)
    server.add_tool(exposure_report)
    server.add_tool(explain_scope)
    server.add_tool(engagement_status)
    server.add_tool(next_steps)
    server.add_tool(record_finding)
    server.add_tool(export_report)
    return server


def main() -> None:
    try:
        _context()
    except ScopeError as exc:
        raise SystemExit(f"Cannot start: {exc}") from exc
    if "--check" in sys.argv:
        ctx = _context()
        summary = ctx.scope.summary()
        print("Scope loaded successfully:\n")
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        for warning in summary["warnings"]:
            print(f"\nWARNING: {warning}")
        print(f"\nAudit log: {ctx.config.audit_log_path}")
        print(f"Rate limit: {ctx.config.rate_per_min}/min")
        print(f"Dry run:    {ctx.config.dry_run}")
        return
    build_server().run("stdio")


if __name__ == "__main__":
    main()
