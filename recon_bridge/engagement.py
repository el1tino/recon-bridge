"""Engagement state — a resumable Pentesting-Task-Tree for reconnaissance.

Inspired by PentestGPT's Pentesting Task Tree (PTT): a single, inspectable
structure that holds everything learned so far about an engagement, so each
recon phase's findings can seed the next. Where PentestGPT drives the tree with
cooperating LLM sessions, recon-bridge keeps the *state* layer deterministic and
model-agnostic — any LLM front-end (Claude, ChatGPT, …) reads and advances the
same tree through the MCP tools, and nothing here depends on a model being
present at all.

Three things live here:

* **Assets** — hosts the toolkit has touched, with what is known about each
  (resolved IPs, open ports, whether it has been fingerprinted / resolved).
  The recon tools feed this automatically as they run.
* **Findings** — timestamped observations (a discovered subdomain, an open
  port, a missing security header), each tied to the tool that produced it.
* **Tasks** — a small phased tree (discovery → enumeration → analysis). Tools
  append the steps they complete; ``suggest_next_steps`` appends *pending*
  steps derived from the current findings. This is the PTT: a living to-do the
  operator can inspect (``todo``), advance (``next``), and turn into a report.

State persists to a JSON file so a long engagement survives a restart. It never
reaches out to the network and never widens scope: suggestions are always
filtered through the same ``Scope`` the rest of the toolkit obeys, so the tree
can only ever point at targets you are already authorized to test.
"""

from __future__ import annotations

import datetime as _dt
import html
import json
import re
import threading
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # avoid a runtime import cycle; Scope is only used for typing
    from .scope import Scope

REPORT_HEADING = "# Recon report"

# The levels of the exposure report in the words of the task tree.
_SEVERITY = {"Fix today": "high", "Fix soon": "medium", "Good to know": "low"}

# In the order to try them.
_WEB_PORTS = (443, 80, 8443, 8080, 8000, 8888)


_MARKDOWN = re.compile(r"([\\`*_|~])")
# Many programs also make a link of "www.x.example" and "name@x.example".
_LINK_START = re.compile(r"www(?=\.)|@", re.IGNORECASE)


def plain(text: Any, *, our_host: bool = False) -> str:
    """Make text safe to show in the report: one line, not too long, and with no
    working Markdown or HTML. Much of it comes from the target. ``our_host`` is for
    a host name that the guard checked, so that it can be copied."""
    line = " ".join(str(text).split())
    if len(line) > 300:
        line = line[:300] + "…"
    line = html.escape(line, quote=False).replace("[", "&#91;").replace("]", "&#93;")
    if not our_host:  # no automatic links
        line = _LINK_START.sub("\\g<0>\u200b", line).replace("://", ":\u200b//")
    return _MARKDOWN.sub(r"\\\1", line)


def _web_address(host: str, port: int) -> str:
    scheme = "https" if port in (443, 8443) else "http"
    name = f"[{host}]" if ":" in host else host
    return f"{scheme}://{name}" + ("" if port in (80, 443) else f":{port}")


def _now() -> str:
    return _dt.datetime.now(_dt.UTC).isoformat()


@dataclass
class Finding:
    """One timestamped observation, attributed to the tool that produced it."""

    category: str  # asset | open-port | web-service | header-gap | exposure | note
    target: str
    title: str
    source_tool: str
    severity: str = "info"  # info | low | medium | high
    detail: dict[str, Any] = field(default_factory=dict)
    ts: str = field(default_factory=_now)
    id: str = field(default_factory=lambda: str(uuid.uuid4()))


@dataclass
class Task:
    """A node in the task tree: a step a tool ran, or one that is suggested."""

    phase: str  # discovery | enumeration | analysis
    title: str
    status: str = "done"  # done | pending | could_not_check
    origin: str = "manual"  # tool name, "suggested", or "manual"
    detail: str = ""
    ts: str = field(default_factory=_now)
    id: str = field(default_factory=lambda: str(uuid.uuid4()))


_PHASES = ["discovery", "enumeration", "analysis"]

# How each recon tool appears in the tree: (phase, title).
_STEPS = {
    "subdomain_enum": ("discovery", "Enumerate subdomains of {}"),
    "dns_lookup": ("discovery", "DNS lookup for {}"),
    "port_scan": ("enumeration", "Port scan {}"),
    "http_fingerprint": ("enumeration", "Fingerprint {}"),
    "check_exposure": ("enumeration", "Exposure check of {}"),
}


class Engagement:
    """The task tree + findings + asset map for one engagement, persisted to JSON.

    All mutating methods are safe to call from multiple tool threads and save
    after each change, so the on-disk file is always a faithful snapshot.
    """

    def __init__(self, path: Path):
        self.path = path
        self.started: str = _now()
        self.assets: dict[str, dict[str, Any]] = {}
        self.findings: list[Finding] = []
        self.tasks: list[Task] = []
        # The exposure check of each domain, so it can stop and go on later.
        self.exposure: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()

    # ---- persistence ---------------------------------------------------

    @classmethod
    def load(cls, path: Path) -> Engagement:
        eng = cls(path)
        if not path.exists():
            return eng
        text = path.read_text(encoding="utf-8")
        try:
            data = json.loads(text)
            eng.started = data.get("started", eng.started)
            eng.assets = data.get("assets", {})
            eng.findings = [Finding(**f) for f in data.get("findings", [])]
            eng.tasks = [Task(**t) for t in data.get("tasks", [])]
            eng.exposure = data.get("exposure", {})
        except (ValueError, TypeError, AttributeError) as exc:
            # Start again, but keep the damaged file and say that it happened.
            # Otherwise lost results would look like no results.
            eng = cls(path)
            kept = path.with_name(f"{path.name}.damaged-{uuid.uuid4().hex[:8]}")
            path.rename(kept)
            eng.log_task(
                phase="discovery", title="Read the earlier results", origin="engagement",
                status="could_not_check", detail=f"The file was damaged ({exc}). Kept as {kept.name}.",
            )
        return eng

    def save(self) -> None:
        with self._lock:
            payload = {
                "started": self.started,
                "assets": self.assets,
                "findings": [asdict(f) for f in self.findings],
                "tasks": [asdict(t) for t in self.tasks],
                "exposure": self.exposure,
            }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.path)  # atomic swap so a crash never leaves a half-written file

    # ---- low-level mutation -------------------------------------------

    def _asset(self, host: str) -> dict[str, Any]:
        return self.assets.setdefault(
            host.lower(),
            {"ips": [], "ports": [], "fingerprinted": False, "resolved": False, "first_seen": _now()},
        )

    def add_finding(
        self,
        *,
        category: str,
        target: str,
        title: str,
        source_tool: str,
        severity: str = "info",
        detail: dict[str, Any] | None = None,
    ) -> Finding | None:
        """Append a finding, de-duplicating on (category, target, title)."""
        with self._lock:
            for existing in self.findings:
                if (existing.category, existing.target.lower(), existing.title) == (
                    category, target.lower(), title
                ):
                    return None
            finding = Finding(
                category=category, target=target, title=title,
                source_tool=source_tool, severity=severity, detail=detail or {},
            )
            self.findings.append(finding)
            return finding

    def log_task(
        self, *, phase: str, title: str, origin: str, status: str = "done", detail: str = ""
    ) -> Task | None:
        """Add a task, or update the one with the same title. The latest run of a
        step decides its status. A suggestion never replaces a step that ran."""
        with self._lock:
            for existing in self.tasks:
                if existing.title == title:
                    if status != "pending":
                        existing.status = status
                        existing.origin = origin
                        existing.detail = detail
                        existing.ts = _now()
                    return None
            task = Task(phase=phase, title=title, status=status, origin=origin, detail=detail)
            self.tasks.append(task)
            return task

    # ---- high-level recorders the recon tools call --------------------

    def _log_step(self, tool: str, target: str, *, status: str = "done", detail: str = "") -> None:
        phase, title = _STEPS[tool]
        self.log_task(
            phase=phase, title=title.format(target), detail=detail, status=status,
            origin="suggested" if status == "pending" else tool,
        )

    def record_failure(self, tool: str, target: str, why: str) -> None:
        """Record that a step did not work. It adds no finding, because nothing
        was learned, and the step stays open."""
        with self._lock:
            self._asset(target)
            self._log_step(tool, target, status="could_not_check", detail=why)
            self.save()

    def record_subdomains(self, domain: str, names: list[str]) -> None:
        with self._lock:
            for name in names:
                self._asset(name)
                self.add_finding(
                    category="asset", target=name,
                    title=f"Subdomain of {domain} in scope",
                    source_tool="subdomain_enum",
                )
            self._log_step(
                "subdomain_enum", domain,
                detail=f"{len(names)} in-scope name(s) via Certificate Transparency",
            )
            self.save()

    def record_dns(
        self, host: str, ips: list[str], record_types: list[str], points_to: list[str] | None = None
    ) -> None:
        with self._lock:
            asset = self._asset(host)
            asset["resolved"] = True
            asset["ips"] = sorted(set(asset["ips"]) | set(ips))
            asset["points_to"] = points_to or []
            if ips or record_types:
                self.add_finding(
                    category="asset", target=host,
                    title="Resolved via DNS",
                    source_tool="dns_lookup",
                    detail={"ips": ips, "record_types": record_types},
                )
            self._log_step("dns_lookup", host, detail=f"{len(ips)} address(es)")
            self.save()

    def record_ports(self, target: str, open_ports: list[dict[str, Any]]) -> None:
        with self._lock:
            asset = self._asset(target)
            nums = [p["port"] for p in open_ports if "port" in p]
            asset["ports"] = sorted(set(asset["ports"]) | set(nums))
            asset["scanned"] = True
            for p in open_ports:
                svc = p.get("service") or "unknown"
                self.add_finding(
                    category="open-port", target=target,
                    title=f"Open port {p.get('port')}/tcp ({svc})",
                    source_tool="port_scan", severity="low",
                    detail={k: p.get(k) for k in ("port", "service", "version")},
                )
            self._log_step("port_scan", target, detail=f"{len(nums)} open port(s)")
            self.save()

    def record_http(self, host: str, result: dict[str, Any], seen_on: str | None = None) -> None:
        """Record a web check of ``host``. After a redirect, ``seen_on`` is the
        host that really answered, and the findings belong to that one."""
        seen_on = seen_on or host
        with self._lock:
            for name in (host, seen_on):
                self._asset(name)["fingerprinted"] = True
            if result.get("reachable"):
                self.add_finding(
                    category="web-service", target=seen_on,
                    title=f"HTTP service ({result.get('final_status')})",
                    source_tool="http_fingerprint",
                    detail={
                        "server": result.get("server"),
                        "title": result.get("title"),
                        "url": result.get("url"),
                    },
                )
                missing = result.get("security_headers_missing") or []
                if missing:
                    sev = "medium" if len(missing) >= 3 else "low"
                    self.add_finding(
                        category="header-gap", target=seen_on,
                        title=f"{len(missing)} security header(s) missing",
                        source_tool="http_fingerprint", severity=sev,
                        detail={"missing": missing},
                    )
            self._log_step(
                "http_fingerprint", host,
                detail="" if result.get("reachable") else "no web server: the name has no address",
            )
            self.save()

    def record_exposure(
        self, domain: str, findings: list[tuple[str, dict[str, Any]]], problem: str = ""
    ) -> None:
        """Record a finished exposure check. It replaces the earlier one, so a
        problem that is gone does not stay in the list."""
        with self._lock:
            self.findings = [
                f for f in self.findings
                if f.category != "exposure" or f.detail.get("checked_domain") != domain
            ]
            for level, found in findings:
                ending = f", ends with {found['ends_with']}" if "ends_with" in found else ""
                self.add_finding(
                    category="exposure", target=found["host"],
                    title=f"{found['what']}{ending} ({found['place']})",
                    source_tool="check_exposure", severity=_SEVERITY[level],
                    detail={"checked_domain": domain, **found},
                )
            self._log_step(
                "check_exposure", domain,
                status="could_not_check" if problem else "done",
                detail=problem or f"{len(findings)} thing(s) visible from outside",
            )
            self.save()

    # ---- the PTT engine: suggest the next in-scope recon steps --------

    def suggest_next_steps(self, scope: Scope) -> list[dict[str, str]]:
        """Derive the next recon actions from what is known, filtered to scope.

        Deterministic and rule-based — the "forward-passing findings" idea from
        PentestGPT without needing a second model. Each suggestion is also
        materialised as a *pending* task so it shows up in ``todo`` until a tool
        completes the matching step.
        """
        suggestions: list[dict[str, str]] = []

        def add(tool: str, target: str, why: str, step_target: str | None = None) -> None:
            suggestions.append({"tool": tool, "target": target, "why": why})
            self._log_step(tool, step_target or target, status="pending", detail=why)

        with self._lock:
            failed = {t.title for t in self.tasks if t.status == "could_not_check"}
            for pattern in scope.allow_hosts:
                if not pattern.startswith("*."):
                    if not self.assets:
                        add("dns_lookup", pattern,
                            "No assets discovered yet; resolve this in-scope host.")
                    continue
                apex = pattern[2:]
                if not self.assets:
                    add("subdomain_enum", apex,
                        "No assets discovered yet; enumerate the apex from CT logs.")
                elif _STEPS["subdomain_enum"][1].format(apex) in failed:
                    add("subdomain_enum", apex, "The last search did not work; try it again.")

            for host, info in sorted(self.assets.items()):
                if not scope.allows(host):
                    continue
                if not info.get("resolved"):
                    add("dns_lookup", host,
                        "Asset not yet resolved; DNS maps it to addresses and reveals mail/NS records.")
                if not scope.may_contact(host, info.get("points_to", [])):
                    continue  # another company's service: only note the DNS information
                scanned = info.get("scanned", bool(info.get("ports")))
                if not scanned:
                    add("port_scan", host,
                        "No port data yet; enumerate exposed TCP services.")
                # Before a scan nothing is known, so try the usual https port.
                web_ports = [p for p in _WEB_PORTS if p in info.get("ports", [])] if scanned else [443]
                port = next((p for p in web_ports if scope.allows(host, p)), None)
                if port and not info.get("fingerprinted"):
                    add("http_fingerprint", _web_address(host, port),
                        "Web port open (or ports unknown); fingerprint headers and banner.",
                        step_target=host)

            gaps = [f for f in self.findings if f.category == "header-gap"]
            if gaps:
                why = f"{len(gaps)} host(s) have missing security headers; capture them in the report."
                suggestions.append({"tool": "export_report", "target": "engagement", "why": why})
                self.log_task(
                    phase="analysis", origin="suggested", status="pending", detail=why,
                    title="Review security-header gaps and export report",
                )

            self.save()
        return suggestions

    # ---- read views ----------------------------------------------------

    def status(self) -> dict[str, Any]:
        with self._lock:
            by_sev: dict[str, int] = {}
            for f in self.findings:
                by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            pending = [t.title for t in self.tasks if t.status == "pending"]
            return {
                "started": self.started,
                "assets": len(self.assets),
                "findings_total": len(self.findings),
                "findings_by_severity": by_sev,
                "tasks_done": sum(1 for t in self.tasks if t.status == "done"),
                "tasks_pending": pending,
                "tasks_could_not_check": [
                    {"title": t.title, "why": t.detail}
                    for t in self.tasks if t.status == "could_not_check"
                ],
                "asset_detail": self.assets,
            }

    def report_markdown(self, scope_summary: dict[str, Any]) -> str:
        """Render the tree as a Markdown recon report (the roadmap's export)."""
        with self._lock:
            lines: list[str] = []
            lines.append(f"{REPORT_HEADING} — {plain(scope_summary.get('engagement', 'engagement'))}")
            lines.append("")
            lines.append(f"- **Authorized by:** {plain(scope_summary.get('authorized_by', 'UNSPECIFIED'))}")
            lines.append(f"- **Scope expires:** {scope_summary.get('expires') or 'n/a'}")
            lines.append(f"- **Started:** {self.started}")
            lines.append(f"- **Generated:** {_now()}")
            lines.append("")

            lines.append("## Assets")
            lines.append("")
            if self.assets:
                lines.append("| Host | Points to | Addresses | Open ports | Fingerprinted |")
                lines.append("| --- | --- | --- | --- | --- |")
                for host, info in sorted(self.assets.items()):
                    ips = ", ".join(info.get("ips") or []) or "—"
                    ports = ", ".join(str(p) for p in info.get("ports") or []) or "—"
                    fp = "yes" if info.get("fingerprinted") else "no"
                    alias = plain(" → ".join(info.get("points_to") or [])) or "—"
                    name = plain(host, our_host=True)
                    lines.append(f"| {name} | {alias} | {plain(ips)} | {ports} | {fp} |")
            else:
                lines.append("_No assets recorded yet._")
            lines.append("")

            lines.append("## Findings")
            lines.append("")
            notable = [f for f in self.findings if f.severity != "info"]
            if notable:
                lines.append("| Severity | Target | Finding | Tool |")
                lines.append("| --- | --- | --- | --- |")
                order = {"high": 0, "medium": 1, "low": 2, "info": 3}
                for f in sorted(notable, key=lambda x: order.get(x.severity, 9)):
                    target, title = plain(f.target), plain(f.title)
                    lines.append(f"| {f.severity} | {target} | {title} | {f.source_tool} |")
            else:
                lines.append("_No notable (low/medium/high) findings recorded._")
            lines.append("")

            lines.append("## What we could not check")
            lines.append("")
            failed = [t for t in self.tasks if t.status == "could_not_check"]
            if failed:
                lines.append("These steps did not work. That is not the same as finding nothing.")
                lines.append("")
                lines.extend(f"- {plain(t.title)} — {plain(t.detail)}" for t in failed)
            else:
                lines.append("_Every step that ran gave an answer._")
            lines.append("")

            phases = {p: [t for t in self.tasks if t.phase == p] for p in _PHASES}
            lines.append("## Task tree")
            lines.append("")
            for phase in _PHASES:
                tasks = phases[phase]
                if not tasks:
                    continue
                lines.append(f"### {phase.capitalize()}")
                for t in tasks:
                    mark = {"done": "x", "could_not_check": "!"}.get(t.status, " ")
                    suffix = f" — {plain(t.detail)}" if t.detail else ""
                    lines.append(f"- [{mark}] {plain(t.title)}{suffix}")
                lines.append("")
            return "\n".join(lines).rstrip() + "\n"
