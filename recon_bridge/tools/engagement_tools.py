"""Operator controls over the engagement task tree (PTT).

These tools are the human-in-the-loop controls PentestGPT exposes — inspect the
to-do (``engagement_status``), ask what to do next (``next_steps``), ask what is
in scope (``explain_scope``), jot an observation (``record_finding``), and turn
the tree into a report (``export_report``). Unlike the recon tools, none of
these touch the network: they read and advance local state only, so they never
need (and never perform) a scoped network action. ``next_steps`` still filters
every suggestion through the engagement scope, so it can only ever point at
authorized targets.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..context import Context
from ..engagement import REPORT_HEADING
from ..ownership import OwnershipError


def explain_scope(ctx: Context) -> dict[str, Any]:
    """Report exactly what this engagement authorizes — the ``discuss`` control.

    Lets the operator (or the model) see the authorization boundary without
    guessing: allowed hosts/CIDRs, the port allowlist, and the expiry.
    """
    summary = ctx.scope.summary()
    summary["note"] = (
        "Tools act only on these targets. Anything else — including loopback, "
        "private ranges, and the cloud metadata endpoint — is refused."
    )
    try:
        summary["ownership"] = [proof.summary() for proof in ctx.ownership.proofs()]
    except OwnershipError as exc:
        summary["ownership"] = str(exc)
    return summary


def engagement_status(ctx: Context) -> dict[str, Any]:
    """Show the current task tree, findings tally, and pending steps (``todo``)."""
    return ctx.engagement.status()


def next_steps(ctx: Context) -> dict[str, Any]:
    """Suggest the next in-scope recon actions from current findings (``next``).

    Deterministic: derived from what the tree already knows and filtered through
    scope. Each suggestion is also recorded as a pending task.
    """
    suggestions = ctx.engagement.suggest_next_steps(ctx.scope)
    return {
        "suggestions": suggestions,
        "count": len(suggestions),
        "note": (
            "No further automated recon suggested from current findings."
            if not suggestions
            else "Each suggestion names a tool and an in-scope target; run them to advance the tree."
        ),
    }


_REPORT_NAME = re.compile(r"recon-report[\w.-]*\.md")


def record_finding(
    ctx: Context,
    target: str,
    title: str,
    severity: str = "info",
    detail: str = "",
) -> dict[str, Any]:
    """Record a manual observation in the tree (an operator note).

    A local annotation only — it performs no network action. ``severity`` is one
    of info|low|medium|high.
    """
    sev = severity.lower()
    if sev not in {"info", "low", "medium", "high"}:
        sev = "info"
    finding = ctx.engagement.add_finding(
        category="note",
        target=target,
        title=title,
        source_tool="record_finding",
        severity=sev,
        detail={"note": detail} if detail else {},
    )
    ctx.engagement.save()
    return {
        "recorded": finding is not None,
        "duplicate": finding is None,
        "target": target,
        "title": title,
        "severity": sev,
    }


def export_report(ctx: Context, path: str | None = None) -> dict[str, Any]:
    """Render the task tree as a Markdown recon report and write it to disk.

    Defaults to ./recon-report.md. Returns the path plus a short preview.

    A model picks the path, and it may have read a hostile web page. So the name
    must show that it is a report: a file such as CLAUDE.md would be read as
    instructions by the next AI. It also never replaces anything but a report.
    """
    markdown = ctx.engagement.report_markdown(ctx.scope.summary())
    out = Path(path or "recon-report.md")
    if out.parent not in (Path("."), Path("reports")) or not _REPORT_NAME.fullmatch(out.name):
        raise ctx.refuse(
            tool="export_report", target=str(out), arguments={"path": path},
            reason="Use the name recon-report.md, or reports/recon-report-<name>.md for more than one.",
        )
    write_report(ctx, "export_report", {out: (REPORT_HEADING, markdown)})
    preview = "\n".join(markdown.splitlines()[:20])
    return {"path": str(out), "bytes": len(markdown), "preview": preview}


def write_report(ctx: Context, tool: str, files: dict[Path, tuple[str, str]]) -> None:
    """Write ``{path: (heading, text)}``. A file that exists is only replaced if it
    starts with the same heading, so it is an earlier report. If one file is
    refused, none is written."""
    for out, (heading, _text) in files.items():
        reason = None
        if not out.resolve().is_relative_to(Path.cwd()):
            reason = "A report must be inside the working folder."
        elif out.exists() and not out.read_text(encoding="utf-8", errors="replace").startswith(heading):
            reason = f"{out} exists and is not a report, so it was left alone."
        if reason:
            raise ctx.refuse(tool=tool, target=str(out), arguments={"path": str(out)}, reason=reason)
    for out, (_heading, text) in files.items():
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
