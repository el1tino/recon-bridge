"""Write the report of a finished exposure check. It sends nothing to anyone."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .. import exposure, report, rules
from ..context import Context
from ..scope import is_host_name, spelled
from .engagement_tools import write_report

TOOL = "exposure_report"
# Git ignores this folder, because a report names real systems.
FOLDER = Path("reports")


def exposure_report(ctx: Context, domain: str) -> dict[str, Any]:
    name = spelled(domain.strip())
    arguments = {"domain": name}
    if not is_host_name(name):
        raise ctx.refuse(
            tool=TOOL, target=name, arguments=arguments,
            reason="Give one domain name, such as acme.example, without https:// or a star.",
        )
    state = exposure.saved(ctx, name)
    if state is None or not state["finished"]:
        return {
            "domain": name,
            "status": "check_not_finished" if state else "no_check_yet",
            "next": "Call check_exposure with this domain until its status is 'done'.",
        }

    made = report.build(name, state, exposure.result(ctx, state)["hosts"], ctx.scope.summary())
    page, text = FOLDER / f"{name}.html", FOLDER / f"{name}.md"
    files = {
        page: (report.HTML_HEADING, report.to_html(made)),
        text: (report.MARKDOWN_HEADING, report.to_markdown(made)),
    }
    write_report(ctx, TOOL, files)
    ctx.audit.record(tool=TOOL, target=name, arguments=arguments, status="completed")
    answer: dict[str, Any] = {
        "domain": name,
        "status": "written",
        "html": str(page),
        "markdown": str(text),
        "summary": made.summary,
        "counts": {level: made.count(level) for level in rules.LEVELS},
        "could_not_check": len(made.gaps),
    }
    if made.compared_with:
        answer["changes"] = {
            "new": len(made.new),
            "fixed": len(made.fixed),
            "still_open": len(made.still_open),
            "not_checked_again": len(made.not_checked_again),
        }
    answer["next"] = "Tell the user where the files are. Any browser can open and print the HTML file."
    return answer
