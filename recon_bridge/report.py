"""Write "What an AI attacker sees first" as one HTML file and as Markdown.

Both come from the same ``Report``, so they always say the same. The HTML file
has no scripts and loads nothing. Text from a website is only ever shown as
text: it is escaped, and its addresses are not links.
"""

from __future__ import annotations

import datetime as _dt
import html
import itertools
from dataclasses import dataclass
from typing import Any

from . import __version__, rules
from .engagement import plain

TITLE = "What an AI attacker sees first"
HTML_HEADING = "<!doctype html>\n<!-- recon-bridge exposure report -->\n"
MARKDOWN_HEADING = f"# {TITLE}"

_NOTHING = "We found nothing in these checks. That does not mean there is nothing to find."
_ORDER = (
    "Fixed rules decide the order of this report, not an AI model. The order is our own choice. "
    "Microsoft says that these tools start with port scans and web addresses. Beyond that, "
    "no source says in which order they try things."
)
_NEVER_VISIBLE = (
    "Weak permissions inside the company, such as people who can open more than they need.",
    "Weak or stolen passwords. We never try to log in.",
    "Whether a key that we found still works. We never test one.",
    "Pages behind a login, and pages that are built by JavaScript.",
    "Addresses that are not on our short list, and hosts that are in no public list.",
    "Whether your software has known weaknesses. We only show the version.",
)
_STATES = {
    "checked": "Checked",
    "partly_checked": "Partly checked",
    "could_not_check": "Could not be checked",
    "dns_only": "Only DNS. Nothing was sent",
}
_KEY_IS_GONE = "Removing it from the page is not enough: the key itself may still work. Replace it."


@dataclass
class Group:
    """All findings that share one rule, so the advice is there once."""

    rule: rules.Rule
    findings: list[dict[str, Any]]


@dataclass
class Report:
    domain: str
    started: str
    finished: str
    compared_with: str | None
    engagement: str
    authorized_by: str
    groups: list[Group]
    fixed: list[dict[str, Any]]
    not_checked_again: list[dict[str, Any]]
    gaps: list[dict[str, str]]
    hosts: list[dict[str, Any]]

    def level(self, level: str) -> list[Group]:
        return [group for group in self.groups if group.rule.level == level]

    def count(self, level: str) -> int:
        return sum(len(group.findings) for group in self.level(level))

    @property
    def findings(self) -> list[dict[str, Any]]:
        return [finding for group in self.groups for finding in group.findings]

    @property
    def new(self) -> list[dict[str, Any]]:
        return [f for f in self.findings if f.get("new")]

    @property
    def still_open(self) -> list[dict[str, Any]]:
        return [f for f in self.findings if f.get("new") is False]

    @property
    def summary(self) -> str:
        if total := len(self.findings):
            parts = [f"{self.count(level)} under “{level}”" for level in rules.LEVELS if self.count(level)]
            things = "one thing that deserves" if total == 1 else f"{total} things that deserve"
            return f"From outside we saw {things} a look: {_list(parts)}."
        if not any(host["state"] in ("checked", "partly_checked") for host in self.hosts):
            return (
                "We could not look at any website of this domain, so this report says nothing about "
                "what is visible. The reasons are under “What we could not check”."
            )
        if self.gaps:
            return f"{_NOTHING} Some parts did not work, so read “What we could not check” too."
        return _NOTHING


def build(domain: str, state: dict[str, Any], hosts: list[dict[str, Any]], scope: dict[str, Any]) -> Report:
    """Put a finished check in the shape of the report. ``hosts`` comes from
    ``exposure.result`` and ``scope`` from ``Scope.summary``."""
    findings = rules.in_order(state["findings"])
    return Report(
        domain=domain,
        started=state["started"],
        finished=state["finished"],
        compared_with=state["compared_with"],
        engagement=str(scope.get("engagement") or ""),
        authorized_by=str(scope.get("authorized_by") or ""),
        groups=[Group(rule, list(same)) for rule, same in itertools.groupby(findings, rules.rule_for)],
        fixed=rules.in_order(state["fixed"]),
        not_checked_again=rules.in_order(state["not_checked_again"]),
        gaps=state["gaps"],
        hosts=hosts,
    )


def _list(parts: list[str]) -> str:
    return parts[0] if len(parts) == 1 else f"{', '.join(parts[:-1])} and {parts[-1]}"


def day(moment: str) -> str:
    when = _dt.datetime.fromisoformat(moment).astimezone(_dt.UTC)
    return f"{when.day} {when:%B %Y}"


def day_and_time(moment: str) -> str:
    when = _dt.datetime.fromisoformat(moment).astimezone(_dt.UTC)
    return f"{day(moment)}, {when:%H:%M} UTC"


def period(start: str, end: str) -> str:
    if day(start) == day(end):
        return f"{day_and_time(start).removesuffix(' UTC')} to {day_and_time(end).split(', ')[1]}"
    return f"{day_and_time(start)} to {day_and_time(end)}"


def _what(finding: dict[str, Any]) -> str:
    text = f"{finding['what']}."
    if ending := finding.get("ends_with"):
        text += f" It ends with “{ending}”."
    return text


def _changed(name: str, finding: dict[str, Any]) -> str:
    """One line for the list of changes."""
    if name == "New":
        return _what(finding)
    text = f"Before: {_what(finding)}"
    if name == "Fixed" and finding["kind"] == "leaked_secret":
        text += f" {_KEY_IS_GONE}"
    if name == "Not checked again":
        text += f" It was under “{rules.rule_for(finding).level}”."
    return f"{text} First seen on {day(finding['first_seen'])}."


def _when(report: Report, finding: dict[str, Any]) -> str:
    text = f"Seen on {day_and_time(finding['seen'])}."
    if report.compared_with and finding.get("new") is False:
        text += f" First seen on {day(finding['first_seen'])}, still open."
    return text


def _change_parts(report: Report) -> list[tuple[str, str, list[dict[str, Any]]]]:
    return [
        ("New", "We did not see it the last time.", report.new),
        ("Fixed", "We looked at the same place again, and it was gone.", report.fixed),
        (
            "Not checked again",
            "We could not look at the same place this time, so it may still be there.",
            report.not_checked_again,
        ),
        ("Still open", "We saw it the last time too. The details are below.", report.still_open),
    ]


def _notes(host: dict[str, Any]) -> str:
    notes = []
    if points_to := host.get("points_to"):
        notes.append(f"Points to {points_to[-1]}.")
    if ports := host.get("open_ports"):
        notes.append(f"Open ports in your earlier scan: {', '.join(map(str, ports))}.")
    if others := host.get("scripts_of_others"):
        files = "1 JavaScript file is" if others == 1 else f"{others} JavaScript files are"
        notes.append(f"{files} on the address of another company, so not read.")
    return " ".join(notes)


# --- Markdown ---------------------------------------------------------------------------


def to_markdown(report: Report) -> str:
    out = [f"{MARKDOWN_HEADING}: {plain(report.domain, our_host=True)}", "", f"**{report.summary}**", ""]
    out.append(f"- Checked: {period(report.started, report.finished)}")
    if report.engagement:
        out.append(f"- Engagement: {plain(report.engagement)}")
    if report.authorized_by:
        out.append(f"- Authorized by: {plain(report.authorized_by)}")
    out.append("")
    if report.compared_with:
        out += _markdown_changes(report)
    for level in rules.LEVELS:
        if groups := report.level(level):
            out += [f"## {level}", ""]
            for group in groups:
                out += _markdown_group(report, group)

    out += ["## What we could not check", ""]
    if report.gaps or report.not_checked_again:
        out += ["This did not work this time:", ""]
        out += [f"- {plain(gap['what'])}: {plain(gap['why'])}" for gap in report.gaps]
        out += [f"- {plain(f['place'])}: {_AGAIN}" for f in report.not_checked_again]
        out.append("")
    out += ["This can never be seen from outside, or we do not look at it:", ""]
    out += [f"- {text}" for text in _NEVER_VISIBLE]

    if report.hosts:
        out += ["", "## Where we looked", ""]
        out += ["| Host | Result | Requests | Notes |", "| --- | --- | --- | --- |"]
        for host in report.hosts:
            state, requests = _STATES[host["state"]], host.get("requests", 0)
            shown = plain(host["host"], our_host=True)
            out.append(f"| {shown} | {state} | {requests} | {plain(_notes(host))} |")
    out += ["", _ORDER, "", f"Made by recon-bridge {__version__}. It only looks at public pages."]
    return "\n".join(out) + "\n"


_AGAIN = "we saw a problem here before, and could not look again."


def _markdown_changes(report: Report) -> list[str]:
    out = [f"## Since the last check on {day(report.compared_with or '')}", ""]
    for name, meaning, findings in _change_parts(report):
        out += [f"**{name}: {len(findings)}.** {meaning}", ""]
        if name == "Still open" or not findings:
            continue
        out += [f"- {plain(f['place'])}: {plain(_changed(name, f))}" for f in findings]
        out.append("")
    return out


def _markdown_group(report: Report, group: Group) -> list[str]:
    rule = group.rule
    out = [f"### {rule.title}", ""]
    for finding in group.findings:
        mark = "**New.** " if finding.get("new") else ""
        shown = f" The website says: {plain(finding['from_website'])}" if "from_website" in finding else ""
        out += [
            f"- [ ] {mark}{plain(finding['place'])}  ",
            f"  {plain(_what(finding))}{shown}  ",
            f"  {_when(report, finding)}",
        ]
    out += ["", f"**Why an AI attacker cares:** {rule.why}", "", "**How to fix it:**", ""]
    out += [f"- {step}" for step in rule.fix]
    out += ["", f"**How sure we are:** {rule.sure}", "", "**Source:**", ""]
    for support in rule.sources:
        limit = f" *Supports this only partly.* {support.limit}" if support.limit else ""
        out.append(f"- [{support.source.name}]({support.source.url}): {support.text}{limit}")
    out.append("")
    return out


# --- HTML -------------------------------------------------------------------------------

# Plates in the colours of workplace signs: red for "do it now", yellow for a
# warning, blue for information. The words say the same, so it also works in grey.
_STYLE = """
:root {
  --red:#9b2423; --yellow:#f9a800; --blue:#005387; --ink:#1c2d3a; --soft:#51626f; --line:#c9d3da;
  --sign:"DIN Alternate",Bahnschrift,"D-DIN","Roboto Condensed","Arial Narrow",Arial,sans-serif;
  --text:"Segoe UI","Helvetica Neue",Roboto,Arial,sans-serif;
}
* { box-sizing:border-box; }
html { color-scheme:light; }
body { margin:0 auto; max-width:66rem; padding:3rem 1.5rem 4rem; background:#fff; color:var(--ink);
  font:1rem/1.55 var(--text); }
h1, h2, h3 { font-family:var(--sign); line-height:1.15; text-wrap:balance; }
h1 { font-size:1.35rem; margin:0; font-weight:600; }
.domain { font:700 clamp(2rem,6vw,3.4rem)/1.05 var(--sign); margin:.3rem 0 1.2rem;
  overflow-wrap:anywhere; }
.summary { font-size:1.3rem; line-height:1.4; margin:0 0 1.2rem; }
.facts { color:var(--soft); margin:0; }
p, li, dd { max-width:44rem; }
.part { display:grid; grid-template-columns:12rem minmax(0,1fr); gap:0 2.5rem; margin-top:3.5rem; }
.plate { align-self:start; position:sticky; top:1.5rem; margin:0; padding:1rem 1.1rem 1.1rem;
  border-radius:.5rem; border:3px solid var(--ink); font-size:1.65rem; font-weight:700; }
.plate small { display:block; margin-top:.5rem; font:400 .95rem/1.35 var(--text); }
.today { background:var(--red); border-color:var(--red); color:#fff; }
.soon { background:var(--yellow); border-color:var(--yellow); color:#000; }
.know { background:var(--blue); border-color:var(--blue); color:#fff; }
.part h3 { font-size:1.2rem; margin:1.6rem 0 .4rem; }
.part .item h3 { font-size:1.45rem; margin:0 0 1rem; }
.part > div > h3:first-child { margin-top:0; }
.item { padding-bottom:2.2rem; margin-bottom:2.2rem; border-bottom:1px solid var(--line); }
.item:last-child { border:0; margin:0; padding:0; }
.places { list-style:none; margin:0 0 1.3rem; padding:0; }
.places li { max-width:none; margin-bottom:.5rem; padding:.55rem 0 .55rem 1rem;
  border-left:4px solid var(--line); }
.today-places li { border-color:var(--red); }
.soon-places li { border-color:var(--yellow); }
.know-places li { border-color:var(--blue); }
.address { font:600 .95rem/1.5 Consolas,Menlo,"DejaVu Sans Mono",monospace; overflow-wrap:anywhere; }
.when { color:var(--soft); font-size:.92rem; }
.new { background:var(--ink); color:#fff; border-radius:.25rem; padding:.05rem .45rem;
  font-size:.88rem; font-weight:600; }
q { quotes:"“" "”"; overflow-wrap:anywhere; }
dl { margin:0; }
dt { font-weight:700; margin-top:.9rem; }
dd { margin:.15rem 0 0; }
dd ul, .plain { margin:0; padding-left:1.2rem; }
dd li, .plain li { margin:.25rem 0; overflow-wrap:anywhere; }
a { color:var(--blue); text-underline-offset:.15em; }
a:focus-visible { outline:3px solid var(--yellow); outline-offset:2px; }
.wide { overflow-x:auto; }
table { border-collapse:collapse; width:100%; }
th, td { text-align:left; vertical-align:top; padding:.45rem 1rem .45rem 0;
  border-bottom:1px solid var(--line); }
footer { margin-top:3.5rem; color:var(--soft); }
@media (max-width:46rem) {
  body { padding:1.5rem 1rem 3rem; }
  .part { grid-template-columns:minmax(0,1fr); gap:1.3rem 0; margin-top:2.5rem; }
  .plate { position:static; }
}
@media print {
  @page { margin:14mm; }
  html { font-size:9.5pt; }
  body { max-width:none; padding:0; }
  p, li, dd { max-width:none; }
  .item { padding-bottom:1.3rem; margin-bottom:1.3rem; }
  .places li { margin-bottom:.2rem; }
  .part { display:block; margin-top:7mm; }
  .plate { position:static; padding:2mm 4mm; margin-bottom:4mm; font-size:14pt;
    break-inside:avoid; break-after:avoid; }
  .plate, .new { print-color-adjust:exact; -webkit-print-color-adjust:exact; }
  .item h3, dt { break-after:avoid; }
  .places li, dd, tr, .plain li { break-inside:avoid; }
  .places li { position:relative; padding-left:9mm; }
  .places li::before { content:""; position:absolute; left:2.5mm; top:3mm; width:3.4mm; height:3.4mm;
    border:.4mm solid var(--ink); }
}
"""

_PLATES = {
    rules.FIX_TODAY: ("today", "Start here. Do not wait for the rest."),
    rules.FIX_SOON: ("soon", "Plan this for the coming weeks."),
    rules.GOOD_TO_KNOW: ("know", "Often normal. Check it once."),
}


def _e(text: Any) -> str:
    return html.escape(str(text), quote=True)


def to_html(report: Report) -> str:
    facts = [f"Checked: {period(report.started, report.finished)}"]
    if report.engagement:
        facts.append(f"Engagement: {_e(report.engagement)}")
    if report.authorized_by:
        facts.append(f"Authorized by: {_e(report.authorized_by)}")
    out = [
        f'{HTML_HEADING}<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        # Even if some text got through, the page may not run or load anything.
        ('<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"),
        '<meta name="referrer" content="no-referrer">',
        f"<title>{_e(report.domain)}: {TITLE}</title><style>{_STYLE}</style></head><body>",
        f'<header><h1>{TITLE}</h1><p class="domain">{_e(report.domain)}</p>',
        f'<p class="summary">{_e(report.summary)}</p><p class="facts">{"<br>".join(facts)}</p></header>',
        "<main>",
    ]
    if report.compared_with:
        out += _html_changes(report)
    for level in rules.LEVELS:
        if groups := report.level(level):
            colour, advice = _PLATES[level]
            out += _part(level, advice, [_html_group(report, group, colour) for group in groups], colour)
    out += _html_not_checked(report)
    if report.hosts:
        out += _html_hosts(report)
    out.append(
        f"</main><footer><p>{_e(_ORDER)}</p><p>Made by recon-bridge {_e(__version__)}. "
        "It only looks at public pages.</p></footer></body></html>"
    )
    return "\n".join(out) + "\n"


def _part(title: str, note: str, body: list[str], colour: str = "") -> list[str]:
    """One part of the page: its plate on the left, and the text next to it."""
    plate = f'<h2 class="{f"plate {colour}".strip()}">{title}<small>{note}</small></h2>'
    return [f'<section class="part">{plate}<div>', *body, "</div></section>"]


def _html_group(report: Report, group: Group, colour: str) -> str:
    rule = group.rule
    places = []
    for finding in group.findings:
        mark = ' <span class="new">New</span>' if finding.get("new") else ""
        website_text = finding.get("from_website")
        shown = f" The website says: <q>{_e(website_text)}</q>" if website_text else ""
        places.append(
            f'<li><span class="address">{_e(finding["place"])}</span>{mark}<br>{_e(_what(finding))}{shown}'
            f'<br><span class="when">{_when(report, finding)}</span></li>'
        )
    sources = []
    for support in rule.sources:
        limit = f" Supports this only partly. {_e(support.limit)}" if support.limit else ""
        sources.append(
            f'<li><a href="{_e(support.source.url)}" rel="noreferrer">{_e(support.source.name)}</a>: '
            f"{_e(support.text)}{limit}</li>"
        )
    steps = "".join(f"<li>{_e(step)}</li>" for step in rule.fix)
    return (
        f'<article class="item"><h3>{_e(rule.title)}</h3>\n'
        f'<ul class="places {colour}-places">{"".join(places)}</ul>\n'
        f"<dl><dt>Why an AI attacker cares</dt><dd>{_e(rule.why)}</dd>\n"
        f"<dt>How to fix it</dt><dd><ul>{steps}</ul></dd>\n"
        f"<dt>How sure we are</dt><dd>{_e(rule.sure)}</dd>\n"
        f"<dt>Source</dt><dd><ul>{''.join(sources)}</ul></dd></dl></article>"
    )


def _html_changes(report: Report) -> list[str]:
    body = []
    for name, meaning, findings in _change_parts(report):
        body.append(f"<h3>{name}: {len(findings)}</h3><p>{meaning}</p>")
        if name == "Still open" or not findings:
            continue
        lines = [
            f'<li><span class="address">{_e(f["place"])}</span><br>{_e(_changed(name, f))}</li>'
            for f in findings
        ]
        body.append(f'<ul class="plain">{"".join(lines)}</ul>')
    return _part("Since the last check", f"on {day(report.compared_with or '')}", body)


def _html_not_checked(report: Report) -> list[str]:
    body = []
    if report.gaps or report.not_checked_again:
        lines = [f"<li><strong>{_e(gap['what'])}</strong>: {_e(gap['why'])}</li>" for gap in report.gaps]
        lines += [f"<li><strong>{_e(f['place'])}</strong>: {_AGAIN}</li>" for f in report.not_checked_again]
        body.append(f'<h3>This did not work this time</h3><ul class="plain">{"".join(lines)}</ul>')
    never = "".join(f"<li>{_e(text)}</li>" for text in _NEVER_VISIBLE)
    body.append(
        f'<h3>This can never be seen from outside, or we do not look at it</h3><ul class="plain">{never}</ul>'
    )
    return _part("What we could not check", "Read this too. A gap is not good news.", body)


def _html_hosts(report: Report) -> list[str]:
    rows = [
        f"<tr><td>{_e(host['host'])}</td><td>{_STATES[host['state']]}</td>"
        f"<td>{_e(host.get('requests', 0))}</td><td>{_e(_notes(host))}</td></tr>"
        for host in report.hosts
    ]
    table = (
        '<div class="wide"><table><thead><tr><th>Host</th><th>Result</th><th>Requests</th><th>Notes</th>'
        f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
    )
    return _part("Where we looked", "At most 40 requests for each host.", [table])
