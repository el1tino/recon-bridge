"""Compare a check with the one before it: what is new, fixed and still open.

A problem counts as fixed only if we looked at the same place again and it was
gone. If we could not look, it may still be there, and that is what we say.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

Finding = dict[str, Any]


def _same(finding: Finding) -> tuple[Any, ...]:
    """Two findings with the same answer are the same problem."""
    kind, host = finding["kind"], finding["host"]
    if kind == "leaked_secret":
        # Not the address: many websites rename their JavaScript files every time.
        return kind, host, finding["type"], finding.get("ends_with")
    if kind == "software_version":
        return kind, host, finding["type"]  # a newer version is still a visible version
    return kind, host, urlsplit(finding["place"]).path


def _looked_again(finding: Finding, hosts: dict[str, Any], fixed_list: int) -> bool:
    host = hosts.get(finding["seen_from"])
    if host is None:
        return False
    if host["state"] == "no_address":
        return True  # the name is gone, and everything on it
    kind = finding["kind"]
    if kind == "leaked_secret":
        return host["code_read"]
    if kind in ("software_version", "forgotten_system"):
        return host["home_read"]
    path = urlsplit(finding["place"]).path
    # A page that is not on the fixed list was found on the way, so all of it must have worked.
    return path in host["looked"] or (host["home_read"] and len(host["looked"]) == fixed_list)


def compare(state: dict[str, Any], fixed_list: int) -> None:
    """Finish ``state``: give every finding its first date, and fill ``fixed`` and
    ``not_checked_again``. ``fixed_list`` is how many addresses each host has."""
    before = state.pop("previous", None)
    known = {_same(f): f for f in before["findings"]} if before else {}
    state["compared_with"] = before["finished"] if before else None
    for finding in state["findings"]:
        earlier = known.get(_same(finding))
        finding["first_seen"] = earlier["first_seen"] if earlier else finding["seen"]
        if before:
            finding["new"] = earlier is None
    now = {_same(f) for f in state["findings"]}
    gone = [f for same, f in known.items() if same not in now]
    state["fixed"] = [f for f in gone if _looked_again(f, state["hosts"], fixed_list)]
    state["not_checked_again"] = [f for f in gone if f not in state["fixed"]]


def to_compare_with(state: dict[str, Any] | None) -> dict[str, Any] | None:
    """What the next check must remember of this one."""
    if state is None:
        return None
    if not state["finished"]:
        return state.get("previous")  # it was never finished, so keep the one before it
    return {
        "finished": state["finished"],
        # Also what could not be checked again, or it would look new the next time.
        "findings": state["findings"] + state["not_checked_again"],
    }
