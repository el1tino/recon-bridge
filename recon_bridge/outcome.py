"""The three answers a check can give.

* ``found``: there is something to show.
* ``nothing_found``: the whole check ran, and there was nothing.
* ``could_not_check``: nothing was found, but the check did not fully run, so
  that means nothing.

Every network tool puts ``outcome`` and ``could_not_check`` in its result. The
second is a list of what is missing and why. It can have entries even when the
outcome is ``found``: part of the check worked and part did not.
"""

from __future__ import annotations

from typing import Any

FOUND = "found"
NOTHING_FOUND = "nothing_found"
COULD_NOT_CHECK = "could_not_check"


def outcome(found: bool, gaps: list[dict[str, str]]) -> dict[str, Any]:
    """The two result fields that every network tool adds."""
    if found:
        answer = FOUND
    else:
        answer = COULD_NOT_CHECK if gaps else NOTHING_FOUND
    return {"outcome": answer, "could_not_check": gaps}


def gap(what: str, why: str) -> dict[str, str]:
    return {"what": what, "why": why}
