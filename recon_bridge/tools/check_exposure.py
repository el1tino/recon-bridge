"""Check what a stranger can see of a domain from outside. See ``exposure``."""

from __future__ import annotations

import threading
import time
from typing import Any

from .. import exposure
from ..context import Context
from ..ownership import OwnershipError
from ..scope import is_host_name, spelled

# Two calls at once would do the same steps twice.
_busy = threading.Lock()


def check_exposure(ctx: Context, domain: str, start_again: bool = False) -> dict[str, Any]:
    name = spelled(domain.strip())
    arguments = {"domain": name, "start_again": start_again}
    if not is_host_name(name):
        raise ctx.refuse(
            tool=exposure.TOOL, target=name, arguments=arguments,
            reason="Give one domain name, such as acme.example, without https:// or a star.",
        )
    if not _busy.acquire(blocking=False):
        return {
            "domain": name,
            "status": "working",
            "next": "An earlier call is still busy. Wait a minute, then call check_exposure again.",
        }
    try:
        return {"domain": name, **_work(ctx, name, arguments, start_again)}
    finally:
        _busy.release()


def _work(ctx: Context, name: str, arguments: dict[str, Any], start_again: bool) -> dict[str, Any]:
    states = ctx.engagement.exposure
    state = exposure.saved(ctx, name)
    if state is None or start_again:
        state = exposure.new_state(old=state)
    locked = ctx.for_report(state["requests"])

    # Permission for "*.acme.example" is enough to look for names below it.
    target = name if ctx.scope.allows(name) else f"*.{name}"
    with locked.guard(tool=exposure.TOOL, target=target, arguments=arguments) as record:
        if ctx.config.dry_run:
            record.complete({"dry_run": True})
            return {"status": "dry_run", "dry_run": True, "would_look_at": list(exposure.LOOKS)}

        states[name] = state
        stop_at = time.monotonic() + exposure.SECONDS_PER_CALL
        while not state["finished"]:
            try:
                ctx.ownership.require(name)  # it can end or be removed while we work
            except OwnershipError as exc:
                raise ctx.refuse(
                    tool=exposure.TOOL, target=name, arguments=arguments, reason=str(exc)
                ) from exc
            exposure.step(locked, name, state)
            if state["finished"]:
                exposure.record(ctx, name, state)
            ctx.engagement.save()
            if time.monotonic() >= stop_at:
                break

        if state["finished"]:
            answer = exposure.result(ctx, state)
            record.complete({"outcome": answer["outcome"], "findings": len(answer["findings"])})
        else:
            answer = exposure.progress(ctx, state)
            record.complete({"status": "working"})
        return answer
