"""Shared runtime context: config + scope + audit + rate limiter in one object.

Tools receive a Context and call ``ctx.guard(...)`` once at the top. That single
call enforces scope, checks the rate limit, and opens an audit record. The tool
then does its work and calls ``record.complete(...)`` (or the guard's context
manager does it automatically). This is the only seam a new tool needs to learn.
"""

from __future__ import annotations

import copy
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from typing import Any

from .audit import AuditLog
from .config import Config
from .engagement import Engagement
from .lookup import Addresses, lookup_addresses
from .ownership import Ownership, OwnershipError
from .ratelimit import RateLimiter, RateLimitError
from .scope import Scope, ScopeError


class ToolRefused(Exception):
    """A tool was refused by the backbone (scope or rate limit). Message is safe to surface."""


class Context:
    def __init__(
        self,
        config: Config,
        scope: Scope,
        audit: AuditLog,
        limiter: RateLimiter,
        engagement: Engagement,
    ):
        self.config = config
        self.scope = scope
        self.audit = audit
        self.limiter = limiter
        # The engagement task tree (PTT): recon tools feed it, operator tools read it.
        self.engagement = engagement
        self.ownership = Ownership(config.ownership_path)
        self._needs_proof = False

    @classmethod
    def bootstrap(cls) -> Context:
        config = Config.load()
        scope = Scope.load(config.scope_path)
        audit = AuditLog(config.audit_log_path)
        limiter = RateLimiter(config.rate_per_min)
        engagement = Engagement.load(config.engagement_path)
        return cls(config, scope, audit, limiter, engagement)

    def for_report(self) -> Context:
        """The same context with one more lock: the guard also refuses every
        target without a valid proof of ownership. The report uses only this one,
        so no check can forget to ask."""
        locked = copy.copy(self)
        locked._needs_proof = True
        return locked

    def refuse(
        self, *, tool: str, target: str, reason: str, arguments: dict[str, Any] | None = None
    ) -> ToolRefused:
        """Log a refusal and return the exception for the caller to raise."""
        self.audit.record(
            tool=tool, target=target, arguments=arguments or {}, status="refused", detail=reason,
        )
        return ToolRefused(reason)

    @contextmanager
    def guard(
        self,
        *,
        tool: str,
        target: str,
        arguments: dict[str, Any],
        ports: Iterable[int] = (),
        resolve: bool = False,
        dns_only: bool = False,
    ) -> Iterator[Record]:
        """Enforce scope + rate limit, open an audit record, yield it.

        With ``resolve=True`` the guard also looks up the target's addresses,
        checks each one, and hands them over as ``record.addresses``. A tool
        must connect to those addresses and never look the name up again, or
        the check means nothing. If ``record.addresses.found`` is empty there
        is no checked address, so there is nothing the tool may connect to.

        A name can point to another company's service. The guard refuses that
        unless the scope file lists the exact host. A tool that only asks DNS
        and never contacts the target passes ``dns_only=True`` to get past this.

        Raises ToolRefused if the target is out of scope, has no proof of
        ownership when that is needed, or the rate limit is hit. All of these
        are logged before raising so refusals are auditable too.
        """
        addresses = Addresses()
        try:
            # The name first: a refused name is not even looked up.
            self.scope.enforce(target)
            for port in ports:
                self.scope.enforce(target, port)
            if self._needs_proof:
                self.ownership.require(target)
            self.limiter.check()
            if resolve:
                addresses = lookup_addresses(target)
                self.scope.enforce_resolved(target, addresses.found)
                if not dns_only:
                    self.scope.enforce_aliases(target, addresses.aliases)
        except (ScopeError, OwnershipError, RateLimitError) as exc:
            raise self.refuse(
                tool=tool, target=target, arguments=arguments, reason=str(exc)
            ) from exc

        entry_id = self.audit.record(
            tool=tool, target=target, arguments=arguments, status="allowed",
        )
        record = Record(self.audit, tool=tool, target=target, arguments=arguments, parent_id=entry_id)
        record.addresses = addresses
        try:
            yield record
        except Exception as exc:
            self.audit.record(
                tool=tool, target=target, arguments=arguments,
                status="error", detail=repr(exc),
            )
            raise
        if not record.completed:
            record.complete({})


class Record:
    """Handle a tool uses to mark completion with a result summary."""

    def __init__(self, audit: AuditLog, *, tool: str, target: str, arguments: dict, parent_id: str):
        self._audit = audit
        self._tool = tool
        self._target = target
        self._arguments = arguments
        self._parent_id = parent_id
        self.addresses = Addresses()
        self.completed = False

    def complete(self, result_summary: dict[str, Any]) -> None:
        if self.completed:
            return
        self.completed = True
        self._audit.record(
            tool=self._tool, target=self._target, arguments=self._arguments,
            status="completed", detail=f"parent={self._parent_id}",
            result_summary=result_summary,
        )
