"""Proof that the user controls a domain. The report does not run without it.

The user gets a random code and places it in a DNS record or in a small file on
the website. When the tool finds it there, that is proof for 30 days.

* A DNS record covers the domain and every name below it.
* A file covers only the host it is on.

A code is used once. When the proof ends there is a new code, so the owner has
to act again, and an old record that nobody removed proves nothing. The record
name, the ``token=`` form and the single use follow the IETF draft "Domain
Control Validation using DNS" (draft-ietf-dnsop-domain-verification-techniques).

This is a lock against mistakes, not against the person who runs the tool: that
person can change the code. It does not replace the scope file.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import secrets
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

VALID_FOR = _dt.timedelta(days=30)
METHODS = ("dns", "file")
RECORD_LABEL = "_recon-bridge-challenge"
# Where the file may be. The second address is only for sites without https.
FILE_ADDRESSES = (
    "https://{host}/.well-known/recon-bridge.txt",
    "http://{host}/.well-known/recon-bridge.txt",
)

_lock = threading.Lock()


class OwnershipError(Exception):
    """There is no valid proof of ownership. The message is safe to show."""


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.UTC)


@dataclass
class Proof:
    """One code. It is proof only once ``proved`` is set, and only for 30 days."""

    domain: str
    method: str
    code: str
    created: _dt.datetime
    proved: _dt.datetime | None = None

    @property
    def running(self) -> bool:
        """The code can still be used, or its proof still counts."""
        age = _now() - (self.proved or self.created)
        return _dt.timedelta(0) <= age < VALID_FOR

    @property
    def covers(self) -> str:
        if self.method == "dns":
            return f"{self.domain} and every name below it"
        return f"only {self.domain}"

    def covers_host(self, host: str) -> bool:
        return host == self.domain or (self.method == "dns" and host.endswith(f".{self.domain}"))

    def summary(self) -> dict[str, Any]:
        """What may be shown about a valid proof. The code is not part of it."""
        assert self.proved is not None  # noqa: S101
        return {
            "proved_for": self.domain,
            "method": self.method,
            "covers": self.covers,
            "proved_on": self.proved.isoformat(timespec="minutes"),
            "valid_until": (self.proved + VALID_FOR).isoformat(timespec="minutes"),
        }


class Ownership:
    """The codes and proofs, kept in one small file. It is read every time, so a
    proof that ends or is removed stops counting at once."""

    def __init__(self, path: Path):
        self.path = path

    def proofs(self) -> list[Proof]:
        """Every proof that is valid now."""
        return [p for p in self._read() if p.proved and p.running]

    def covering(self, host: str, method: str | None = None) -> Proof | None:
        """A valid proof that covers ``host``. A DNS proof is good for both methods."""
        from .scope import spelled

        host = spelled(host)
        for proof in self.proofs():
            if proof.covers_host(host) and (method != "dns" or proof.method == "dns"):
                return proof
        return None

    def require(self, host: str) -> None:
        if self.covering(host) is None:
            raise OwnershipError(
                f"There is no valid proof of ownership for '{host}', so nothing was sent to it. "
                f"Use prove_ownership first. A proof lasts {VALID_FOR.days} days."
            )

    def waiting(self, domain: str, method: str) -> Proof | None:
        """The code that was handed out and not yet found."""
        for proof in self._read():
            if (proof.domain, proof.method) == (domain, method) and not proof.proved and proof.running:
                return proof
        return None

    def new_code(self, domain: str, method: str) -> Proof:
        proof = Proof(domain, method, secrets.token_hex(16), _now())
        self._replace(proof)
        return proof

    def confirm(self, proof: Proof) -> None:
        proof.proved = _now()
        self._replace(proof)

    # ---- the file ------------------------------------------------------

    def _replace(self, proof: Proof) -> None:
        with _lock:
            others = [
                p for p in self._read() if (p.domain, p.method) != (proof.domain, proof.method)
            ]
            self._write([*others, proof])

    def _read(self) -> list[Proof]:
        if not self.path.exists():
            return []
        try:
            rows = json.loads(self.path.read_text(encoding="utf-8"))
            return [
                Proof(
                    domain=str(row["domain"]),
                    method=str(row["method"]),
                    code=str(row["code"]),
                    created=_time(row["created"]),
                    proved=_time(row["proved"]) if row["proved"] else None,
                )
                for row in rows
            ]
        except (ValueError, TypeError, KeyError) as exc:
            raise OwnershipError(
                f"The ownership file {self.path} is damaged, so no proof of ownership counts. "
                f"Delete it and use prove_ownership again."
            ) from exc

    def _write(self, proofs: list[Proof]) -> None:
        rows = [
            {
                "domain": p.domain,
                "method": p.method,
                "code": p.code,
                "created": p.created.isoformat(),
                "proved": p.proved.isoformat() if p.proved else None,
            }
            for p in proofs
        ]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        draft = self.path.with_name(f"{self.path.name}.tmp")
        draft.write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(draft, self.path)


def _time(text: str) -> _dt.datetime:
    moment = _dt.datetime.fromisoformat(text)
    if moment.tzinfo is None:
        raise ValueError("a time without a time zone")
    return moment
