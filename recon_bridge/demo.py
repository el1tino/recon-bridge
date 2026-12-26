"""Try recon-bridge on a made-up company, on this computer only.

Run::

    python -m recon_bridge.demo

It opens the practice company on 127.0.0.1, checks it twice with the real code,
and writes two reports. Before it does anything, it puts a lock on this Python
process that stops every connection to another computer.
"""

from __future__ import annotations

import ipaddress
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

import dns.resolver
import httpx

from . import exposure
from .audit import AuditLog
from .config import Config
from .context import Context, ToolRefused
from .engagement import Engagement
from .practice import Answer, weak_company
from .practice_town import NameServer, Town
from .ratelimit import RateLimiter
from .scope import Scope
from .tools.check_exposure import check_exposure
from .tools.exposure_report import exposure_report
from .tools.prove_ownership import prove_ownership

DOMAIN = "acme.example"
_PORT = 8080

_SCOPE = f"""# The scope file of the demo. The company is made up.
engagement: "Demo with a made-up company"
authorized_by: "The demo itself"
expires: "2099-01-01"
allow:
  hosts: [{DOMAIN}, "*.{DOMAIN}"]
  cidrs: [127.0.0.0/8] # this computer
"""


class LeavesThisComputer(BaseException):
    """The demo tried to reach another computer. Not an ordinary ``Exception``, so
    no code can take it for a failed request and go on."""


def stay_on_this_computer() -> None:
    """Stop every connection, name lookup and program start that could leave this
    computer. It holds for the whole Python process and cannot be taken off."""
    sys.addaudithook(_lock)


# Python reports each of these before it happens. The number says where the
# address is in the report. See "Audit events table" in the Python docs.
_NETWORK = {
    "socket.connect": 1, "socket.sendto": 1, "socket.sendmsg": 1, "socket.getaddrinfo": 0,
    "socket.gethostbyname": 0, "socket.gethostbyaddr": 0, "socket.getnameinfo": 0,
}  # fmt: skip
_PROGRAMS = {"os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty", "subprocess.Popen"}


def _lock(event: str, args: tuple[Any, ...]) -> None:
    if event in _PROGRAMS:
        raise LeavesThisComputer("The demo starts no other programs.")
    if event in _NETWORK:
        address = args[_NETWORK[event]]
        host = address[0] if isinstance(address, tuple) else address
        try:
            here = ipaddress.ip_address(host).is_loopback
        except ValueError:
            here = False
        if not here:
            raise LeavesThisComputer(f"The demo may not contact {host!r}.")


def main() -> None:
    stay_on_this_computer()
    folder = Path(tempfile.mkdtemp(prefix="recon-bridge-demo-")).resolve()
    os.chdir(folder)  # reports go in the folder where the tool runs

    names = NameServer()
    town = _open_town(names)
    # In this process only: ask our own name server and our own certificate log.
    dns.resolver.Resolver = names.resolver
    httpx.get = town.certificate_log
    exposure.ADDRESSES = town.addresses

    print("recon-bridge demo: a check of a made-up company.")
    print("Everything runs on this computer. Nothing goes to the internet.\n")
    print(f"1. The company {DOMAIN} is open: {len(town.sites)} websites on 127.0.0.1:{town.port}.")

    ctx = _context(folder)
    print("\n2. The check needs proof of ownership first. Without it:")
    try:
        check_exposure(ctx, DOMAIN)
    except ToolRefused as exc:
        print(f"   REFUSED: {exc}")

    record = prove_ownership(ctx, DOMAIN)
    names.text(record["record_name"], record["record_value"])
    proof = prove_ownership(ctx, DOMAIN)
    print(f"\n3. The owner puts a code in the DNS record {record['record_name']}.")
    print(f"   Proof: {proof['status']}. It covers {proof['covers']}.")

    print("\n4. The first check.")
    first = _check_and_report(ctx, town, "first-check")

    _time_passes(town)
    print("\n5. The company repairs some things, and one new problem appears. The second check.")
    second = _check_and_report(ctx, town, "second-check")

    print("\nOpen the reports in your browser:")
    print(f"   {first.as_uri()}\n   {second.as_uri()}")
    print(f"\nThe scope file, the log and the other files of the demo are in {folder}")
    print("A real check is much slower: about 30 requests a minute.")


def _open_town(names: NameServer) -> Town:
    try:
        town = Town(names, _PORT)
    except OSError:  # another program uses that port
        town = Town(names)
    town.move_in(weak_company())
    # One name belongs to the help desk of another company. We leave it alone.
    names.alias(f"help.{DOMAIN}", "acme.desk.example")
    names.add("acme.desk.example", "127.0.0.1")
    town.certificates.append({"name_value": f"help.{DOMAIN}"})
    return town


def _context(folder: Path) -> Context:
    """Its own settings, so that yours are not read or changed."""
    config = Config(
        scope_path=folder / "scope.yaml",
        audit_log_path=folder / "logs" / "audit.jsonl",
        engagement_path=folder / "engagement.json",
        ownership_path=folder / "ownership.json",
        rate_per_min=1_000_000,  # these websites are our own, so there is no need to be slow
        dry_run=False,
    )
    config.scope_path.write_text(_SCOPE, encoding="utf-8")
    return Context(
        config,
        Scope.load(config.scope_path),
        AuditLog(config.audit_log_path),
        RateLimiter(config.rate_per_min),
        Engagement.load(config.engagement_path),
    )


def _check_and_report(ctx: Context, town: Town, name: str) -> Path:
    before = len(town.requests)
    result = check_exposure(ctx, DOMAIN, start_again=True)
    while result["status"] != "done":
        result = check_exposure(ctx, DOMAIN)
    most = max(host["requests"] for host in result["hosts"])
    print(f"   {len(town.requests) - before} requests, at most {most} to one website.")

    report = exposure_report(ctx, DOMAIN)
    print(f"   {report['summary']}")
    if changes := report.get("changes"):
        print("   " + ", ".join(f"{count} {what.replace('_', ' ')}" for what, count in changes.items()) + ".")
    for kind in ("markdown", "html"):
        made = Path(report[kind])
        page = made.rename(made.with_name(f"{name}{made.suffix}"))
    return page.resolve()


def _time_passes(town: Town) -> None:
    www = town.sites["www.acme.example"]
    del www["/.env"], www["/backup.sql"]
    www["/assets/app.js"] = Answer("var version = 2;", headers={"Content-Type": "text/javascript"})
    town.sites["test.acme.example"]["/phpinfo.php"] = Answer("phpinfo() PHP Version 8.1.2")
    # This one is too busy to answer, so the report may not call its problems fixed.
    town.sites["api.acme.example"] = lambda _path: Answer("busy", 503)


if __name__ == "__main__":
    main()
