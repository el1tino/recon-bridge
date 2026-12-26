"""Port / service scan.

Uses nmap when it is installed (richer: service + version detection). Falls
back to a pure-Python TCP connect scan of a common-ports list when nmap is
absent, so the tool is useful on any machine. Scope — including the per-port
allowlist — is enforced before any packet leaves the host.
"""

from __future__ import annotations

import re
import socket
from typing import Any

from ..context import Context
from ..outcome import COULD_NOT_CHECK, gap, outcome
from .common import have_binary, run_cmd

# A small, sensible default set for the fallback scanner.
_COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 587,
    993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379,
    8000, 8080, 8443, 9200, 27017,
]


# One call is one step for the rate limit, so it must stay a small step.
MAX_PORTS = 1000


def port_scan(
    ctx: Context,
    target: str,
    ports: list[int] | None = None,
    service_detection: bool = True,
) -> dict[str, Any]:
    scan_ports = ports or ctx.scope.ports or _COMMON_PORTS

    if len(scan_ports) > MAX_PORTS or not all(1 <= p <= 65535 for p in scan_ports):
        raise ctx.refuse(
            tool="port_scan",
            target=target,
            arguments={"ports_requested": len(scan_ports)},
            reason=f"Give at most {MAX_PORTS} ports in one call, each from 1 to 65535.",
        )

    # Enforce scope on the target and each requested port up front. If a
    # specific port is out of scope we refuse the whole call rather than
    # silently dropping it, so the operator knows.
    with ctx.guard(
        tool="port_scan",
        target=target,
        arguments={"ports": scan_ports, "service_detection": service_detection},
        ports=scan_ports,
        resolve=True,
    ) as record:
        target = record.target
        if ctx.config.dry_run:
            record.complete({"dry_run": True, "ports_requested": len(scan_ports)})
            return {"target": target, "dry_run": True, "open_ports": []}

        engine = "nmap" if have_binary("nmap") else "tcp-connect (nmap not installed)"
        if record.addresses.found:
            # Scan the address the guard checked. By name, it could be another one.
            address = record.addresses.found[0]
            scan = _nmap_scan if engine == "nmap" else _tcp_connect_scan
            open_ports, gaps = scan(address, scan_ports, service_detection)
        else:
            address, open_ports = None, []
            looked_up = not record.addresses.problems
            gaps = [] if looked_up else [gap(target, record.addresses.why_empty)]

        answer = outcome(bool(open_ports), gaps)
        record.complete(
            {"outcome": answer["outcome"], "engine": engine, "open_ports": len(open_ports)}
        )
        if answer["outcome"] == COULD_NOT_CHECK:
            ctx.engagement.record_failure("port_scan", target, f"{gaps[0]['what']}: {gaps[0]['why']}")
        else:
            ctx.engagement.record_ports(target, open_ports)
        return {
            "target": target,
            "address": address,
            **answer,
            "open_ports": open_ports,
            "engine": engine,
        }


# Each scanner returns the open ports and a list of what it could not check.
_ScanResult = tuple[list[dict[str, Any]], list[dict[str, str]]]


def _silent(count: int, total: int) -> list[dict[str, str]]:
    """A port that says "closed" gave an answer. A silent one did not."""
    if not count:
        return []
    return [gap(f"{count} of {total} ports", "no answer; a firewall may be dropping the requests")]


def _nmap_scan(address: str, ports: list[int], service_detection: bool) -> _ScanResult:
    port_arg = ",".join(str(p) for p in ports)
    # -n: no name lookups of its own.
    args = ["nmap", "-Pn", "-n", "-p", port_arg]
    if ":" in address:
        args.append("-6")
    if service_detection:
        args.append("-sV")
    args.append(address)
    res = run_cmd(args, timeout=300)
    open_ports, silent = _parse_nmap(res.stdout)
    if not res.ok:
        why = f"nmap stopped with code {res.returncode}: {res.stderr.strip()[:200]}"
        return open_ports, [gap(f"Ports of {address}", why)]
    return open_ports, _silent(silent, len(ports))


def _parse_nmap(stdout: str) -> tuple[list[dict[str, Any]], int]:
    """Return the open ports and how many ports gave no answer."""
    open_ports = []
    silent = 0
    for line in stdout.splitlines():
        # nmap sums up long lists: "Not shown: 23 filtered tcp ports (no-response)"
        if line.startswith("Not shown:"):
            silent += sum(int(n) for n in re.findall(r"(\d+) filtered", line))
            continue
        # Lines look like: "22/tcp open ssh OpenSSH 8.9p1"
        match = re.match(r"(\d+)/tcp\s+(\S+)\s*(\S*)\s*(.*)", line.strip())
        if not match:
            continue
        port, state, service, version = match.groups()
        if state == "open":
            open_ports.append(
                {"port": int(port), "state": state, "service": service, "version": version}
            )
        elif state == "filtered":
            silent += 1
    return open_ports, silent


def _tcp_connect_scan(address: str, ports: list[int], _service_detection: bool) -> _ScanResult:
    open_ports = []
    silent = 0
    for port in ports:
        try:
            with socket.create_connection((address, port), timeout=1.0):
                open_ports.append(
                    {"port": port, "state": "open", "service": _guess_service(port), "version": ""}
                )
        except ConnectionRefusedError:
            continue
        except OSError:
            silent += 1
    return open_ports, _silent(silent, len(ports))


_SERVICE_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
}


def _guess_service(port: int) -> str:
    return _SERVICE_HINTS.get(port, "")
