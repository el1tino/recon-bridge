"""The demo runs with one command and touches nothing outside this computer."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from recon_bridge import demo, practice

# Each line tries to leave the computer in another way.
WAYS_OUT = {
    "tcp": "socket.create_connection(('192.0.2.1', 80), timeout=1)",
    "tcp without an error": "socket.socket().connect_ex(('192.0.2.1', 80))",
    "udp": "socket.socket(type=socket.SOCK_DGRAM).sendto(b'x', ('192.0.2.1', 53))",
    "udp message": "socket.socket(type=socket.SOCK_DGRAM).sendmsg([b'x'], [], 0, ('192.0.2.1', 53))",
    "name": "socket.getaddrinfo('demo.invalid', 80)",
    "old name lookup": "socket.gethostbyname('demo.invalid')",
    "reverse lookup": "socket.gethostbyaddr('192.0.2.1')",
    "web": "httpx.get('http://192.0.2.1/', trust_env=False)",
    "certificate log": "httpx.Client(trust_env=False).get('https://crt.sh/')",
    "another program": "subprocess.run(['true'])",
    "a shell": "os.system('true')",
}


def _python(code: str, **options) -> subprocess.CompletedProcess:
    command = [sys.executable, *code]
    return subprocess.run(command, capture_output=True, text=True, timeout=60, check=False, **options)


@pytest.mark.parametrize("way", WAYS_OUT.values(), ids=WAYS_OUT)
def test_the_lock_of_the_demo_stops_every_way_out(way):
    code = f"""
import os, socket, subprocess, httpx
from recon_bridge import demo
demo.stay_on_this_computer()
try:
    {way}
except demo.LeavesThisComputer as exc:
    print("stopped:", exc)
"""
    assert _python(["-c", code]).stdout.startswith("stopped:")


@pytest.mark.parametrize("address", ["2001:db8::1", "::ffff:192.0.2.1", "localhost.example", "", None])
def test_the_lock_knows_other_ways_to_write_an_address(address):
    # Called directly, because not every computer has IPv6.
    with pytest.raises(demo.LeavesThisComputer):
        demo._lock("socket.connect", (None, (address, 80, 0, 0)))


def test_the_lock_lets_this_computer_through():
    for address in ("127.0.0.1", "127.0.0.2", "::1"):
        demo._lock("socket.connect", (None, (address, 80)))


@pytest.fixture(scope="module")
def shown(tmp_path_factory):
    """One run of the demo, in a folder and with settings that must not matter."""
    folder = tmp_path_factory.mktemp("somewhere")
    (folder / ".env").write_text("RECON_BRIDGE_DRY_RUN=1\nRECON_BRIDGE_RATE_PER_MIN=1\n")
    (folder / "scope.yaml").write_text("this is: not a scope file\n")
    package = str(Path(practice.__file__).parents[1])
    proxy = "http://192.0.2.1:3128"
    settings = {
        "PYTHONPATH": package, "TMPDIR": str(folder), "RECON_BRIDGE_DRY_RUN": "1",
        "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy,
    }  # fmt: skip
    done = _python(["-m", "recon_bridge.demo"], cwd=folder, env={**os.environ, **settings})
    assert done.returncode == 0, done.stderr
    assert done.stderr == ""
    return folder, done.stdout


def _made(shown) -> Path:
    folder, _text = shown
    (made,) = folder.glob("recon-bridge-demo-*")
    return made


def test_the_demo_shows_two_reports(shown):
    _folder, text = shown
    made = _made(shown)
    for name in ("first-check.html", "second-check.html"):
        page = made / "reports" / name
        assert page.as_uri() in text
        assert page.read_text("utf-8").startswith("<!doctype html>")
        assert page.with_suffix(".md").exists()
    assert "23 things that deserve a look" in text
    assert "Since the last check" in (made / "reports/second-check.html").read_text("utf-8")
    for change in ("1 new", "4 fixed", "2 not checked again"):
        assert change in text


def test_the_demo_shows_the_lock_before_there_is_proof(shown):
    _folder, text = shown
    assert "no valid proof of ownership" in text
    rows = [json.loads(line) for line in (_made(shown) / "logs/audit.jsonl").read_text().splitlines()]
    assert rows[0]["status"] == "refused"


def test_the_demo_leaves_your_own_files_alone(shown):
    folder, _text = shown
    assert sorted(p.name for p in folder.iterdir()) == [".env", _made(shown).name, "scope.yaml"]
    assert (folder / "scope.yaml").read_text() == "this is: not a scope file\n"


def test_the_demo_shows_and_keeps_no_secret(shown):
    _folder, text = shown
    kept = [p.read_text("utf-8") for p in _made(shown).rglob("*") if p.is_file()]
    assert len(kept) >= 8
    for secret in practice.SECRETS:
        assert not any(secret in shown_text for shown_text in (text, *kept))


def test_the_demo_does_not_claim_too_much(shown):
    _folder, text = shown
    assert not re.search(r"\b(safe|secure|passed|score)\b", text, re.IGNORECASE)
    assert "Nothing goes to the internet" in text
