"""Shared helpers for tools: binary detection and bounded subprocess."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass


def have_binary(name: str) -> bool:
    return shutil.which(name) is not None


@dataclass
class CmdResult:
    ok: bool
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def run_cmd(args: list[str], timeout: int = 120) -> CmdResult:
    """Run an external command with a hard timeout, capturing output.

    Never shell=True: args are passed as a list so there is no shell injection
    surface even if a target string is odd.
    """
    try:
        proc = subprocess.run(  # noqa: S603 - a fixed program, no shell
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return CmdResult(
            ok=proc.returncode == 0,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
    except subprocess.TimeoutExpired as exc:
        return CmdResult(
            ok=False,
            returncode=-1,
            stdout=exc.stdout or "",
            stderr=f"timed out after {timeout}s",
            timed_out=True,
        )
    except FileNotFoundError:
        return CmdResult(ok=False, returncode=-1, stdout="", stderr="binary not found")
