"""The README and the docs must match the code."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

from recon_bridge import __version__, context, exposure, fetch, ownership
from recon_bridge.config import Config
from recon_bridge.tools import REGISTRY

ROOT = Path(__file__).parent.parent
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.name)
def test_every_link_to_a_file_works(page):
    text = page.read_text(encoding="utf-8")
    titles = re.findall(r"^#+ (.+)$", text, re.MULTILINE)
    headings = {re.sub(r"[^\w -]", "", title).lower().replace(" ", "-") for title in titles}
    for link in re.findall(r"\]\(([^)\s]+)\)", text):
        if link.startswith("#"):
            assert link[1:] in headings
        elif "://" not in link:
            assert (page.parent / link).exists(), link


def test_the_readme_names_every_tool():
    text = PAGES[0].read_text(encoding="utf-8")
    assert [spec.name for spec in REGISTRY if f"`{spec.name}`" not in text] == []


def test_the_limits_on_the_safety_page_are_the_real_ones(monkeypatch):
    monkeypatch.delenv("RECON_BRIDGE_RATE_PER_MIN", raising=False)
    text = " ".join((ROOT / "docs" / "safety.md").read_text(encoding="utf-8").split())
    for sentence in (
        f"Requests to one host in one check | At most {context.REQUESTS_PER_HOST},",
        f"Speed | {Config.load().rate_per_min} a minute",
        f"Hosts in one check | At most {exposure.MAX_HOSTS} ",
        f"JavaScript files for one host | At most {exposure.MAX_SCRIPTS} ",
        f"Time for one answer | At most {2 * fetch.TIMEOUT_SECONDS:.0f} seconds",
        f"Size of one answer | At most {exposure.SCRIPT_BYTES // 1_000_000} MB. For a private file",
        f"For a private file, {exposure.LOOK_BYTES // 1024} KB",
        f"A proof lasts {ownership.VALID_FOR.days} days",
    ):
        assert sentence in text


def test_the_version_is_the_same_everywhere():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["version"] == __version__


def test_the_reports_and_private_files_are_ignored_by_git():
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for pattern in ("scope.yaml", "ownership.json*", "engagement.json*", "logs/*.jsonl", "reports/",
                    "recon-report*.md", ".env"):  # fmt: skip
        assert pattern in ignored
