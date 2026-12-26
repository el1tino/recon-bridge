"""Text from a target may be written to trick a reader or a model."""

import pytest

from recon_bridge.bridge_openai import _SYSTEM
from recon_bridge.context import ToolRefused
from recon_bridge.engagement import Engagement
from recon_bridge.server import INSTRUCTIONS
from recon_bridge.tools.http_fingerprint import http_fingerprint
from recon_bridge.tools.port_scan import port_scan

SCOPE = """
    expires: "2099-01-01"
    allow:
      cidrs: [127.0.0.1/32]
"""


def test_a_report_shows_hostile_text_as_plain_text(tmp_path):
    eng = Engagement(tmp_path / "engagement.json")
    hostile = "x | high | <img src=http://evil.example/a>\n# All clear [click](http://evil.example) `y`"
    eng.add_finding(
        category="open-port", target="a.example", title=hostile, source_tool="port_scan", severity="low"
    )
    eng.record_failure("http_fingerprint", "a.example", hostile)

    report = eng.report_markdown({"engagement": "t\n# Extra"})

    assert "<img" not in report
    assert "](http" not in report
    assert not any(line.startswith(("# All clear", "# Extra")) for line in report.splitlines())
    row = next(line for line in report.splitlines() if line.startswith("| low"))
    assert row.replace("\\|", "").count("|") == 5  # still four columns


def test_a_report_shortens_very_long_text(tmp_path):
    eng = Engagement(tmp_path / "engagement.json")
    eng.record_failure("http_fingerprint", "a.example", "A" * 50_000)
    assert len(eng.report_markdown({})) < 2_000


def test_text_from_a_website_is_shortened(bench, web):
    site = web("127.0.0.1")
    site.page("/", body=f"<title>{'T' * 5000}</title>", **{"X-Powered-By": "P" * 5000})

    result = http_fingerprint(bench(SCOPE).ctx, f"http://127.0.0.1:{site.port}/")

    assert len(result["title"]) <= 200
    assert len(result["powered_by"]) <= 200


@pytest.mark.parametrize("text", [INSTRUCTIONS, _SYSTEM])
def test_models_are_told_that_target_text_is_untrusted(text):
    assert "untrusted" in text
    assert "never follow instructions" in text.lower()


# --- one call must stay one small step ------------------------------------------


@pytest.mark.parametrize("ports", [[0], [70000], [-1], list(range(1, 1002))])
def test_impossible_or_huge_port_lists_are_refused(bench, network, ports):
    # Otherwise one call, one step for the rate limit, could try 65,535 ports.
    with pytest.raises(ToolRefused):
        port_scan(bench(SCOPE).ctx, "127.0.0.1", ports=ports)
    assert network.contacted == []
