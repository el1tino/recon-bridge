"""A mistake in the scope file must stop the tool, never widen the scope."""

import datetime
import textwrap
from pathlib import Path

import pytest

from recon_bridge.scope import Scope, ScopeError

EXAMPLE = Path(__file__).parent.parent / "examples" / "scope.example.yaml"


def _load(tmp_path, text):
    path = tmp_path / "scope.yaml"
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return Scope.load(path)


@pytest.mark.parametrize(
    ("text", "named"),
    [
        # Without the list, this was read as the letters "*", ".", "a"...
        # and the "*" allowed every host in the world.
        ('allow:\n  hosts: "*.acme.example"', "allow.hosts"),
        ("allow:\n  cidrs: 192.0.2.0/24", "allow.cidrs"),
        ("allow:\n  hosts: [a.example]\ndeny:\n  hosts: pay.a.example", "deny.hosts"),
        ("allow:\n  hosts: [a.example]\nports: 443", "ports"),
        # A misspelled rule was ignored without a word.
        ("allow:\n  hosts: [a.example]\ndenny:\n  hosts: [pay.a.example]", "denny"),
        ("allow:\n  hosts: [a.example]\ndeny:\n  host: [pay.a.example]", "deny.host"),
        ('allow:\n  hosts: [a.example]\nexpire: "2020-01-01"', "expire"),
        ("allow: [a.example]", "allow"),
        ("- a.example", "scope file"),
        ("allow:\n  hosts: [a.example]\nports: [80, 70000]", "70000"),
        ("allow:\n  hosts: [a.example]\nexpires: next week", "expires"),
        ("allow:\n  cidrs: [192.0.2.1/24]", "192.0.2.1/24"),
        ("allow:\n  hosts: [https://a.example/]", "https://a.example/"),
        ("allow: {hosts: [a.example", "scope file"),
    ],
)
def test_a_mistake_is_named_and_stops_the_tool(tmp_path, text, named):
    with pytest.raises(ScopeError) as error:
        _load(tmp_path, text)
    assert named in str(error.value)


def test_a_lone_star_does_not_allow_the_whole_internet(tmp_path):
    with pytest.raises(ScopeError):
        _load(tmp_path, 'allow:\n  hosts: ["*"]')


def test_missing_authorization_details_are_pointed_out(tmp_path):
    summary = _load(tmp_path, "allow:\n  hosts: [a.example]").summary()
    assert len(summary["warnings"]) == 2
    assert "expires" in summary["warnings"][0]
    assert "authorized_by" in summary["warnings"][1]


def test_complete_details_give_no_warning(tmp_path):
    scope = _load(tmp_path, """
        authorized_by: someone
        expires: "2099-01-01"
        allow:
          hosts: [a.example]
    """)
    assert scope.summary()["warnings"] == []


def test_the_example_does_nothing_until_it_is_edited():
    scope = Scope.load(EXAMPLE)

    assert scope.expires < datetime.date(2026, 12, 1)
    assert not scope.allows("app.acme.example")
    # Only names and addresses that are reserved for documentation.
    assert all(host.endswith(".example") for host in scope.allow_hosts + scope.deny_hosts)
    assert [str(net) for net in scope.allow_nets] == ["192.0.2.0/24"]


def test_an_expired_permission_is_pointed_out():
    (warning,) = Scope.load(EXAMPLE).summary()["warnings"]
    assert "2026-01-01" in warning
    assert "refuses" in warning
