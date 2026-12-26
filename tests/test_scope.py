"""Tests for the scope enforcement layer — the authorization boundary."""

import datetime as dt
import ipaddress
import textwrap

import pytest

from recon_bridge.scope import Scope, ScopeError


def _write_scope(tmp_path, body: str):
    p = tmp_path / "scope.yaml"
    p.write_text(textwrap.dedent(body), encoding="utf-8")
    return Scope.load(p)


def test_allows_exact_host(tmp_path):
    scope = _write_scope(tmp_path, """
        engagement: t
        expires: "2099-01-01"
        allow:
          hosts: [app.acme.example]
    """)
    scope.enforce("app.acme.example")  # should not raise


def test_allows_wildcard_one_label(tmp_path):
    scope = _write_scope(tmp_path, """
        engagement: t
        expires: "2099-01-01"
        allow:
          hosts: ["*.acme.example"]
    """)
    scope.enforce("api.acme.example")


def test_refuses_out_of_scope_host(tmp_path):
    scope = _write_scope(tmp_path, """
        engagement: t
        expires: "2099-01-01"
        allow:
          hosts: [app.acme.example]
    """)
    with pytest.raises(ScopeError):
        scope.enforce("evil.other.example")


def test_deny_overrides_allow(tmp_path):
    scope = _write_scope(tmp_path, """
        engagement: t
        expires: "2099-01-01"
        allow:
          hosts: ["*.acme.example"]
        deny:
          hosts: [admin.acme.example]
    """)
    with pytest.raises(ScopeError):
        scope.enforce("admin.acme.example")


def test_cidr_allow_and_private_default_deny(tmp_path):
    scope = _write_scope(tmp_path, """
        engagement: t
        expires: "2099-01-01"
        allow:
          cidrs: [203.0.113.0/24]
    """)
    scope.enforce("203.0.113.10")  # allowed public range
    with pytest.raises(ScopeError):
        scope.enforce("192.168.1.1")  # private, not allowed -> default deny


def test_metadata_ip_refused_even_if_broadly_allowed(tmp_path):
    scope = _write_scope(tmp_path, """
        engagement: t
        expires: "2099-01-01"
        allow:
          cidrs: [0.0.0.0/0]
    """)
    # 0.0.0.0/0 allows everything, but link-local/metadata stays denied unless
    # a specific allow net opts it in.
    with pytest.raises(ScopeError):
        scope.enforce("169.254.169.254")


def test_expired_engagement_refused(tmp_path):
    yesterday = (dt.date.today() - dt.timedelta(days=1)).isoformat()
    scope = _write_scope(tmp_path, f"""
        engagement: t
        expires: "{yesterday}"
        allow:
          hosts: [app.acme.example]
    """)
    with pytest.raises(ScopeError):
        scope.enforce("app.acme.example")


def test_port_allowlist(tmp_path):
    scope = _write_scope(tmp_path, """
        engagement: t
        expires: "2099-01-01"
        allow:
          hosts: [app.acme.example]
        ports: [80, 443]
    """)
    scope.enforce("app.acme.example", port=443)
    with pytest.raises(ScopeError):
        scope.enforce("app.acme.example", port=22)


def test_resolved_ip_to_private_refused(tmp_path):
    scope = _write_scope(tmp_path, """
        engagement: t
        expires: "2099-01-01"
        allow:
          hosts: [app.acme.example]
    """)
    # Host is allowed, but if it resolves into private space we still refuse.
    with pytest.raises(ScopeError):
        scope.enforce_resolved("app.acme.example", ["10.0.0.5"])


def test_empty_allowlist_rejected(tmp_path):
    with pytest.raises(ScopeError):
        _write_scope(tmp_path, """
            engagement: t
            expires: "2099-01-01"
            allow: {}
        """)


# --- addresses that lead somewhere else than they seem ------------------------------

def make_scope(allow_hosts=(), allow_nets=(), deny_nets=()):
    nets = [[ipaddress.ip_network(n) for n in some] for some in (allow_nets, deny_nets)]
    return Scope(
        engagement="t", authorized_by="t", expires=dt.date(2099, 1, 1),
        allow_hosts=list(allow_hosts), allow_nets=nets[0], deny_nets=nets[1],
    )  # fmt: skip


HIDDEN = {
    "cloud metadata through NAT64": "64:ff9b::a9fe:a9fe",
    "a private address through NAT64": "64:ff9b::a00:5",
    "a local NAT64 range": "64:ff9b:1::a00:5",
    "a private address as 6to4": "2002:a00:5::",
    "a private address in the old IPv6 form": "::10.0.0.5",
    "Teredo": "2001:0:1::1",
    "the Azure platform": "168.63.129.16",
    "old Oracle metadata": "192.0.0.192",
    "a test network": "198.18.0.1",
    "everybody on this network": "224.0.0.1",
    "everybody on this network, IPv6": "ff02::1",
    "broadcast": "255.255.255.255",
    "reserved": "240.0.0.1",
    "old local IPv6": "fec0::1",
}


@pytest.mark.parametrize("address", HIDDEN.values(), ids=HIDDEN)
def test_a_name_may_not_lead_to_a_special_address(address):
    s = make_scope(allow_hosts=["app.acme.example"], allow_nets=["0.0.0.0/0", "::/0"])
    with pytest.raises(ScopeError):
        s.enforce_resolved("app.acme.example", [address])
    with pytest.raises(ScopeError):
        s.enforce(address)


def test_a_deny_rule_also_covers_the_ipv6_form_of_an_address():
    s = make_scope(allow_hosts=["app.acme.example"], allow_nets=["::/0"], deny_nets=["203.0.113.0/24"])
    for address in ("64:ff9b::cb00:7105", "2002:cb00:7105::", "::ffff:203.0.113.5"):
        with pytest.raises(ScopeError):
            s.enforce_resolved("app.acme.example", [address])


def test_normal_ipv6_and_nat64_addresses_still_work():
    s = make_scope(allow_hosts=["app.acme.example"])
    s.enforce_resolved("app.acme.example", ["2600:1f18::5", "64:ff9b::cb00:7105", "203.0.113.5"])
