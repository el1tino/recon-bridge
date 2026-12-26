"""Recognise keys and passwords in code. All of them here are made up."""

import pytest

from recon_bridge.leaks import find_leaks

A = "Ab3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3gH5jK7m"  # 40 letters and digits


@pytest.mark.parametrize(
    ("kind", "secret"),
    [
        ("AWS access key", "AK" + "IA" + "Q2MADEUPKEYX7ZW3"),
        ("Google API key", "AI" + "za" + A[:35]),
        ("Stripe secret key", "sk_" + "live_" + A[:30]),
        ("Stripe secret key", "rk_" + "live_" + A[:30]),
        ("GitHub token", "gh" + "p_" + A[:36]),
        ("GitHub token", "github_" + "pat_" + (A * 3)[:82]),
        ("GitLab token", "gl" + "pat-" + A[:20]),
        ("Slack token", "xo" + "xb-" + "123456789012-123456789012-" + A[:24]),
        ("Slack webhook", "https://hooks.slack" + ".com/services/T0MADEUP1/B0MADEUP2/" + A[:24]),
        ("OpenAI API key", "sk-" + "proj-" + (A * 2)[:74] + "T3Blbk" + "FJ" + (A * 2)[:74]),
        ("Anthropic API key", "sk-" + "ant-api03-" + (A * 3)[:93] + "AA"),
        ("SendGrid API key", "SG" + "." + A[:22] + "." + (A * 2)[:43]),
        ("npm token", "np" + "m_" + A[:36]),
        ("Shopify access token", "shp" + "at_" + "0123456789abcdef" * 2),
    ],
)
def test_known_kinds_of_keys(kind, secret):
    (leak,) = find_leaks(f'var a="{secret}";')
    assert leak.type == kind
    assert leak.ends_with == secret[-4:]


def test_a_private_key():
    text = "-----BEGIN RSA " + "PRIVATE KEY-----\\n" + (A * 4) + "\\n-----END RSA PRIVATE KEY-----"
    (leak,) = find_leaks(f'k="{text}"')
    assert leak.type == "private key"
    assert leak.ends_with is None


@pytest.mark.parametrize(
    "code",
    [
        'adminPassword="Summer-2024!"',
        "password: 'hunter2hunter'",
        'if(u==="admin"&&password==="Tr0ub4dor&3x")',
        '{"client_secret":"' + '9f8e7d6c5b' + '4a39281706"}',
        'API_KEY = "550e8400-e29b-41d4-a716-446655440000"',
    ],
)
def test_passwords_written_in_the_code(code):
    (leak,) = find_leaks(code)
    assert leak.type == "password or key written in the code"
    assert leak.sure is False


@pytest.mark.parametrize(
    "code",
    [
        'password:"Enter your password"',
        'password:"password123"',
        'password:""',
        'apiKey:"YOUR_API_KEY_1"',
        'apiKey:"${API_KEY_1}"',
        'token_url:"https://a.example/oauth2/token"',
        'passwordField:"form.step2.field"',
        'publicKey:"BPmade0Up1Public2345"',
        'secret:"aaaaaaaa1"',
        'passwordRules:"minlength:12"',
        'postgres://user:password@localhost/db',
        "AK" + "IAEXAMPLE",
        "pk_" + "live_" + A[:30],
        "sk_" + "test_" + A[:30],
        "-----BEGIN PRIVATE KEY-----",
    ],
)
def test_harmless_code(code):
    assert find_leaks(code) == []


def test_a_secret_is_counted_once():
    key = "sk_" + "live_" + A[:30]
    assert len(find_leaks(f'secretKey="{key}"; apiKey="{key}"')) == 1


def test_a_leak_never_holds_the_secret():
    key = "sk_" + "live_" + A[:30]
    (leak,) = find_leaks(f'k="{key}"')
    assert key not in repr(leak)
    assert key[8:20] not in repr(vars(leak))


def test_a_long_hostile_file_is_read_quickly():
    import time

    start = time.monotonic()
    for part in ("password=", "a", "postgres://", "secret='", "-----BEGIN "):
        find_leaks(part * (2_000_000 // len(part)))
    assert time.monotonic() - start < 8
