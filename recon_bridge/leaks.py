"""Recognise things that look like keys and passwords in code.

A ``Leak`` never holds the secret. It says what it looks like, and shows the
last four characters of a long one, so the owner can find it.

The shapes of the known keys come from the gitleaks project
(https://github.com/gitleaks/gitleaks, MIT License, Copyright (c) 2019 Zachary
Rice), adapted and shortened. We never test whether a key works.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

# A shorter secret shows nothing: four characters of ten would give too much away.
_LONG = 16


@dataclass(frozen=True)
class Leak:
    type: str
    ends_with: str | None
    # False when the text only looks like a secret, or may be public on purpose.
    sure: bool = True


_KNOWN = [
    (kind, re.compile(pattern))
    for kind, pattern in (
        ("AWS access key", r"\b((?:AKIA|ASIA)[A-Z2-7]{16})\b"),
        ("Google API key", r"\b(AIza[\w-]{35})(?![\w-])"),
        ("Stripe secret key", r"\b((?:sk|rk)_live_[a-zA-Z0-9]{10,99})"),
        ("GitHub token", r"\b(gh[pousr]_[0-9a-zA-Z]{36}|github_pat_\w{82})"),
        ("GitLab token", r"\b(glpat-[\w-]{20})"),
        ("Slack token", r"\b(xox[bpe]-(?:[0-9]{10,13}-){1,3}[a-zA-Z0-9-]{20,60})"),
        (
            "Slack webhook",
            r"(https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56})",
        ),
        ("Anthropic API key", r"\b(sk-ant-(?:api03|admin01)-[\w-]{93}AA)(?![\w-])"),
        (
            "OpenAI API key",
            (r"\b(sk-(?:proj|svcacct|admin)-[\w-]{58,74}T3BlbkFJ[\w-]{58,74}"
            r"|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})"),
        ),
        ("SendGrid API key", r"\b(SG\.[\w-]{22}\.[\w-]{43})(?![\w-])"),
        ("npm token", r"\b(npm_[A-Za-z0-9]{36})\b"),
        ("Shopify access token", r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"),
        # The first line alone is common in code that reads keys. It takes some
        # of the key itself to count.
        (
            "private key",
            r"-----BEGIN[ A-Z0-9]{0,40}PRIVATE KEY(?: BLOCK)?-----((?:[A-Za-z0-9+/=\s]|\\[nr]){64})",
        ),
        (
            "database address with a password",
            (r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)://"
            r"[^\s:@/\"'`]{0,100}:([^\s@/\"'`]{1,200})@(?!localhost\b|127\.)"),
        ),
    )
]

# A name that ends in "password", "apiKey" and so on, then a text in quotes. The
# quotes can have a backslash, because sites often put JSON inside a text.
_WRITTEN_OUT = re.compile(
    r"(?<![\w$-])(?P<before>[\w$-]{0,60}?)"
    r"(?:passwords?|passwd|pwd|secret|(?:api|access|secret|private|auth|account|encryption)[_-]?key"
    r"|(?:api|auth|access|secret|bearer|refresh)[_-]?token)"
    r"\\?[\"'`]?\]?\s{0,3}(?:={1,3}|:)\s{0,3}\\?(?P<quote>[\"'`])"
    r"(?P<value>[^\s\"'`<>\\]{8,150})\\?(?P=quote)",
    re.IGNORECASE,
)
_PUBLIC_NAME = re.compile(r"pub(?:lic|lishable)?[_-]?$", re.IGNORECASE)
_NOT_A_SECRET = re.compile(
    # Fill-in texts, addresses, paths, templates, and keys that are made to be public.
    r"example|sample|placeholder|passwor|secret|your|change[_-]?me|insert|dummy|fake|test|x{4}|\*{3}"
    r"|undefined|1234567|://|^[/.#$%{]|^pk[_.]|\$\{|\{\{",
    re.IGNORECASE,
)


def find_leaks(text: str) -> list[Leak]:
    """Everything in ``text`` that looks like a secret, each one once."""
    found: dict[str, Leak] = {}
    for kind, pattern in _KNOWN:
        for match in pattern.finditer(text):
            secret = match.group(1)
            if kind == "database address with a password":
                if _NOT_A_SECRET.search(secret):
                    continue
            elif "EXAMPLE" in secret:
                continue
            ends_with = None if kind == "private key" else _ending(secret)
            # Many Google keys are made for use in a web page.
            found.setdefault(secret, Leak(kind, ends_with, sure=kind != "Google API key"))

    for match in _WRITTEN_OUT.finditer(text):
        value = match["value"]
        if _PUBLIC_NAME.search(match["before"]) or not _looks_random(value):
            continue
        if not any(value in secret or secret in value for secret in found):
            found[value] = Leak("password or key written in the code", _ending(value), sure=False)
    return list(found.values())


def without_keys(text: str) -> str:
    """The text with every known kind of key taken out. For addresses and headers,
    which are written down as they are."""
    for _kind, pattern in _KNOWN:
        text = pattern.sub(lambda match: match[0].replace(match[1], "<removed>"), text)
    return text


def _ending(secret: str) -> str | None:
    return secret[-4:] if len(secret) >= _LONG else None


def _looks_random(value: str) -> bool:
    if _NOT_A_SECRET.search(value):
        return False
    if not re.search(r"\d", value) or not re.search(r"[a-zA-Z]", value):
        return False
    counts = Counter(value).values()
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts) >= 2.5
