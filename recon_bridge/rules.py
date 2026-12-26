"""The fixed rules of the report: how urgent, why, what to do, and who says so.

No model decides anything here. The order of ``RULES`` is the order of the
report, and docs/sorting.md shows the same list. Every quote was read in the
source itself, see docs/sources.md.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

FIX_TODAY = "Fix today"
FIX_SOON = "Fix soon"
GOOD_TO_KNOW = "Good to know"
LEVELS = (FIX_TODAY, FIX_SOON, GOOD_TO_KNOW)


@dataclass(frozen=True)
class Source:
    name: str
    url: str


FBI = Source("FBI, FLASH-20261113-001 (13 November 2026)", "https://www.ic3.gov/CSA/2026/261113.pdf")
CISA = Source(
    "CISA, Defending Against Malicious Use of Agentic Offensive Frameworks (30 November 2026)",
    "https://www.cisa.gov/news-events/alerts/2026/11/30/"
    "defending-against-malicious-use-agentic-offensive-frameworks",
)
MICROSOFT = Source(
    "Microsoft, What defenders need to know about ARTEX (25 November 2026)",
    "https://www.microsoft.com/en-us/security/blog/2026/11/25/"
    "what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/",
)


@dataclass(frozen=True)
class Support:
    source: Source
    # What it says, in our words, with the exact quote between “ and ”.
    text: str
    # What the source does not say. Empty if it names this weak spot directly.
    limit: str = ""


@dataclass(frozen=True)
class Rule:
    key: str
    level: str
    title: str
    why: str
    fix: tuple[str, ...]
    sure: str
    sources: tuple[Support, ...]


_KEYS_IN_CODE = (
    Support(
        FBI,
        "It lists “Hardcoded administrator passwords in SPA JavaScript bundles” among the ways in that "
        "were used.",
    ),
    Support(MICROSOFT, "It says: “Keep application secrets out of code and replace any that leak.”"),
)
_KNOW_WHAT_YOU_OWN = Support(
    MICROSOFT,
    "It says to list the websites and services that you own, “including ones you didn’t know about”.",
)
_LIMIT_ACCESS = Support(
    FBI,
    "It says to restrict “cloud administration, network device management, application publishing "
    "interfaces” and “other sensitive services to trusted networks”.",
)
_ONLY_THE_NAME = (
    "Not certain. We only know the name, and that it answers. It may be in use and well looked after."
)

RULES = (
    Rule(
        "leaked_key", FIX_TODAY, "Keys that visitors can read",
        "AI attack tools read the JavaScript files of a website in seconds. Someone who has a key can "
        "often use your account or your data directly, without breaking in.",
        (
            ("Make a new key or password, and switch the old one off. Removing it "
            "from the page is not enough."),
            "Keep keys on your own server. The browser of a visitor must never receive them.",
            "Look in the log of that service for use that you do not recognise.",
        ),
        "Likely. The text has the exact shape of this kind of key. We did not test it.",
        _KEYS_IN_CODE,
    ),
    Rule(
        "maybe_secret", FIX_TODAY, "Text in the website code that looks like a password",
        "The FBI names passwords in website code as one of the ways in. Anyone can read that code, and "
        "a tool finds such a text in seconds.",
        (
            "Open the file and look at it. If it is a real password or key, replace it today.",
            "Then remove it from the code, and do that check on your own server instead.",
        ),
        "Not certain. The code gives this text a name such as 'password' or 'secret', and it does not "
        "look like an example. Look at it yourself.",
        _KEYS_IN_CODE,
    ),
    Rule(
        "private_file", FIX_TODAY, "Private files that anyone can open",
        "These files often hold passwords, settings or a copy of your data. Their addresses are the "
        "same on many websites, so tools simply try them all.",
        (
            "Remove the file from the website, or block its address on the web server.",
            "Change every password and key that is in it. Assume that somebody has read them.",
            "Keep backups and settings outside the folder that the website shows.",
        ),
        "Sure. We opened the start of the file and recognised it. We kept nothing of it.",
        (
            Support(
                MICROSOFT,
                "It says to replace secrets that are in “configuration files, including .env files”.",
                "It is about secrets in such files. It does not say that the files were open on a website.",
            ),
            Support(
                MICROSOFT, "It says that the agents start with “port scans and web path enumeration”.",
                "It does not name the addresses that they try.",
            ),
        ),
    ),
    Rule(
        "admin_page", FIX_SOON, "Admin pages that anyone can reach",
        "An admin page controls a whole system. If anyone can reach it, one stolen password or one "
        "unknown weakness is enough.",
        (
            "Allow this address only from your office network or your VPN.",
            "Turn on two-step login for every admin account.",
            "If nobody uses the page, remove it.",
        ),
        "Likely. This is a common address for an admin page, and it asks for a password. We did not log in.",
        (_LIMIT_ACCESS,),
    ),
    Rule(
        "inside_system", FIX_SOON, "Admin or internal systems that answer to anyone",
        "The name tells an attacker that this system is meant for your own people. That makes it "
        "interesting, and it often gets less care than the main website.",
        (
            "Ask who uses it. If nobody does, switch it off.",
            "Otherwise allow it only from your office network or your VPN.",
        ),
        _ONLY_THE_NAME,
        (_LIMIT_ACCESS, _KNOW_WHAT_YOU_OWN),
    ),
    Rule(
        "old_system", FIX_SOON, "Old systems that still answer",
        "Old systems often miss updates, and nobody looks at them. AI attack tools look for exactly "
        "these.",
        (
            "Ask who uses it. If nobody does, switch it off and remove its DNS name.",
            "If you still need it, update it and limit who can reach it.",
        ),
        _ONLY_THE_NAME,
        (
            Support(
                FBI,
                "It says that ARTEX “excels at identifying and exploiting peripheral systems”, such as "
                "“legacy services”.",
            ),
            Support(CISA, "It says: “Limit internet-facing assets.”"),
        ),
    ),
    Rule(
        "partner_system", FIX_SOON, "Partner systems that answer to anyone",
        "Systems for partners and suppliers often get less care than the main website, but they lead to "
        "the same data.",
        (
            "Check that it is still in use and up to date.",
            "If only a few partners use it, allow only their networks.",
            "Turn on two-step login.",
        ),
        _ONLY_THE_NAME,
        (
            Support(
                FBI,
                "It says that ARTEX “excels at identifying and exploiting peripheral systems”, such as "
                "“partner and supplier portals”.",
            ),
        ),
    ),
    Rule(
        "test_system", FIX_SOON, "Test systems that answer to anyone",
        "Test systems often have simple passwords, real data and old software. Few people notice when "
        "something happens to them.",
        (
            "Switch it off if the test is over.",
            "Otherwise allow it only from your office network or your VPN.",
            "Never use real customer data in it.",
        ),
        _ONLY_THE_NAME,
        (
            Support(
                CISA, "It says: “Limit internet-facing assets.”", "It does not name test or staging systems."
            ),
            _KNOW_WHAT_YOU_OWN,
        ),
    ),
    Rule(
        "server_details", FIX_SOON, "Pages that show how your server works",
        "Such a page tells an attacker which software you run and how it is set up. Some of these pages "
        "also show passwords.",
        (
            "Remove the page. It is only needed while somebody repairs or builds the website.",
            "If you need it, allow it only from your office network.",
        ),
        "Sure. We opened the page and recognised it.",
        (Support(FBI, "It says not to show “framework details to unauthenticated users”."),),
    ),
    Rule(
        "api_docs", FIX_SOON, "API documentation that anyone can read",
        "It is a map of what your systems can do. AI attack tools collect these maps to find addresses "
        "that nobody watches.",
        (
            "If it is meant for customers, that is fine. Check that it shows no internal addresses.",
            "If it is not, remove it or put it behind a login.",
            "Check that every address in it asks for a login where it should.",
        ),
        "Sure. We opened the page and recognised it. We did not call any address in it.",
        (
            Support(
                MICROSOFT,
                "It says that the agents “harvest API documentation to find internal routes”.",
            ),
            Support(
                FBI, "It lists “Missing authentication on Web APIs” among the ways in that were used.",
                "We did not test whether that is true here.",
            ),
        ),
    ),
    Rule(
        "google_key", FIX_SOON, "Google keys that visitors can read",
        "Some Google keys are made for use in a web page. But a key without limits can be used by "
        "anyone, and you pay for it.",
        (
            ("Open the key in the Google Cloud console. Check that it works only for your website and only "
            "for the services that you use."),
            "If it is not meant to be public, make a new one and switch this one off.",
        ),
        "Not certain. The key is there, but it may be public on purpose.",
        (
            Support(
                MICROSOFT,
                "It says: “Keep application secrets out of code and replace any that leak.”",
                "A key that is public on purpose is not a secret.",
            ),
        ),
    ),
    Rule(
        "login_page", GOOD_TO_KNOW, "Login pages",
        "An ordinary login page is not a problem by itself. But attackers do try stolen passwords on "
        "every login page that they find.",
        (
            "Turn on two-step login.",
            "Make sure that somebody notices many wrong passwords in a row.",
        ),
        "Sure. The page asks for a password. We did not log in.",
        (
            Support(
                FBI,
                "It lists “sequential enumeration against login/search endpoints” as a sign of an attack.",
                "It does not call a public login page a weakness.",
            ),
        ),
    ),
    Rule(
        "vpn", GOOD_TO_KNOW, "VPN and remote access systems",
        "People outside the office must be able to reach these, so it is normal that we see them. They "
        "are also a door to everything behind them.",
        (
            "Install updates for it as soon as they come out.",
            "Turn on two-step login for everyone.",
        ),
        _ONLY_THE_NAME,
        (
            Support(
                FBI, "It says that attackers used “stolen VPN configurations”.",
                "It is about stolen logins, not about a VPN that is visible.",
            ),
            Support(CISA, "It says: “Apply security updates promptly”."),
        ),
    ),
    Rule(
        "software_version", GOOD_TO_KNOW, "Software versions that your website shows",
        "The version tells an attacker which known weaknesses to try first.",
        (
            "Check that you run the newest version. That is the important part.",
            "Then tell the software not to show its version.",
        ),
        "Sure that the website says this. We did not check whether this version has known weaknesses.",
        (
            Support(FBI, "It says not to show “framework details to unauthenticated users”."),
            Support(MICROSOFT, "It says that scans find services “and often their versions”."),
            Support(CISA, "It says: “Apply security updates promptly”."),
        ),
    ),
)

_BY_KEY = {rule.key: rule for rule in RULES}
_SYSTEMS = {
    "an old system": "old_system",
    "a backup system": "old_system",
    "a partner system": "partner_system",
    "a test system": "test_system",
    "a development system": "test_system",
    "a staging system": "test_system",
    "an admin system": "inside_system",
    "an internal system": "inside_system",
    "a VPN": "vpn",
    "a remote access system": "vpn",
}


def rule_for(finding: dict[str, Any]) -> Rule:
    kind = finding["kind"]
    if kind == "forgotten_system":
        kind = _SYSTEMS[finding["system"]]
    elif kind == "leaked_secret":
        if finding["type"] == "Google API key":
            kind = "google_key"
        else:
            kind = "leaked_key" if finding["sure"] else "maybe_secret"
    return _BY_KEY[kind]


def in_order(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """The order of the report: first the rule, then the host, then the address."""

    def place(finding: dict[str, Any]) -> tuple[Any, ...]:
        path = urlsplit(finding["place"]).path
        return RULES.index(rule_for(finding)), finding["host"], path, finding.get("type", "")

    return sorted(findings, key=place)
