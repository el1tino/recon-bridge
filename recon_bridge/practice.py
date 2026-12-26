"""Two made-up companies to practise on. Nothing here is real.

``weak_company`` has planted problems, listed in ``PLANTED``. ``tidy_company``
has none, but it has many things that look like a problem at first sight. Each
company is a map from host name to its pages, and each page is a plain answer.

The made-up keys are put together from parts, so that no secret scanner takes
this file for a leak.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field


@dataclass
class Answer:
    body: str | bytes = ""
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)


# A site is either a map of pages, or a function that answers every path.
Site = dict[str, Answer] | Callable[[str], Answer]

STRIPE_KEY = "sk_" + "live_" + "51MadeUp0000Practice9999wxYZ"
AWS_KEY = "AK" + "IA" + "Q2MADEUPKEYX7ZW3"
PASSWORD = "Winter" + "-Harbour-" + "2291!"
DATABASE_PASSWORD = "k7Rm" + "Tq29vB"
SECRETS = (STRIPE_KEY, AWS_KEY, PASSWORD, DATABASE_PASSWORD)

_HTML = {"Content-Type": "text/html; charset=utf-8"}
_JS = {"Content-Type": "text/javascript"}
_TEXT = {"Content-Type": "text/plain"}
_LOGIN = (
    "<html><head><title>Sign in</title></head><body><form method='post'>"
    "<input name='user'><input type='password' name='pass'><button>Go</button></form></body></html>"
)


def _page(title: str, body: str = "", head: str = "") -> str:
    return (
        f"<!doctype html><html><head><title>{title}</title>{head}</head>"
        f"<body><h1>{title}</h1>{body}</body></html>"
    )


def weak_company() -> dict[str, Site]:
    return {
        "acme.example": {"/": Answer("", 301, {"Location": "http://www.acme.example/"})},
        "www.acme.example": {
            "/": Answer(
                _page(
                    "Acme",
                    f"<script>var pay = Stripe('{STRIPE_KEY}');</script>"
                    "<script src='/assets/app.js'></script>"
                    "<script src='/assets/vendor.min.js?v=3'></script>"
                    "<script src='https://cdn.elsewhere.example/tag.js'></script>",
                    '<meta name="generator" content="WordPress 6.4.2">',
                ),
                headers={**_HTML, "Server": "Apache/2.4.58 (Ubuntu)", "X-Powered-By": "PHP/8.1.2"},
            ),
            "/assets/app.js": Answer(
                f'const s3={{accessKeyId:"{AWS_KEY}",region:"eu-north-1"}};'
                'function login(u,p){return u==="admin"&&p===adminPassword}'
                f'var adminPassword="{PASSWORD}";',
                headers=_JS,
            ),
            "/assets/vendor.min.js?v=3": Answer("/*! library 3.1.0 */(function(){})();", headers=_JS),
            "/.git/HEAD": Answer("ref: refs/heads/main\n", headers=_TEXT),
            "/.env": Answer(f"APP_ENV=production\nDB_PASSWORD={DATABASE_PASSWORD}\n", headers=_TEXT),
            "/backup.sql": Answer(
                "-- MySQL dump 10.13\nCREATE TABLE customers (id int);\n"
                "INSERT INTO customers VALUES (1,'Made Up Person');\n",
                headers=_TEXT,
            ),
            "/wp-login.php": Answer(_LOGIN, headers=_HTML),
            "/phpinfo.php": Answer(_page("phpinfo()", "<h2>PHP Version 8.1.2</h2>"), headers=_HTML),
        },
        "api.acme.example": {
            "/": Answer('{"error":"not found"}', 404, {"Content-Type": "application/json"}),
            "/swagger-ui/index.html": Answer(
                _page("Swagger UI", "<div id='swagger-ui'></div>"), headers=_HTML
            ),
            "/openapi.json": Answer(
                '{"openapi":"3.1.0","info":{"title":"Orders"},"paths":{"/orders":{}}}',
                headers={"Content-Type": "application/json"},
            ),
        },
        "admin.acme.example": {
            "/": Answer("", 302, {"Location": "/login?next=/"}),
            "/login?next=/": Answer(_LOGIN, headers=_HTML),
            "/login": Answer(_LOGIN, headers=_HTML),
        },
        "test.acme.example": {
            "/": Answer(_page("It works"), headers=_HTML),
            "/manager/html": Answer("", 401, {"WWW-Authenticate": 'Basic realm="Manager"'}),
        },
        "old-shop.acme.example": {
            "/": Answer(_page("Shop"), headers=_HTML),
            "/.htpasswd": Answer("made-up-user:$apr1$abcdefgh$0123456789abcdefghijkl\n", headers=_TEXT),
        },
        "partners.acme.example": {
            "/": Answer(_page("Partners", "<script src='main.js'></script>"), headers=_HTML),
            "/main.js": Answer(
                f'const db="postgres://portal:{DATABASE_PASSWORD}@db.acme.example/portal";', headers=_JS
            ),
        },
        "vpn.acme.example": {"/": Answer(_page("Welcome"), headers=_HTML)},
        # Answers "OK" to every address, so nothing but its name is a finding.
        "staging.acme.example": lambda path: Answer(_page("Acme", "<p>Loading</p>"), headers=_HTML),
    }


# (kind, host, path)
PLANTED = {
    ("forgotten_system", "admin.acme.example", "/"),
    ("forgotten_system", "test.acme.example", "/"),
    ("forgotten_system", "old-shop.acme.example", "/"),
    ("forgotten_system", "partners.acme.example", "/"),
    ("forgotten_system", "vpn.acme.example", "/"),
    ("forgotten_system", "staging.acme.example", "/"),
    ("leaked_secret:Stripe secret key", "www.acme.example", "/"),
    ("leaked_secret:AWS access key", "www.acme.example", "/assets/app.js"),
    ("leaked_secret:password or key written in the code", "www.acme.example", "/assets/app.js"),
    ("leaked_secret:database address with a password", "partners.acme.example", "/main.js"),
    ("private_file", "www.acme.example", "/.git/HEAD"),
    ("private_file", "www.acme.example", "/.env"),
    ("private_file", "www.acme.example", "/backup.sql"),
    ("private_file", "old-shop.acme.example", "/.htpasswd"),
    ("login_page", "www.acme.example", "/wp-login.php"),
    ("login_page", "admin.acme.example", "/login"),
    ("admin_page", "test.acme.example", "/manager/html"),
    ("api_docs", "api.acme.example", "/swagger-ui/index.html"),
    ("api_docs", "api.acme.example", "/openapi.json"),
    ("software_version:Server", "www.acme.example", "/"),
    ("software_version:X-Powered-By", "www.acme.example", "/"),
    ("software_version:generator", "www.acme.example", "/"),
    ("server_details", "www.acme.example", "/phpinfo.php"),
}


def tidy_company() -> dict[str, Site]:
    requests = 0

    def app(path: str) -> Answer:
        """A web app that shows its start page for every address, with a new
        token and the address in it each time."""
        nonlocal requests
        requests += 1
        if path == "/static/app.js":
            return Answer(_HARMLESS_JS, headers=_JS)
        return Answer(
            _page(
                f"Tidy {path}",
                f"<input type='hidden' value='token-{requests * 7919}'>"
                "<script src='/static/app.js'></script>",
            ),
            headers={**_HTML, "Server": "nginx"},
        )

    def repeats(path: str) -> Answer:
        """Repeats the address in plain text, with status 200."""
        return Answer(f"You asked for {path}. It is not here.", headers=_TEXT)

    plain: Site = {"/": Answer(_page("Hello"), headers=_HTML)}
    return {
        "tidy.example": app,
        "www.tidy.example": app,
        "mail.tidy.example": repeats,
        # Names that only contain "test", "dev", "old" or "admin".
        "contest.tidy.example": plain,
        "latest.tidy.example": plain,
        "developers.tidy.example": plain,
        "golden.tidy.example": plain,
        "administration-guide.tidy.example": plain,
        "api.tidy.example": {
            "/": Answer("ok", headers={"Server": "cloud", "X-Powered-By": "Express"}),
            "/docs": Answer(_page("User guide", "<p>How to use our product</p>"), headers=_HTML),
            "/.env": Answer("Forbidden", 403),
            "/.git/HEAD": Answer(_page("Page not found"), headers=_HTML),
            "/backup.sql": Answer(_page("Page not found", "CREATE TABLE is a command"), headers=_HTML),
            "/admin/": Answer("", 302, {"Location": "/"}),
        },
    }


# Everything here is harmless and common in real files.
_HARMLESS_JS = "\n".join(
    [
        'var t={password:"Enter your password",passwordLabel:"Password",secret:"Your secret question"};',
        'var k="pk_' + 'live_51MadeUpButPublic000000000";',
        'var c={apiKey:"YOUR_API_KEY_HERE_123",apiSecret:"xxxxxxxxxxxx1234",token:"undefined"};',
        'var i18n={"password.hint":"form.step2.password",resetPassword:"/account/reset-password-2"};',
        'var s={publicKey:"BPmadeUpPublic0123456789abcdefgh",csrfToken:"a1b2c3d4e5f6g7h8"};',
        'var u="postgres://user:password@localhost/dev",v="mysql://root:${DB_PASS1}@db/x";',
        'var p="-----BEGIN PRIVATE KEY-----";if(password==="")alert(1);',
        'var integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6R9GqQ8Kuxy9rx7HNQlGYl1kPzQho1wx4JwY8wCAB";',
        'var h={passwordInputId:"input-password-2",secretName:"prod-database-secret"};',
    ]
)
