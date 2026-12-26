"""The one way recon-bridge reads a web page.

Every request goes through ``ctx.guard``, and so does every step of a redirect.
Three things keep a request inside the scope:

* Redirects are followed by hand, one step at a time. A step that the guard
  refuses is recorded and never contacted.
* The connection goes to the exact address the guard checked. The name is not
  looked up a second time, so a changed DNS answer cannot move the request.
* Proxy settings on this computer are ignored, because a proxy would look the
  name up again by itself.

Requests are plain GETs. A user name or password inside an address is dropped,
never sent.
"""

from __future__ import annotations

import logging
import ssl
import time
from dataclasses import dataclass, field

import httpx

from . import __version__
from .context import Context, ToolRefused

# httpx prints every full address, with any token in it. We have the audit log.
logging.getLogger("httpx").setLevel(logging.WARNING)

USER_AGENT = f"recon-bridge/{__version__} (authorized assessment)"
MAX_REDIRECTS = 10
TIMEOUT_SECONDS = 15.0
# Enough to read a page title. The rest of the page is never downloaded.
MAX_BODY_BYTES = 64 * 1024

_NO_CERTIFICATES = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
_REDIRECT_CODES = {301, 302, 303, 307, 308}


@dataclass
class Page:
    """What came back. ``problem`` is set when no answer could be read.

    ``url`` and ``host`` are where the answer came from. ``asked_host`` is where
    the first request went, which differs after a redirect.
    """

    url: str
    host: str
    asked_host: str = ""
    status: int | None = None
    headers: httpx.Headers = field(default_factory=httpx.Headers)
    text: str = ""
    redirects: list[str] = field(default_factory=list)
    # Set when a redirect was not followed: {"to": address, "why": reason}.
    stopped: dict[str, str] | None = None
    problem: str | None = None
    # True when the name has no address, so there is no server to ask.
    no_server: bool = False
    # True when a server answered, but its certificate is not trusted.
    bad_certificate: bool = False
    # True when there was more text than was read.
    cut_off: bool = False


def fetch(
    ctx: Context,
    *,
    tool: str,
    url: str,
    stay_on_host: bool = False,
    max_bytes: int = MAX_BODY_BYTES,
) -> Page | None:
    """GET ``url`` and follow redirects while they stay in scope. With
    ``stay_on_host`` a redirect to any other host is not followed either. No
    more than ``max_bytes`` of the page is kept.

    Raises ToolRefused if the first address is refused. Returns None in dry-run
    mode, after the checks and before any request.
    """
    try:
        current = httpx.URL(url if "://" in url else f"http://{url}")
    except httpx.InvalidURL as exc:
        raise ctx.refuse(tool=tool, target="", reason=f"Not a valid web address: {exc}") from exc

    page = None
    steps: list[str] = []
    while True:
        try:
            answer, following = _one_step(ctx, tool, current, len(steps) + 1, max_bytes)
        except ToolRefused as exc:
            if page is None:
                raise
            page.stopped = {"to": shown(current), "why": str(exc)}
            return page
        if answer is None:
            return None

        asked_host = page.asked_host if page else answer.host
        page = answer
        page.asked_host = asked_host
        page.redirects = list(steps)
        if following is None:
            return page
        if len(steps) >= MAX_REDIRECTS:
            page.stopped = {"to": shown(following), "why": "Too many redirects in a row."}
            return page
        if stay_on_host and following.raw_host != current.raw_host:
            page.stopped = {"to": shown(following), "why": "It leads to another host."}
            return page
        steps.append(page.url)
        current = following


def shown(url: httpx.URL) -> str:
    """The address as it may be written down: no login, no query, no fragment."""
    return str(url.copy_with(userinfo=b"", query=None, fragment=None))


def _one_step(
    ctx: Context, tool: str, url: httpx.URL, step: int, max_bytes: int
) -> tuple[Page | None, httpx.URL | None]:
    """Check one address, request it, and return the page and where it points next."""
    host = url.raw_host.decode("ascii")
    arguments = {"url": shown(url), "step": step}
    if url.scheme not in ("http", "https") or not host:
        raise ctx.refuse(
            tool=tool, target=host, arguments=arguments, reason="Not an http or https address."
        )

    port = url.port or (443 if url.scheme == "https" else 80)
    with ctx.guard(
        tool=tool, target=host, arguments=arguments, ports=[port], resolve=True
    ) as record:
        if ctx.config.dry_run:
            record.complete({"dry_run": True})
            return None, None

        page = Page(url=shown(url), host=host)
        if not record.addresses.found:
            page.problem = record.addresses.why_empty
            page.no_server = not record.addresses.problems
            record.complete({"reachable": False})
            return page, None

        try:
            following = _request(url, record.addresses.found, page, max_bytes)
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            page.problem = str(exc)[:200] or type(exc).__name__
            page.bad_certificate = _is_certificate_problem(exc)
            record.complete({"reachable": False})
            return page, None
        record.complete({"status": page.status})
        return page, following


def _is_certificate_problem(exc: BaseException | None) -> bool:
    while exc is not None:
        if isinstance(exc, ssl.SSLCertVerificationError):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def _request(
    url: httpx.URL, addresses: list[str], page: Page, max_bytes: int
) -> httpx.URL | None:
    """Fill ``page`` from the first checked address that accepts a connection."""
    for position, address in enumerate(addresses, start=1):
        try:
            return _request_address(url, address, page, max_bytes)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            if position == len(addresses):
                raise
    return None


def _request_address(
    url: httpx.URL, address: str, page: Page, max_bytes: int
) -> httpx.URL | None:
    host = url.raw_host.decode("ascii")
    # A new client for every step, so no cookie travels from one host to another.
    with (
        httpx.Client(
            follow_redirects=False,
            trust_env=False,
            timeout=TIMEOUT_SECONDS,
            # Plain http needs no certificates. This empty list trusts nobody.
            verify=httpx.create_ssl_context() if url.scheme == "https" else _NO_CERTIFICATES,
        ) as client,
        client.stream(
            "GET",
            url.copy_with(host=address, userinfo=b"", fragment=None),
            headers={"Host": url.netloc.decode("ascii"), "User-Agent": USER_AGENT},
            # The certificate must match the name, not the address.
            extensions={"sni_hostname": host},
        ) as response,
    ):
        page.status = response.status_code
        page.headers = response.headers
        location = response.headers.get("location")
        if response.status_code in _REDIRECT_CODES and location:
            return url.join(location)

        body = b""
        deadline = time.monotonic() + TIMEOUT_SECONDS
        for chunk in response.iter_bytes():
            body += chunk
            if len(body) > max_bytes:
                page.cut_off = True
                break
            if time.monotonic() > deadline:
                raise httpx.ReadTimeout("The answer took too long.")
        page.text = body[:max_bytes].decode(response.encoding or "utf-8", errors="replace")
        return None
