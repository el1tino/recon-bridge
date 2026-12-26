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

A server can answer anything, so an answer is limited in size and in time, and
its error messages are put in our own words.
"""

from __future__ import annotations

import contextlib
import logging
import re
import socket
import ssl
import threading
import zlib
from dataclasses import dataclass, field
from typing import Any, Self

import httpx

from . import __version__
from .context import Context, ToolRefused
from .leaks import without_keys

# httpx prints every full address, with any token in it. We have the audit log.
logging.getLogger("httpx").setLevel(logging.WARNING)

USER_AGENT = f"recon-bridge/{__version__} (authorized assessment)"
MAX_REDIRECTS = 10
# For each wait. One whole answer gets twice this time.
TIMEOUT_SECONDS = 15.0
# Enough to read a page title. The rest of the page is never downloaded.
MAX_BODY_BYTES = 64 * 1024

_NO_CERTIFICATES = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
_REDIRECT_CODES = {301, 302, 303, 307, 308}
# Python also knows "charsets" that are no charset at all, or that are very slow.
_CHARSET = re.compile(
    r"(?:utf|iso|latin|windows|cp|koi8|mac|euc|gb|big5|shift|ascii|us)[\w-]*", re.IGNORECASE
)


@dataclass
class Page:
    """What came back. ``problem`` is set when no answer could be read.

    ``url`` and ``host`` are where the answer came from. ``asked_host`` is where
    the first request went, which differs after a redirect. ``address`` is the same
    as ``url`` but complete, so it must never be written down.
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
    address: httpx.URL | None = field(default=None, repr=False)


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
        # Not the text of the error: it can hold a part of a password.
        raise ctx.refuse(tool=tool, target="", reason="Not a valid web address.") from exc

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
    """The address as it may be written down: no login, query, fragment or key."""
    return without_keys(str(url.copy_with(userinfo=b"", query=None, fragment=None)))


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

        page = Page(url=shown(url), host=record.target, address=url)
        if not record.addresses.found:
            page.problem = record.addresses.why_empty
            page.no_server = not record.addresses.problems
            record.complete({"reachable": False})
            return page, None

        try:
            following = _request(url, record.addresses.found, page, max_bytes)
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            certificate = _certificate_problem(exc)
            page.bad_certificate = certificate is not None
            page.problem = certificate or _in_our_words(exc)
            record.complete({"reachable": False})
            return page, None
        record.complete({"status": page.status})
        return page, following


def _certificate_problem(exc: BaseException | None) -> str | None:
    while exc is not None:
        if isinstance(exc, ssl.SSLCertVerificationError):
            return f"Its certificate is not valid: {exc.verify_message}"
        exc = exc.__cause__ or exc.__context__
    return None


def _in_our_words(exc: Exception) -> str:
    """Why there is no page. An error message can repeat what the server sent, and
    that must never look like our own text."""
    if isinstance(exc, httpx.TimeoutException):
        return "The server took too long to answer."
    if isinstance(exc, httpx.NetworkError):
        return f"The connection did not work: {str(exc)[:200]}"  # text of this computer
    if isinstance(exc, httpx.DecodingError):
        return "The page is packed in a way that we do not open."
    if str(exc) == "Server disconnected without sending a response.":
        return "The server closed the connection without an answer."
    return "The server did not give a valid web answer."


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


class _Deadline:
    """Cuts the connection when one answer takes too long. The time limit of httpx
    starts again after every byte, so a slow server could keep us waiting for ever."""

    def __init__(self, seconds: float):
        self.passed = False
        self._socket: socket.socket | None = None
        self._timer = threading.Timer(seconds, self._cut)
        self._timer.daemon = True

    def __enter__(self) -> Self:
        self._timer.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._timer.cancel()

    def watch(self, event: str, info: dict[str, Any]) -> None:
        """httpx calls this ("trace") when it has opened a connection."""
        if event in ("connection.connect_tcp.complete", "connection.start_tls.complete"):
            self._socket = info["return_value"].get_extra_info("socket")
            if self.passed:
                self._cut()

    def _cut(self) -> None:
        self.passed = True
        if self._socket is not None:
            with contextlib.suppress(OSError):
                # Not the shutdown of an https socket: that one stops the encryption first.
                socket.socket.shutdown(self._socket, socket.SHUT_RDWR)


def _request_address(
    url: httpx.URL, address: str, page: Page, max_bytes: int
) -> httpx.URL | None:
    with _Deadline(2 * TIMEOUT_SECONDS) as deadline:
        try:
            following = _get(url, address, page, max_bytes, deadline)
        except httpx.HTTPError as exc:
            if deadline.passed:
                raise httpx.ReadTimeout("") from exc
            raise
        if deadline.passed:  # an answer without a length just seems to end
            raise httpx.ReadTimeout("")
        return following


def _get(
    url: httpx.URL, address: str, page: Page, max_bytes: int, deadline: _Deadline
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
            headers={
                "Host": url.netloc.decode("ascii"),
                "User-Agent": USER_AGENT,
                "Accept-Encoding": "gzip",  # the one that _read can limit
            },
            # The certificate must match the name, not the address.
            extensions={"sni_hostname": host, "trace": deadline.watch},
        ) as response,
    ):
        page.status = response.status_code
        page.headers = response.headers
        location = response.headers.get("location")
        if response.status_code in _REDIRECT_CODES and location:
            return url.join(location)

        body = _read(response, max_bytes + 1)
        page.cut_off = len(body) > max_bytes
        page.text = _as_text(body[:max_bytes], response.charset_encoding or "")
        return None


def _read(response: httpx.Response, most: int) -> bytes:
    """At most ``most`` bytes of the page. It is unpacked here and not by httpx,
    because a few packed bytes can become many gigabytes."""
    packing = response.headers.get("content-encoding", "").strip().lower()
    if packing not in ("", "identity", "gzip"):
        raise httpx.DecodingError("")
    unpacker = zlib.decompressobj(wbits=zlib.MAX_WBITS | 16) if packing == "gzip" else None
    body = bytearray()
    for chunk in response.iter_raw():
        try:
            body += unpacker.decompress(chunk, most - len(body)) if unpacker else chunk
        except zlib.error as exc:
            raise httpx.DecodingError("") from exc
        if len(body) >= most:
            break
    return bytes(body[:most])


def _as_text(body: bytes, charset: str) -> str:
    if _CHARSET.fullmatch(charset):
        with contextlib.suppress(LookupError):
            return body.decode(charset, errors="replace")
    return body.decode("utf-8", errors="replace")
