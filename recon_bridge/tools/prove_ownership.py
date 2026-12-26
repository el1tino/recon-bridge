"""Prove that the user controls a domain, with a DNS record or a small file.

The first call hands out a code and sends nothing. The next call looks for it.
That look is the only request to the target's own servers that is allowed
before there is proof.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from .. import ownership
from ..context import Context, ToolRefused
from ..fetch import fetch
from ..lookup import lookup_text
from ..outcome import gap
from ..ownership import OwnershipError, Proof
from ..scope import is_host_name, spelled


def prove_ownership(ctx: Context, domain: str, method: str = "dns") -> dict[str, Any]:
    name = spelled(domain.strip())
    arguments = {"domain": name, "method": method}
    reason = None
    if method not in ownership.METHODS:
        reason = "The method must be 'dns' or 'file'."
    elif not is_host_name(name):
        reason = "Give one domain name, such as acme.example, without https:// or a star."
    if reason:
        raise ctx.refuse(tool="prove_ownership", target=name, arguments=arguments, reason=reason)

    # A DNS record sits next to the domain and sends nothing to it, so permission
    # for "*.acme.example" is enough. A file is read from the host itself.
    target = name if method == "file" or ctx.scope.allows(name) else f"*.{name}"
    with ctx.guard(tool="prove_ownership", target=target, arguments=arguments) as record:
        try:
            result = _prove(ctx, name, method)
        except OwnershipError as exc:
            raise ctx.refuse(
                tool="prove_ownership", target=name, arguments=arguments, reason=str(exc)
            ) from exc
        record.complete({"status": result["status"]})
        return {"domain": name, **result}


def _prove(ctx: Context, name: str, method: str) -> dict[str, Any]:
    proof = ctx.ownership.covering(name, method)
    if proof:
        return {"status": "proved", **proof.summary()}

    proof = ctx.ownership.waiting(name, method)
    if proof is None:
        return {"status": "code_ready", **_instructions(ctx.ownership.new_code(name, method))}
    if ctx.config.dry_run:
        return {"status": "code_ready", "dry_run": True, **_instructions(proof)}

    found, saw, gaps = (_look_in_dns if method == "dns" else _look_for_file)(ctx, proof)
    if found:
        ctx.ownership.confirm(proof)
        return {
            "status": "proved",
            **proof.summary(),
            "next": "You can remove the record or file now.",
        }
    if gaps:
        return {"status": "could_not_check", "could_not_check": gaps, **_instructions(proof)}
    return {"status": "not_found", "what_we_saw": saw, **_instructions(proof)}


def _instructions(proof: Proof) -> dict[str, Any]:
    value = f"token={proof.code}"
    ends = (proof.created + ownership.VALID_FOR).date().isoformat()
    common = {"method": proof.method, "covers": proof.covers, "code_valid_until": ends}
    if proof.method == "dns":
        return {
            **common,
            "record_type": "TXT",
            "record_name": f"{ownership.RECORD_LABEL}.{proof.domain}",
            "record_value": value,
            "next": (
                "Add this TXT record where you manage the domain's DNS, then run prove_ownership "
                "again. It can take from a few minutes to an hour before it is visible."
            ),
        }
    return {
        **common,
        "file_address": ownership.FILE_ADDRESSES[0].format(host=proof.domain),
        "file_content": value,
        "next": (
            "Put a text file with exactly this content at this address, then run "
            "prove_ownership again with method 'file'."
        ),
    }


# Each look returns: is the code there, what we saw if not, and what went wrong.
_Look = tuple[bool, str, list[dict[str, str]]]


def _look_in_dns(_ctx: Context, proof: Proof) -> _Look:
    name = f"{ownership.RECORD_LABEL}.{proof.domain}"
    answer = lookup_text(name)
    if answer.problem:
        return False, "", [gap(f"The TXT record {name}", answer.problem)]
    if answer.alias:
        # "*.acme.example" may point to a company that rents out space. A record
        # there says nothing about who controls acme.example.
        return False, f"{name} is an alias (CNAME) for another name. It must be a TXT record itself.", []
    if any(_is_code(text.split(" ")[0], proof) for text in answer.found):
        return True, "", []
    if answer.found:
        return False, "There is a TXT record, but it does not hold this code.", []
    return False, "There is no TXT record with this name yet.", []


def _look_for_file(ctx: Context, proof: Proof) -> _Look:
    gaps = []
    for address in ownership.FILE_ADDRESSES:
        url = address.format(host=proof.domain)
        try:
            page = fetch(ctx, tool="prove_ownership", url=url, stay_on_host=True)
        except ToolRefused as exc:
            gaps.append(gap(url, str(exc)))
            continue
        if page.no_server:
            return False, f"{proof.domain} has no address, so there is no website.", []
        if page.problem:
            gaps.append(gap(url, page.problem))
            continue
        if page.stopped:
            host = urlsplit(page.stopped["to"]).hostname
            if host == proof.domain:
                return False, "", [gap(page.stopped["to"], page.stopped["why"])]
            return False, f"The address leads to {host}. The file must be on {proof.domain} itself.", []
        if page.status == 200 and _is_code(page.text.strip(), proof):
            return True, "", []
        if page.status == 200:
            return False, "There is a page at this address, but it is not exactly the code.", []
        return False, f"The website answered with status {page.status}, so the file is not there.", []
    return False, "", gaps


def _is_code(text: str, proof: Proof) -> bool:
    return text in (proof.code, f"token={proof.code}")
