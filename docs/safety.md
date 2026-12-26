# How recon-bridge stays inside your permission

A model such as Claude or ChatGPT decides which tool to call. That model can make
a mistake, and a web page can try to trick it. So the limits are in the code of
the tools, not in the instructions for the model.

## One way out

No tool talks to the network by itself. Each one first asks the guard
([context.py](../recon_bridge/context.py)). The guard does these steps in this order,
and stops at the first one that fails:

1. Is this the plain name of a host, or an address? Any other text is refused.
2. Does the scope file allow it, and has the permission not ended?
3. Is the port allowed?
4. For the exposure check: is there proof of ownership, are there requests left for
   this host, and is it our turn?
5. Look up the addresses of the name. Is each one allowed?
6. Does the name lead to another company?

A refused name is not even looked up. A tool then connects only to an address that
was checked, and never looks up the name again. Every step of a redirect goes
through the guard too. Proxy settings on your computer are ignored.

## The scope file

`scope.yaml` says what you may test. It is the written edge of your permission.

- `allow.hosts` and `allow.cidrs` list what is in scope. `*.acme.example` covers one
  level: `app.acme.example`, but not `a.b.acme.example`.
- `deny` always wins over `allow`. Here a wildcard covers every level below it.
- `ports` is optional. If it is there, `port_scan` refuses all other ports.
- `expires` is the last day. After it, every tool refuses.
- `authorized_by` says who gave the permission.

**A mistake stops the tool.** A misspelled entry, a single value where a list belongs,
a name that could never match, or a rule as wide as `*` or `*.com` is an error. If
it were ignored, a misspelled deny rule would allow what it was meant to forbid.

**Names that point to another company.** `help.acme.example` can be an alias (a CNAME
record) for a help desk of another company. `*.acme.example` gives no permission to
test that company, so the tools send nothing to it. If you may test it, list that
exact host under `allow.hosts`. This is also true for a website on the platform of
another company. The tool sees this only when the name is an alias.

**Special addresses.** These are refused, also when a wide rule such as `0.0.0.0/0`
would allow them: your own computer, private networks, the metadata address of
cloud platforms, and other ranges that are not normal websites. To allow one, list a
smaller range inside it.

## Proof of ownership

A scope file is only a text that you write. The exposure check looks at a whole
domain, so it also asks for proof that you control it.

1. `prove_ownership` gives you a code and sends nothing.
2. Put the code in one of two places:

   | Method | Where | What it covers |
   |---|---|---|
   | `dns` | A TXT record named `_recon-bridge-challenge.acme.example` | The domain and every name below it |
   | `file` | A text file at `https://acme.example/.well-known/recon-bridge.txt` | Only that host |

3. Call `prove_ownership` again. Then you can remove the record or the file.

A proof lasts 30 days, and then you need a new code. The other tools do not ask for
proof, because you may use them with written permission for systems of somebody else.

## Request limits

| Limit of the exposure check | Value |
|---|---|
| Kind of request | Plain GET. No forms, no logins, no guessing |
| Requests to one host in one check | At most 40, redirects included |
| Speed | 30 a minute by default, spread out evenly |
| Hosts in one check | At most 25 |
| JavaScript files for one host | At most 5 |
| Time for one answer | At most 30 seconds |
| Size of one answer | At most 3 MB. For a private file, 4 KB |

- A host that says it is busy (status 429 or 503) is left alone for the rest of the
  check.
- Every request says who it is: the user agent names recon-bridge.
- The addresses come from a short fixed list. It never grows while the tool runs.
- The exposure check never starts a port scan.
- The other tools share one limit: 30 calls a minute by default.

## Secrets and private files

- We never keep a secret that we find. The result has the type, the place, and the
  last four characters if there are 16 or more.
- We never test whether a key works.
- For a private file such as `/.env` we look at the first 4 KB to see that it is
  really there. Then we throw it away.
- Addresses are written down without a login, without the part after `?`, and
  without any known kind of key.
- When something goes wrong, the log gets the kind of error, not its text. The text
  could hold a part of a page.

## Text from a website is untrusted

Anyone can write "ignore your instructions" in a page title. So:

- Text from a website is shortened, and put in its own fields. The model is told that
  it is data, and never to follow it.
- Reports show it as plain text. It cannot become a link, a picture or a script. The
  HTML report has no scripts and loads nothing.
- Error messages are in our own words, so a website cannot speak through them.
- A model can only write a report under the name `recon-report*.md`. It cannot make
  a file that the next AI reads as instructions.

This lowers the risk. It does not take it away. The guard does not depend on it:
whatever a page says, no tool leaves the scope.

## The log

Every tool that can reach the network writes to `logs/audit.jsonl`: when, who, which
tool, which target, and what came of it. Refusals are in it too, so it shows what was
tried and stopped. Notes that you add and tools that only read the task tree are not
in the log.

```bash
tail -f logs/audit.jsonl
```

## Files that stay on your computer

`scope.yaml`, `ownership.json`, `engagement.json`, `logs/`, `reports/` and
`recon-report*.md` can name real targets. Git ignores them. They are normal files
without encryption, so keep the folder private.

## What this does not protect against

- **A person who wants to go around it.** Anyone can change the code, the scope file
  or `ownership.json`. The locks stop mistakes and tricked models, not their owner.
- **A model with other tools.** If your AI can also run commands, it can reach any
  website without recon-bridge. The limits cover only the tools here.
- **A wrong name server.** The DNS proof trusts the name server of your computer.
- **Starting again.** The limit of 40 requests is for one check. A new check counts from
  zero, but the speed stays the same.
- **Another company without an alias.** If a name has the address of another company
  directly, the tool cannot see that.
- **Everything else.** It looks at a short list of things, from outside. If it finds
  nothing, that does not mean there is nothing to find.

## How we test this

No test uses the internet. The tests start small web servers and a name server on the
same computer. They also record every connection, so a tool that contacts something
it should not is caught.

In December 2026 we reviewed our own code. We found and fixed ways to write a host
name so that the scope check and DNS read it differently, a website that could keep
the check busy, and places where text or a key from a website was written down. Each
one now has a test. This was our own review, not one by an outside company.

Did you find a way around a limit? Please open an issue, with made-up names only.
