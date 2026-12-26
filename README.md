# recon-bridge

An **authorization-aware reconnaissance toolkit** exposed over the Model Context
Protocol (MCP), so any LLM — Claude Code, Claude Desktop, ChatGPT, or an
OpenAI-compatible model — can drive the same recon tools through the same safety
backbone.

It is built for **authorized engagements**: every tool refuses any target that
is not explicitly listed in an engagement scope file, enforces a per-port
allowlist, honours an engagement expiry date, rate-limits itself, and writes an
append-only audit trail of everything it does — including every refusal.

> ⚠️ Use this only against systems you own or have **written authorization** to
> test. Unauthorized scanning is illegal in most jurisdictions. The scope file
> is where you record that authorization; the toolkit will not act outside it.

---

## Why this design

Three ideas do most of the work:

1. **One registry, many front-ends.** Every capability is a plain function
   listed once in `recon_bridge/tools/__init__.py`. The MCP server and the
   ChatGPT bridge both read that registry, so "works with ChatGPT *and* Claude"
   does not mean two versions of a tool. A test fails if the two ever differ.

2. **The safety backbone is the only path to a target.** No tool talks to the
   network directly. Each one calls `ctx.guard(...)`, which enforces scope,
   checks the rate limit, and opens an audit record before a single packet
   leaves the host. Get the boundary right once, and every present and future
   tool inherits it. Web requests go through one function, `recon_bridge/fetch.py`:
   it runs every step of a redirect through the guard, connects only to the
   address the guard checked, and ignores proxy settings on your computer.

3. **A single engagement task tree carries state across phases.** Every recon
   tool feeds one resumable structure — assets, findings, a phased to-do — so
   each phase's results seed the next, and any model (or you) can inspect it,
   ask what to do next, and export a report. This is lifted from
   [PentestGPT](https://github.com/GreyDGL/PentestGPT)'s *Pentesting Task Tree*,
   but kept deterministic and model-agnostic: the state layer needs no LLM, and
   suggestions are always filtered back through scope (see
   [Credits](#credits)).

---

## What it can do

**Recon tools** — each one acts on the network, always inside scope:

| Tool | What it does | Impact |
|------|--------------|--------|
| `dns_lookup` | Resolve A/AAAA/MX/NS/TXT/CNAME/SOA for an in-scope host | Passive |
| `subdomain_enum` | Discover subdomains from Certificate Transparency logs (crt.sh); returns only in-scope names | Passive |
| `port_scan` | TCP port/service scan — `nmap -sV` when installed, else a built-in Python TCP-connect scan | Active |
| `http_fingerprint` | A GET to an in-scope URL, following redirects only inside the scope: status, server banner, title, security-header posture, redirects | Low |

`prove_ownership`, `check_exposure` and `exposure_report` belong together. See
[Proof of ownership](#proof-of-ownership) and [Exposure check](#exposure-check).

Every recon result has an `outcome`: `found`, `nothing_found` or
`could_not_check`. The last two are never mixed up. If a lookup fails or a
service is down, the result says what could not be checked and why, and so do
the task tree, the report and the audit log.

**Engagement controls** — the task-tree operators (inspired by PentestGPT's
`todo` / `next` / `discuss`); these read and advance local state only and touch
no network:

| Tool | What it does |
|------|--------------|
| `explain_scope` | Report exactly what the engagement authorizes (`discuss`) |
| `engagement_status` | Show discovered assets, findings by severity, and the pending to-do (`todo`) |
| `next_steps` | Suggest the next **in-scope** recon actions from current findings (`next`) |
| `record_finding` | Jot a manual observation into the tree |
| `export_report` | Write the tree as a Markdown recon report, inside the working folder only. Use the `reports/` folder for extra names; git ignores it |

`nmap` is optional: if it is not installed, `port_scan` falls back to a pure-Python
connect scan of a common-ports list, so the toolkit runs anywhere. Install `nmap`
on your engagement machine for service/version detection.

---

## Install

```bash
git clone <your-repo> recon-bridge && cd recon-bridge
python3 -m venv .venv && source .venv/bin/activate
pip install -e .              # core
pip install -e '.[openai]'    # + the ChatGPT bridge
```

Then create your config:

```bash
cp .env.example .env
cp examples/scope.example.yaml scope.yaml   # then EDIT it: it refuses everything until you change the date
python -m recon_bridge.server --check        # validates scope, prints the summary
```

`--check` is your pre-flight: it loads the scope file, prints what is authorized,
and exits. If it errors, the server will not start either — misconfiguration
fails loudly, by design.

---

## The scope file — your authorization boundary

`scope.yaml` is the written edge of the engagement. The toolkit treats it as
ground truth and acts on nothing outside it. See
`examples/scope.example.yaml` for the full shape. The essentials:

- `allow.hosts` / `allow.cidrs` — what is in scope. Wildcards (`*.acme.example`)
  match one label.
- `deny.*` — always wins over allow; carve out anything you must not touch. Here a
  wildcard covers every level below it.
- `ports` — optional; if present, `port_scan` refuses ports outside the list, and
  scans exactly this list when you name no ports.
- `expires` — after this date, every tool refuses until you renew authorization.
- `authorized_by` — who gave the permission. `--check` warns if this or `expires`
  is missing.

A mistake in this file stops the tool: an unknown or misspelled entry, a single
value where a list belongs, or a rule as wide as `*` or `*.com`.

**Names that point to another company.** `help.acme.example` may be an alias (a
CNAME record) for a help desk at another company. `*.acme.example` does not give
permission to test that company, so the tools send nothing to it. `dns_lookup`
still shows where the name points. If you may test it, list that exact host under
`allow.hosts`. This also covers cloud hosting, such as a website that runs on a
platform of another company. The tool sees this only when the name is an alias.
It cannot see it when the name has the other company's address directly.

Protected ranges (loopback, RFC1918 private space, link-local, and the cloud
metadata endpoint) are refused **even if** a broad rule like `0.0.0.0/0` would
otherwise allow them. Opting one back in requires a *specific* allow CIDR that is
a subnet of the protected range — a deliberate carve-out, never an accident.

Keep `scope.yaml` and `logs/` out of version control (the included `.gitignore`
already does this): both can name real targets.

---

## Proof of ownership

The exposure check runs only for a domain that you have proved you control. This is an extra lock. You still need the scope file.

1. Call `prove_ownership` with your domain. It returns a code and sends nothing.
2. Put the code in one of two places:

   | Method | Where | What it covers |
   |---|---|---|
   | `dns` | A TXT record named `_recon-bridge-challenge.acme.example` | The domain and every name below it |
   | `file` | A text file at `https://acme.example/.well-known/recon-bridge.txt` | Only that host |

3. Call `prove_ownership` again. This check is the only request that can reach
   your servers before there is proof. Then you can remove the record or file.

A proof lasts 30 days. After that there is a new code, and you do this again.
Codes and proofs are in `ownership.json`, which git ignores.

What this lock does not do: it stops mistakes, not a person who changes the code
or that file. The DNS check trusts the name server that your computer uses.

The other tools do not ask for proof, because you may use them with written
permission for systems that are not yours.

---

## Exposure check

`check_exposure` shows what a stranger can see of your company from outside. It
only looks. It sends no forms, tries no passwords, tests no keys and scans no
ports.

| It looks for | How |
|---|---|
| Forgotten systems | Host names from public certificate logs with a word such as `old`, `test`, `staging`, `partner`, `vpn` or `admin`, that still answer |
| Leaked secrets | Text that looks like a key or password, in the home page and in up to 5 JavaScript files that it loads |
| Open doors | Login pages, admin pages and API documentation, at a short fixed list of addresses |
| Private files | A short fixed list, such as `/.env` and `/.git/HEAD` |
| Too much information | Software versions in the answer of the home page, and pages with server details |

The full list of addresses is `LOOKS` in
[exposure.py](recon_bridge/exposure.py). It never grows while the tool runs.

**It is slow on purpose.** It sends plain GET requests, spread out at the speed in
`RECON_BRIDGE_RATE_PER_MIN` (30 a minute by default), and at most 40 to one host.
Ten hosts take about ten minutes. One call works for about 40 seconds, and the
next call goes on where it stopped. The work is saved, also when you restart.

**What it keeps.** Never a secret: only its type, its place, and the last four
characters if it has 16 or more. Never the content of a private file.

**What it can get wrong**

- It checks for sites that answer "OK" to every address, and does not count those
  answers.
- "May be a secret" means just that. Look at it yourself.
- It misses login pages that are built by JavaScript, files at other addresses,
  and anything that is not in its list. If it finds nothing, that does not mean
  there is nothing to find.
- `could_not_check` lists every part that did not work. Read it.

### The report

`exposure_report` writes "What an AI attacker sees first" about a finished check:
one HTML file to read and print, and the same text as Markdown. Both go in the
`reports/` folder, which git ignores.

- Three levels: **Fix today**, **Fix soon** and **Good to know**.
  [Fixed rules](docs/sorting.md) decide this, not an AI model.
- Each finding has a reason, a fix, how sure we are, a date and a source.
  [docs/sources.md](docs/sources.md) shows what the sources really say, and where
  they support a check only partly.
- It always has a part called "What we could not check".
- There is no total score, because we only see a small part.
- After a second check (`start_again`) it shows what is new, fixed and still open.
  A problem is only called fixed if we looked at the same place again.

---

## Driving it from Claude

### Claude Code
Register the server as an MCP server (adjust the path and interpreter):

```bash
claude mcp add recon-bridge -- python -m recon_bridge.server
```

Run `claude mcp add` from the project directory (with your venv active) so the
scope file and logs resolve correctly, or set `RECON_BRIDGE_SCOPE` to an absolute
path.

### Claude Desktop
Add an entry to your `claude_desktop_config.json` MCP servers block that launches
`python -m recon_bridge.server`, with `RECON_BRIDGE_SCOPE` pointing at your scope
file. Restart Claude Desktop; the tools appear in the tool list.

Once connected, just ask in natural language — "enumerate subdomains of
acme.example and fingerprint the web host." Claude calls the tools; the backbone
keeps every call inside scope.

---

## Driving it from ChatGPT / OpenAI

You have two independent options:

**1. ChatGPT itself, through a tunnel.** ChatGPT cannot start a program on your
computer, and this server has no web address. OpenAI's
[Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels)
can connect the two. We have not tested this route. Never put this server on a
public address: anyone who can reach it can use your scope.

**2. The API bridge (`bridge_openai.py`).** For scripts, headless runs, or any
OpenAI-compatible endpoint, this runs an agentic loop that offers the tools to
the model and executes whatever it calls — through the same backbone:

```bash
export OPENAI_API_KEY=sk-...
python -m recon_bridge.bridge_openai "Fingerprint https://app.acme.example and list missing security headers"
```

The default model is `gpt-6-luna`. Set `RECON_BRIDGE_OPENAI_MODEL` to use another
one, and `OPENAI_BASE_URL` to use another OpenAI-compatible server.

Both paths use the same tools and the same guard.

---

## The engagement task tree

Recon is rarely one call. `subdomain_enum` finds names you then want to scan;
`port_scan` finds a web port you then want to fingerprint. recon-bridge threads
those phases together through one **engagement task tree**, persisted to
`engagement.json` (configurable via `RECON_BRIDGE_ENGAGEMENT`) so a long
engagement survives a restart.

Every recon tool feeds it automatically. The engagement controls read it:

```text
explain_scope        →  what am I allowed to touch?
engagement_status    →  assets discovered, findings by severity, pending to-do
next_steps           →  the next in-scope actions, derived from what's known
export_report        →  a Markdown recon report of the whole tree
```

`next_steps` is deterministic — it reads the current findings and proposes the
obvious follow-ups (resolve an asset that has no DNS yet, scan one with no port
data, fingerprint a host with a web port open) — and **every suggestion is run
back through the same `Scope`**, so the tree can only ever point at authorized
targets. A typical loop, whether driven by a model or by hand:

```text
subdomain_enum acme.example  →  next_steps  →  port_scan app.acme.example
                             →  next_steps  →  http_fingerprint https://app.acme.example
                             →  export_report
```

Because the state layer needs no LLM, the suggestions are reproducible and the
report is the same whether Claude, ChatGPT, or a shell script drove the session.

`engagement.json` and generated reports can name real targets, so (like
`scope.yaml` and `logs/`) the included `.gitignore` keeps them out of version
control.

---

## Text from a target is untrusted

Page titles, headers, service versions and certificate names are written by the
target, and may try to trick you or a model. They are shortened, shown as plain
text in the report, and both front-ends tell the model never to follow
instructions in them. This lowers the risk. It does not remove it, so read what
a model proposes. The guard does not depend on the model: whatever a page says,
no tool leaves the scope.

---

## The audit trail

Every invocation appends one JSON line to `logs/audit.jsonl` (configurable):
timestamp, operator, tool, target, arguments (secrets redacted), and a result
summary. Refusals are logged too, so the record shows not just what was touched
but what was *attempted and blocked*. On a real engagement this is your evidence
of scope discipline.

```bash
tail -f logs/audit.jsonl | python -m json.tool   # watch it live
```

---

## Adding a tool

1. Write `recon_bridge/tools/your_tool.py` as `fn(ctx, **kwargs) -> dict`, and
   call `ctx.guard(tool=..., target=..., arguments=..., ports=..., resolve=True)`
   at the top so it inherits scope + audit + rate limiting. Connect only to
   `record.addresses.found`, never to the name. To read a web page, call
   `fetch(ctx, tool=..., url=...)` instead; it does all of this for you.
2. Add one `ToolSpec` entry to `REGISTRY` in `recon_bridge/tools/__init__.py`.
3. Add a typed wrapper + `server.add_tool(...)` in `server.py`.

The ChatGPT bridge picks it up automatically from the registry.

---

## Tests

```bash
pip install -e '.[dev]'
pytest -q
ruff check .
```

No test uses the internet. The scope tests use a tripwire (`tests/conftest.py`)
that records every TCP connection and blocks the ones that leave the computer,
so a tool that contacts something it should not is caught. GitHub runs the tests, the linter and a secret scan on
every push.

---

## Roadmap ideas

- TLS/certificate inspection tool, feeding findings into the same tree
- Per-engagement audit log paths keyed off the scope file
- A `prioritize` control that ranks the to-do by likely exposure
- A findings export for a reporting pipeline

---

## Credits

The engagement task tree is inspired by
[PentestGPT](https://github.com/GreyDGL/PentestGPT) (Gelei Deng et al., USENIX
Security 2024) and its **Pentesting Task Tree** — a single structure that
carries engagement state so each phase seeds the next. recon-bridge borrows the
idea but not the implementation: the state layer here is deterministic and
model-agnostic, every suggestion is filtered through the engagement scope, and
the toolkit stays firmly in passive/low-impact reconnaissance. Like PentestGPT,
it is for **authorized and educational use only**.

---

## License

MIT. You are responsible for using it lawfully and only within authorized scope.
