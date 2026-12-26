# recon-bridge

**See what an AI attacker sees first when it looks at your company.**

AI tools now search the internet for easy ways in: an old server that nobody
remembers, a key in a JavaScript file, an admin page that is open to everyone. In
November 2026 the [FBI](https://www.ic3.gov/CSA/2026/261113.pdf),
[CISA](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks)
and
[Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
warned about this. The first step is to know what you show to the world.

recon-bridge looks at your own domain from outside and writes a report in plain
language: what it saw, why it matters, and how to fix it. It works with Claude,
ChatGPT models and other AI models. It only looks. It never attacks.

![The report for a made-up company. Under "Fix today" it lists three keys that visitors can read, why an AI attacker cares, how to fix it, how sure we are, and the source.](docs/report.png)

> **You need written permission.** Use this only for systems that you own, or that
> you may test with written permission from the owner. Testing without permission is
> illegal in many countries. You write the permission down in a scope file, and the
> tools do nothing outside it.

## Try the demo

You need Python 3.11 or newer.

```bash
git clone https://github.com/el1tino/recon-bridge.git && cd recon-bridge
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
python -m recon_bridge.demo
```

The last command opens a made-up company with nine websites on your own computer,
checks it twice, and prints where the two reports are. The demo sends nothing to the
internet: a lock stops every connection that would leave your computer.

## What it checks

| It looks for | How |
|---|---|
| Forgotten systems | Host names from public certificate logs with a word such as `old`, `test`, `staging`, `partner`, `vpn` or `admin`, that still answer |
| Leaked secrets | Text that looks like a key or password, in the home page and in up to 5 JavaScript files that it loads |
| Open doors | Login pages, admin pages and API documentation, at a short fixed list of addresses |
| Private files | A short fixed list, such as `/.env` and `/.git/HEAD` |
| Too much information | Software versions in the answer of the home page, and pages with server details |

The report puts each finding under **Fix today**, **Fix soon** or **Good to know**.
[Fixed rules](docs/sorting.md) decide this, not an AI model. Each finding has a reason,
a fix, how sure we are, a date and a [source](docs/sources.md). A second check shows
what is new, fixed and still open.

## Check your own domain

1. **Write down your permission.** Copy the example and edit it. It refuses
   everything until you change the date.

   ```bash
   cp examples/scope.example.yaml scope.yaml
   python -m recon_bridge.server --check     # shows what is allowed
   ```

2. **Connect your AI.** For Claude Code, run this in the project folder:

   ```bash
   claude mcp add recon-bridge -- "$PWD/.venv/bin/python" -m recon_bridge.server
   ```

   [Other programs](#use-it-with-another-program) work too.

3. **Prove that the domain is yours.** Ask: *"Prove that I own acme.example."* You get a
   code for a DNS record. Add the record and ask again. A proof lasts 30 days.

4. **Check and report.** Ask: *"Check the exposure of acme.example and write the
   report."* The report is in the `reports/` folder, as HTML to read and print and as
   Markdown.

It is slow on purpose: about ten minutes for ten hosts. The work is saved, so you can
stop and go on later.

## Limits

- **It sees only a small part.** If it finds nothing, that does not mean there is
  nothing to find. That is why the report has no total score.
- **It looks from outside.** It cannot see weak passwords, stolen logins or wrong
  permissions.
- **It can be wrong.** "This looks like a secret" means just that. Look at it yourself.
- **It misses things:** login pages that are built by JavaScript, files at other
  addresses, and names that are not in a public certificate log.
- **It does not test keys** or compare versions with lists of known problems.
- The report always has a part called "What we could not check". Read it.

Other tools and commercial services do similar things. This one is small, open and
made to be driven by an AI model inside clear limits.

## How it stays inside your permission

| Lock | What it does |
|---|---|
| Scope file | The tools refuse every host, address and port that you did not list, and stop after the end date |
| Proof of ownership | The exposure check runs only for a domain that you proved is yours |
| Request limits | Plain GET requests, at most 40 to one host, 30 a minute by default |
| Secrets | It never keeps a key or a private file. It shows the type, the place and at most four characters |
| Untrusted text | Text from a website is data, never an instruction |
| Log | Every request and every refusal is written down |

The model cannot switch these off. [The safety design](docs/safety.md) explains each
one, and what it does **not** protect against.

---

## Other tools

The exposure check is built on a set of recon tools. You can also use them one by one
for a test with written permission. They need no proof of ownership, but the scope
file always counts.

| Tool | What it does |
|------|--------------|
| `dns_lookup` | DNS records of a host |
| `subdomain_enum` | Host names from Certificate Transparency logs (crt.sh), only those in scope |
| `port_scan` | Open TCP ports, with `nmap -sV` if it is installed and a built-in scan if not. **Active:** it connects to every port in the list |
| `http_fingerprint` | One web address: status, server, title, security headers, redirects |
| `prove_ownership`, `check_exposure`, `exposure_report` | The exposure check and its report |

Every result says `found`, `nothing_found` or `could_not_check`. The last two are never
mixed up.

These tools read or write only the task tree on your computer:

| Tool | What it does |
|------|--------------|
| `explain_scope` | What am I allowed to touch? |
| `engagement_status` | What do we know so far, and what is left to do? |
| `next_steps` | The next useful steps, only inside the scope |
| `record_finding` | Add your own note |
| `export_report` | The whole tree as Markdown, in `recon-report.md` or `reports/recon-report-<name>.md` |

### The task tree

One result leads to the next: `subdomain_enum` finds a name, `port_scan` finds a web
port, `http_fingerprint` looks at it. recon-bridge keeps all of this in one file,
`engagement.json`, so a long job survives a restart. `next_steps` follows fixed rules and
needs no AI model, so you get the same steps with Claude, with ChatGPT or by hand.

## Use it with another program

**Claude Desktop.** Add an entry to the MCP servers in `claude_desktop_config.json` that
starts `python -m recon_bridge.server`, with the full path of the Python in `.venv`. Set
`RECON_BRIDGE_SCOPE` to the full path of your scope file. Then restart Claude Desktop.

**OpenAI models, from the command line.** This also works with other servers that speak
the OpenAI API:

```bash
pip install -e '.[openai]'
export OPENAI_API_KEY=sk-...
python -m recon_bridge.bridge_openai "Fingerprint https://app.acme.example"
```

`RECON_BRIDGE_OPENAI_MODEL` sets the model (default `gpt-6-luna`), and `OPENAI_BASE_URL` sets
the server.

**The ChatGPT app.** ChatGPT cannot start a program on your computer. OpenAI's
[Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) can
connect the two. We have not tested this. Never put this server on a public address:
anyone who can reach it can use your scope.

All settings are in [.env.example](.env.example). Copy it to `.env` to change one.

## Work on the code

Every tool is a plain function in one list, `REGISTRY` in
[recon_bridge/tools/\_\_init\_\_.py](recon_bridge/tools/__init__.py). The MCP server and the
OpenAI bridge both use it. To add a tool:

1. Write `recon_bridge/tools/your_tool.py` as `fn(ctx, **kwargs) -> dict`. Start with
   `ctx.guard(tool=..., target=..., arguments=..., ports=..., resolve=True)`, use
   `record.target` as the name, and connect only to `record.addresses.found`. To read a
   web page, call `fetch(ctx, tool=..., url=...)`, which does all of this.
2. Add a `ToolSpec` to `REGISTRY`.
3. Add a typed function to `server.py`. A test fails if the two differ.

```bash
pip install -e '.[dev]'
pytest -q
ruff check .
```

No test uses the internet: [practice_town.py](recon_bridge/practice_town.py) starts the
name server and the websites on your own computer. GitHub runs the tests, the linter and
a secret scan on every push.

## Credits

The task tree is inspired by [PentestGPT](https://github.com/GreyDGL/PentestGPT) (Gelei
Deng et al., USENIX Security 2024) and its Pentesting Task Tree. The code is our own, and
it needs no AI model. The shapes of known keys come from
[gitleaks](https://github.com/gitleaks/gitleaks) (MIT License).

## License

[MIT](LICENSE). You are responsible for using it lawfully and only with permission.
