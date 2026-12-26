# What the sources really say

The planned report, "What an AI attacker sees first", must name a source for
every finding. This page links each planned check to three public documents.
All three were read in full on 26 December 2026.

- **FBI**: [FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf), 13 November 2026
- **CISA**: [Defending Against Malicious Use of Agentic Offensive Frameworks](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks), 30 November 2026, last revised 15 December 2026
- **Microsoft**: [What defenders need to know about ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/), 25 November 2026

**Strong**: a source names this weak spot. **Partly**: a source names something
close to it. **None**: no source mentions it.

| Check | Support | What the sources say |
|---|---|---|
| Forgotten systems: old and partner hosts | Strong | FBI: ARTEX "excels at identifying and exploiting peripheral systems", including "partner and supplier portals" and "legacy services". Microsoft: list what you own, "including ones you didn’t know about". CISA: "Limit internet-facing assets." |
| Forgotten systems: test, staging and VPN hosts | Partly | No source names test or staging systems. FBI lists "stolen VPN configurations", which is about stolen logins, not about a VPN being visible. |
| Names that point to something that no longer exists | **None** | |
| Expired certificates | **None** | |
| Keys and passwords in JavaScript | Strong | FBI: "Hardcoded administrator passwords in SPA JavaScript bundles". Microsoft: "Keep application secrets out of code and replace any that leak." |
| Admin pages | Strong | FBI: restrict "cloud administration, network device management, application publishing interfaces" and "other sensitive services to trusted networks". |
| Ordinary login pages | Partly | FBI lists "sequential enumeration against login/search endpoints" as a sign of an attack. A public login page is not called a weakness. |
| Public API documentation | Strong | Microsoft: agents "harvest API documentation to find internal routes". FBI lists "Missing authentication on Web APIs", which we do not test. |
| Private files on the website | Partly | Microsoft: replace secrets found in "configuration files, including .env files", and agents start with "web path enumeration". No source says that these files were open on a website, and none mentions source control files or backups. |
| Software versions shown publicly | Strong | FBI: avoid showing "framework details to unauthenticated users". Microsoft: scans find services "and often their versions". CISA: "Apply security updates promptly". |
| Missing security headers | **None** | |

## What follows from this

1. **Three checks have no support:** names that point to nothing, expired
   certificates and missing security headers. They can matter for other reasons,
   but this report could not name a source for them. The suggestion is to leave
   them out. `http_fingerprint` still shows missing security headers.
2. **An ordinary login page is not a problem by itself.** It should never be more
   than "Good to know".
3. **One check could be added.** The FBI also warns about "detailed stack traces",
   "SQL errors" and "internal paths". If a page we already read shows one, we can
   report it. We would never cause an error on purpose.

## Limits of these sources

- No source names a specific vulnerability by its CVE number.
- No source says in which order the tools try things, except that Microsoft says
  they start with "port scans and web path enumeration". Our order is our own
  choice, and the report must say so.
- Much of what attackers did cannot be seen from outside, such as weak
  permissions or stolen passwords. The report must say that too.
- The FBI document sums up reports by private companies, which it lists.
