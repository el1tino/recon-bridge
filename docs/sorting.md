# How the report sorts what it finds

Fixed rules decide the order. No AI model has a say in it. The rules are in
[rules.py](../recon_bridge/rules.py), and a test checks that this page shows the
same list.

| # | What we found | Level | How sure we are |
|---|---|---|---|
| 1 | Keys that visitors can read | Fix today | Likely |
| 2 | Text in the website code that looks like a password | Fix today | Not certain |
| 3 | Private files that anyone can open | Fix today | Sure |
| 4 | Admin pages that anyone can reach | Fix soon | Likely |
| 5 | Admin or internal systems that answer to anyone | Fix soon | Not certain |
| 6 | Old systems that still answer | Fix soon | Not certain |
| 7 | Partner systems that answer to anyone | Fix soon | Not certain |
| 8 | Test systems that answer to anyone | Fix soon | Not certain |
| 9 | Pages that show how your server works | Fix soon | Sure |
| 10 | API documentation that anyone can read | Fix soon | Sure |
| 11 | Google keys that visitors can read | Fix soon | Not certain |
| 12 | Login pages | Good to know | Sure |
| 13 | VPN and remote access systems | Good to know | Not certain |
| 14 | Software versions that your website shows | Good to know | Sure |

Within one row, the order is by host name and then by address.

## What the levels mean

- **Fix today**: if it is what it looks like, someone can use it right now,
  without breaking in.
- **Fix soon**: it makes an attack easier, or it is a door that should not be
  open to everyone.
- **Good to know**: often normal. Check it once.

"How urgent" and "how sure" are two different things. A text that looks like a
password is under "Fix today" although we are not certain, because it takes one
minute to look and it is serious if it is true.

There is no total score. A number would hide that we only see a small part.

## Why this order

The order is our own choice. The [three sources](sources.md) name the weak spots,
but they do not say which one attackers try first. We asked two questions:

1. Can a stranger use it at once, or is it only a starting point?
2. Can it be normal? A login page and a VPN are made to be reached.

## New, fixed and still open

A second check is compared with the one before it.

- **Fixed** means: we looked at the same place again, and it was gone. If we could
  not look, the report says "Not checked again", because it may still be there.
- A leaked key counts as the same key when its type, host and last four
  characters are the same, even if the file has a new name.
- A key that is gone from the page may still work. The report says so.
