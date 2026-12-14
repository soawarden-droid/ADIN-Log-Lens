# ADIN Log Lens 🔍

**Your web server log, explained in simple words.**

Every website keeps a diary: the access log. One line per visitor — who came,
which page they asked for, and what the server answered. The diary knows
everything, but it reads like noise. Log Lens reads it for you and answers
the questions that actually matter:

- How much traffic came in, and from how many visitors?
- Which pages are popular? Which pages are **missing** (404) — broken links
  to fix?
- When did the server **crash** (5xx), and was there an error-spike hour?
- Is anyone **probing or attacking** the site — SQL injection, XSS, path
  traversal, `.env` hunting, scanner tools, login brute force?
- If your log records response times: which pages are **slow** (average,
  p95, slowest)?

![ADIN Log Lens preview, rendered from the included sample log](screenshot.png)

## Quick start

No installs. Python 3.10+ standard library only. Your log never leaves your
computer — Log Lens only reads, it never changes anything.

```bash
python3 log_lens.py access.log                  # plain-words report
python3 log_lens.py examples/sample-access.log  # try the included sample
python3 log_lens.py access.log --top 20         # longer top lists
python3 log_lens.py access.log --format json    # machine-readable
python3 log_lens.py access.log --html report.html   # shareable web report
cat access.log | python3 log_lens.py -          # from a pipe
```

Works with Apache and Nginx **common** and **combined** log formats,
including IPv6 visitors and an optional trailing response-time field
(seconds), as Nginx `$request_time` produces.

## Use it as an alarm (cron / CI)

```bash
python3 log_lens.py access.log --fail-on-suspicious   # exit 1 if attack-like
python3 log_lens.py access.log --max-5xx-rate 5       # exit 1 if >5% crashed
```

Exit codes: `0` ok · `1` a gate tripped · `2` could not read the input.

## What it flags, in simple words

| Flag | Meaning |
|---|---|
| `sql_injection` | trying to trick the database (`UNION SELECT`, `' OR '1'='1`) |
| `xss_attempt` | injecting page code (`<script>`, `onerror=`) |
| `path_traversal` | walking out of the web folder (`../../etc/passwd`) |
| `sensitive_file` | hunting secrets (`.env`, `.git/`, backups, keys) |
| `admin_probe` | knocking on admin/login doors (`wp-login`, `phpmyadmin`) |
| `command_injection` | shell tricks (`;cat`, `$(...)`, `/bin/sh`) |
| `template_injection` | `{{7*7}}`-style template probing |
| `scanner_tool` | user-agent names sqlmap, nikto, gobuster, WPScan, … |
| `automated_client` | a script, not a browser — often harmless, labelled honestly |
| `not_found_flood` | one address collected ≥20 404s — guessing hidden pages |
| `login_brute_force` | one address posted to a login page ≥10 times |

Patterns run on the URL-decoded path, so `%2e%2e%2f` is caught the same as
`../`. Attack URLs carrying raw spaces are handled too.

**Honest note:** most probing is the background noise of the internet. What
matters is whether anything sensitive answered `200` — the report shows the
status code next to every example so you can judge. Pattern matching can
miss clever attacks and can occasionally flag an innocent URL; treat flags
as "look here", not proof.

## The sample log

`examples/sample-access.log` is a synthetic day (352 requests) with normal
traffic, a checkout crash spike at 13:00, and planted attacks. Log Lens
reports: 6.82% server errors, spike hour 13:00 (24/69 failed), 43
attack-like requests, one login brute-force address and one 404-guessing
address. Run it and compare.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

46 tests: parsing (combined/common/IPv6/broken lines), every detection
rule incl. URL-encoded attacks and innocent-URL false-positive guards,
spike/flood/brute-force aggregation, response-time statistics, HTML
escaping of attacker-controlled text, CLI gates and exit codes.

## Status

Working v1.0.0, tested as above. Not yet: custom log-format strings,
GeoIP, or live tailing — say the word and they can come next.

---

Built by **ADIN** — [adin-company.netlify.app](https://adin-company.netlify.app)
· MIT licence · Also in the [ADIN Shop](https://adin-shop.vercel.app/)
(ready-to-use package + setup help)
