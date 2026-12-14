#!/usr/bin/env python3
"""ADIN Log Lens — read a web server log, understand it in simple words.

Point it at an Apache or Nginx access log (common or combined format) and it
answers, in plain language:

  * How much traffic came in, and from how many visitors?
  * Which pages are popular? Which pages are missing (404)?
  * Are there error spikes — hours when the server was failing?
  * Is anyone probing or attacking the site (SQL injection, XSS, path
    traversal, .env hunting, scanner tools, login brute force)?

Everything runs locally with the Python standard library only. Your log file
never leaves your computer. Log Lens only reads — it never changes anything.

Usage:
    python3 log_lens.py access.log
    python3 log_lens.py access.log --top 20
    python3 log_lens.py access.log --format json
    python3 log_lens.py access.log --html report.html
    cat access.log | python3 log_lens.py -
    python3 log_lens.py access.log --fail-on-suspicious   # CI / cron gate
    python3 log_lens.py access.log --max-5xx-rate 5       # CI / cron gate

Exit codes: 0 = ok, 1 = a --fail gate tripped, 2 = could not read input.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, urlsplit

VERSION = "1.0.0"

# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------
# Combined log format:
#   203.0.113.7 - frank [10/Oct/2026:13:55:36 +0000] "GET /index.html HTTP/1.1"
#   200 2326 "https://example.com/" "Mozilla/5.0 ..."
# Common format stops after the byte count. Some servers append a response
# time (seconds) as one extra field at the end; we accept it when present.
LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}|-) (?P<size>\d+|-)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
    r'(?: (?P<rtime>\d+(?:\.\d+)?))?\s*$'
)

TIME_FORMATS = ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S")


@dataclass
class Entry:
    ip: str
    user: str
    when: datetime | None
    method: str
    path: str          # path without query string
    query: str
    protocol: str
    status: int | None
    size: int
    referer: str
    agent: str
    response_time: float | None
    raw: str
    flags: list[str] = field(default_factory=list)


def parse_time(text: str) -> datetime | None:
    for fmt in TIME_FORMATS:
        try:
            return datetime.strptime(text.strip(), fmt)
        except ValueError:
            continue
    return None


def split_request(request: str) -> tuple[str, str, str, str]:
    """'GET /a?b=1 HTTP/1.1' -> ('GET', '/a', 'b=1', 'HTTP/1.1').

    Broken requests (scanners often send garbage) degrade gracefully:
    whatever we cannot split becomes the path, method 'UNKNOWN'.
    """
    parts = request.split(" ")
    if len(parts) >= 3 and parts[0].isalpha() and parts[0].isupper():
        # Attack URLs sometimes carry raw spaces ("1 UNION SELECT ..."):
        # everything between the method and the HTTP/x.y tail is the target.
        if parts[-1].startswith("HTTP/"):
            method, target, protocol = parts[0], " ".join(parts[1:-1]), parts[-1]
        else:
            method, target, protocol = parts[0], parts[1], parts[2]
    elif len(parts) == 2 and parts[0].isalpha() and parts[0].isupper():
        method, target, protocol = parts[0], parts[1], ""
    elif request in ("", "-"):
        return "UNKNOWN", "-", "", ""
    else:
        return "UNKNOWN", request, "", ""
    try:
        split = urlsplit(target)
        path = split.path or "/"
        query = split.query
    except ValueError:
        path, query = target, ""
    return method, path, query, protocol


def parse_line(line: str) -> Entry | None:
    match = LOG_RE.match(line.rstrip("\n"))
    if not match:
        return None
    g = match.groupdict()
    method, path, query, protocol = split_request(g["request"])
    return Entry(
        ip=g["ip"],
        user=g["user"],
        when=parse_time(g["time"]),
        method=method,
        path=path,
        query=query,
        protocol=protocol,
        status=None if g["status"] == "-" else int(g["status"]),
        size=0 if g["size"] == "-" else int(g["size"]),
        referer=g.get("referer") or "-",
        agent=g.get("agent") or "-",
        response_time=float(g["rtime"]) if g.get("rtime") else None,
        raw=line.rstrip("\n"),
    )


def parse_lines(lines) -> tuple[list[Entry], int]:
    """Return (entries, skipped_count). Blank lines are ignored, not skipped."""
    entries: list[Entry] = []
    skipped = 0
    for line in lines:
        if not line.strip():
            continue
        entry = parse_line(line)
        if entry is None:
            skipped += 1
        else:
            entries.append(entry)
    return entries, skipped


# --------------------------------------------------------------------------
# Suspicious-pattern detection
# --------------------------------------------------------------------------
# Each rule: (flag name, plain-words meaning, compiled pattern).
# Patterns run against the URL-decoded path+query, lower-cased, so that
# %2e%2e%2f and ../ are caught the same way.
RULES: list[tuple[str, str, re.Pattern]] = [
    ("sql_injection", "looks like SQL injection (trying to trick the database)",
     re.compile(r"union\s+(all\s+)?select|'\s*or\s+'?\d+'?\s*=\s*'?\d+|"
                r"\bor\s+1\s*=\s*1\b|information_schema|\bsleep\s*\(|"
                r"\bbenchmark\s*\(|;\s*drop\s+table|'\s*--")),
    ("xss_attempt", "looks like cross-site scripting (injecting page code)",
     re.compile(r"<\s*script|onerror\s*=|onload\s*=|javascript\s*:|"
                r"<\s*img[^>]+on\w+\s*=|document\.cookie")),
    ("path_traversal", "tries to walk out of the web folder (../)",
     re.compile(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self|"
                r"c:\\windows|boot\.ini")),
    ("sensitive_file", "hunts for secret files (.env, .git, backups, keys)",
     re.compile(r"(^|/)\.env(\.|$|/)|(^|/)\.git(/|$)|wp-config|"
                r"(^|/)\.aws(/|$)|id_rsa|\.sql(\.|$)|phpinfo|"
                r"\.(bak|backup|old|swp)($|\?)|/\.svn(/|$)")),
    ("admin_probe", "probes admin / login doors of common software",
     re.compile(r"/wp-admin|/wp-login|/xmlrpc\.php|/phpmyadmin|"
                r"/administrator|/adminer|/manager/html")),
    ("command_injection", "looks like shell command injection",
     re.compile(r";\s*(cat|wget|curl|bash|sh|nc|id|whoami)\b|"
                r"\|\s*(cat|wget|curl|bash|sh)\b|\$\([^)]*\)|"
                r"/bin/(sh|bash)|\bwget\s+https?://|\bcurl\s+https?://")),
    ("template_injection", "looks like template injection ({{7*7}} style)",
     re.compile(r"\{\{\s*\d+\s*[*+]\s*\d+\s*\}\}|\$\{\s*\d+\s*[*+]\s*\d+\s*\}")),
]

SCANNER_AGENTS = (
    "sqlmap", "nikto", "nmap", "masscan", "zgrab", "hydra", "dirbuster",
    "gobuster", "wpscan", "nuclei", "nessus", "openvas", "acunetix",
    "netsparker", "python-requests", "go-http-client", "libwww-perl",
)
# Note: python-requests / go-http-client are honest tools too — flagged as
# "automated client", not "attack". Wording in the report keeps that honest.
HARD_SCANNERS = SCANNER_AGENTS[:13]

LOGIN_HINTS = ("login", "signin", "sign-in", "wp-login", "auth")

# Aggregate thresholds (per single IP, whole log).
NOT_FOUND_FLOOD = 20      # >= this many 404s from one IP = directory guessing
LOGIN_BRUTE_FORCE = 10    # >= this many POSTs to a login page from one IP


def flag_entry(entry: Entry) -> list[str]:
    """Attach suspicious-pattern flags to one entry. Returns the flags."""
    target = unquote(entry.path + ("?" + entry.query if entry.query else ""))
    lowered = target.lower()
    flags = [name for name, _meaning, pattern in RULES if pattern.search(lowered)]
    agent = entry.agent.lower()
    if any(tool in agent for tool in HARD_SCANNERS):
        flags.append("scanner_tool")
    elif any(tool in agent for tool in SCANNER_AGENTS):
        flags.append("automated_client")
    entry.flags = flags
    return flags


FLAG_MEANINGS = {name: meaning for name, meaning, _ in RULES}
FLAG_MEANINGS.update({
    "scanner_tool": "user-agent names a known attack/scanning tool",
    "automated_client": "automated client (script, not a browser) — often harmless",
    "not_found_flood": "one address collected many 404s — guessing hidden pages",
    "login_brute_force": "one address posted to a login page again and again",
})

# Flags that mean "someone is probably attacking", vs merely automated.
ATTACK_FLAGS = {
    "sql_injection", "xss_attempt", "path_traversal", "sensitive_file",
    "command_injection", "template_injection", "scanner_tool", "admin_probe",
    "not_found_flood", "login_brute_force",
}


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------
def _top(counter: Counter, limit: int) -> list[dict]:
    return [{"name": name, "count": count}
            for name, count in counter.most_common(limit)]


def _pct(part: int, whole: int) -> float:
    return round(100.0 * part / whole, 2) if whole else 0.0


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = int(rank)
    high = min(low + 1, len(sorted_values) - 1)
    frac = rank - low
    return sorted_values[low] * (1 - frac) + sorted_values[high] * frac


def analyze(entries: list[Entry], skipped: int = 0, top: int = 10) -> dict:
    """Turn parsed entries into one plain report dictionary."""
    for entry in entries:
        flag_entry(entry)

    total = len(entries)
    ips = Counter(e.ip for e in entries)
    methods = Counter(e.method for e in entries)
    statuses = Counter(e.status for e in entries if e.status is not None)
    classes = Counter(f"{e.status // 100}xx" for e in entries if e.status)
    paths = Counter(e.path for e in entries)
    not_found_paths = Counter(e.path for e in entries if e.status == 404)
    error_paths = Counter(e.path for e in entries
                           if e.status and e.status >= 500)
    referers = Counter(e.referer for e in entries if e.referer not in ("-", ""))
    agents = Counter(e.agent for e in entries if e.agent not in ("-", ""))
    total_bytes = sum(e.size for e in entries)

    times = sorted(e.when for e in entries if e.when is not None)
    per_hour: Counter = Counter()
    errors_per_hour: Counter = Counter()
    for e in entries:
        if e.when is None:
            continue
        hour = e.when.strftime("%Y-%m-%d %H:00")
        per_hour[hour] += 1
        if e.status and e.status >= 500:
            errors_per_hour[hour] += 1
    hours = []
    for hour in sorted(per_hour):
        req = per_hour[hour]
        err = errors_per_hour.get(hour, 0)
        hours.append({
            "hour": hour, "requests": req, "server_errors": err,
            "error_rate_pct": _pct(err, req),
            # A spike: enough errors to matter AND a big share of that hour.
            "spike": err >= 5 and _pct(err, req) >= 25.0,
        })
    busiest = max(hours, key=lambda h: h["requests"], default=None)

    # Per-IP aggregate behaviour.
    not_found_by_ip = Counter(e.ip for e in entries if e.status == 404)
    login_posts_by_ip = Counter(
        e.ip for e in entries
        if e.method == "POST" and any(h in e.path.lower() for h in LOGIN_HINTS)
    )
    aggregate_flags = []
    for ip, count in not_found_by_ip.most_common():
        if count >= NOT_FOUND_FLOOD:
            aggregate_flags.append({
                "flag": "not_found_flood", "ip": ip, "count": count,
                "meaning": FLAG_MEANINGS["not_found_flood"]})
    for ip, count in login_posts_by_ip.most_common():
        if count >= LOGIN_BRUTE_FORCE:
            aggregate_flags.append({
                "flag": "login_brute_force", "ip": ip, "count": count,
                "meaning": FLAG_MEANINGS["login_brute_force"]})

    flag_counts = Counter(f for e in entries for f in e.flags)
    flagged = [e for e in entries if e.flags]
    attack_entries = [e for e in entries
                      if any(f in ATTACK_FLAGS for f in e.flags)]
    attack_ips = Counter(e.ip for e in attack_entries)

    # Response times, only when the log carries them.
    rtimes = sorted(e.response_time for e in entries
                    if e.response_time is not None)
    slowest_paths = []
    if rtimes:
        by_path: dict[str, list[float]] = defaultdict(list)
        for e in entries:
            if e.response_time is not None:
                by_path[e.path].append(e.response_time)
        ranked = sorted(
            ({"name": p, "count": len(v),
              "avg_seconds": round(sum(v) / len(v), 3),
              "max_seconds": round(max(v), 3)}
             for p, v in by_path.items() if len(v) >= 3),
            key=lambda d: d["avg_seconds"], reverse=True)
        slowest_paths = ranked[:top]

    five_xx = sum(c for code, c in statuses.items() if code >= 500)
    four_xx = sum(c for code, c in statuses.items() if 400 <= code < 500)
    report = {
        "tool": "ADIN Log Lens",
        "version": VERSION,
        "total_requests": total,
        "skipped_lines": skipped,
        "unique_ips": len(ips),
        "time_range": {
            "first": times[0].isoformat() if times else None,
            "last": times[-1].isoformat() if times else None,
        },
        "methods": _top(methods, top),
        "status_classes": {k: classes.get(k, 0)
                           for k in ("1xx", "2xx", "3xx", "4xx", "5xx")},
        "status_codes": [{"code": code, "count": count}
                         for code, count in sorted(statuses.items())],
        "client_error_rate_pct": _pct(four_xx, total),
        "server_error_rate_pct": _pct(five_xx, total),
        "bytes_sent": total_bytes,
        "avg_response_bytes": round(total_bytes / total) if total else 0,
        "top_ips": _top(ips, top),
        "top_paths": _top(paths, top),
        "top_404_paths": _top(not_found_paths, top),
        "top_5xx_paths": _top(error_paths, top),
        "top_referers": _top(referers, top),
        "top_user_agents": _top(agents, top),
        "requests_per_hour": hours,
        "busiest_hour": busiest,
        "error_spike_hours": [h for h in hours if h["spike"]],
        "response_time": {
            "measured": len(rtimes),
            "avg_seconds": round(sum(rtimes) / len(rtimes), 3) if rtimes else None,
            "p95_seconds": round(_percentile(rtimes, 95), 3) if rtimes else None,
            "max_seconds": round(rtimes[-1], 3) if rtimes else None,
            "slowest_paths": slowest_paths,
        },
        "suspicious": {
            "flagged_requests": len(flagged),
            "attack_like_requests": len(attack_entries),
            "by_flag": [{"flag": name, "count": count,
                         "meaning": FLAG_MEANINGS.get(name, "")}
                        for name, count in flag_counts.most_common()],
            "top_attack_ips": _top(attack_ips, top),
            "aggregate": aggregate_flags,
            "examples": [
                {"ip": e.ip, "method": e.method, "path": e.path,
                 "query": e.query, "status": e.status, "flags": e.flags}
                for e in attack_entries[:top]
            ],
        },
    }
    report["verdict"] = verdict(report)
    return report


def verdict(report: dict) -> str:
    """One honest plain-words summary. Never claims more than the data shows."""
    total = report["total_requests"]
    if total == 0:
        return "No readable log lines. Check the file is an Apache/Nginx access log."
    parts = []
    five = report["server_error_rate_pct"]
    if five >= 10:
        parts.append(f"Server errors are HIGH: {five}% of requests failed (5xx). "
                     "Something on the server is broken.")
    elif five >= 2:
        parts.append(f"Server errors need a look: {five}% of requests failed (5xx).")
    elif five > 0:
        parts.append(f"Server errors are low ({five}% 5xx).")
    else:
        parts.append("No server errors (5xx) in this log.")
    spikes = report["error_spike_hours"]
    if spikes:
        when = ", ".join(h["hour"] for h in spikes[:3])
        parts.append(f"Error spike hour(s): {when}.")
    attacks = report["suspicious"]["attack_like_requests"]
    aggregate = report["suspicious"]["aggregate"]
    if attacks or aggregate:
        parts.append(
            f"{attacks} attack-like request(s) spotted"
            + (f", plus {len(aggregate)} abusive address pattern(s)" if aggregate else "")
            + ". Most probing is background noise of the internet — what matters "
              "is that nothing sensitive answered 200.")
    else:
        parts.append("No attack-like requests spotted in this log.")
    four = report["client_error_rate_pct"]
    if four >= 20:
        parts.append(f"Many missing pages: {four}% of requests were 4xx — "
                     "check the top 404 list for broken links.")
    return " ".join(parts)


def human_bytes(n: int) -> str:
    value = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{value:.1f} TB"


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------
def _section(title: str, rows: list[dict], empty: str = "  (none)") -> list[str]:
    lines = [title]
    if not rows:
        lines.append(empty)
    for row in rows:
        lines.append(f"  {row['count']:>7}  {row['name']}")
    return lines


def text_report(report: dict, source: str) -> str:
    r = report
    out = [
        f"ADIN Log Lens — {source}",
        "=" * 60,
        f"Requests read : {r['total_requests']}"
        + (f"  (skipped {r['skipped_lines']} unreadable lines)"
           if r["skipped_lines"] else ""),
        f"Unique visitors (IPs): {r['unique_ips']}",
    ]
    if r["time_range"]["first"]:
        out.append(f"Time covered  : {r['time_range']['first']}  →  "
                   f"{r['time_range']['last']}")
    out += [
        f"Data sent     : {human_bytes(r['bytes_sent'])} "
        f"(average answer {human_bytes(r['avg_response_bytes'])})",
        "",
        "VERDICT (simple words)",
        "  " + r["verdict"],
        "",
        "ANSWERS BY KIND",
    ]
    labels = {"1xx": "info", "2xx": "ok", "3xx": "redirect",
              "4xx": "visitor error (missing/forbidden)",
              "5xx": "SERVER error"}
    for klass in ("1xx", "2xx", "3xx", "4xx", "5xx"):
        count = r["status_classes"][klass]
        out.append(f"  {klass} {labels[klass]:<34} {count:>7}  "
                   f"({_pct(count, r['total_requests'])}%)")
    out.append("  Codes: " + (", ".join(
        f"{c['code']}×{c['count']}" for c in r["status_codes"]) or "none"))
    out.append("")
    out += _section("TOP PAGES", r["top_paths"])
    out.append("")
    out += _section("TOP VISITORS (IPs)", r["top_ips"])
    out.append("")
    out += _section("MOST-MISSING PAGES (404) — fix links or add redirects",
                    r["top_404_paths"])
    if r["top_5xx_paths"]:
        out.append("")
        out += _section("PAGES THAT CRASHED (5xx)", r["top_5xx_paths"])
    if r["busiest_hour"]:
        b = r["busiest_hour"]
        out += ["", f"Busiest hour: {b['hour']} with {b['requests']} requests."]
    if r["error_spike_hours"]:
        out.append("Error spike hours (≥5 server errors and ≥25% of the hour):")
        for h in r["error_spike_hours"]:
            out.append(f"  {h['hour']}  {h['server_errors']}/{h['requests']} "
                       f"failed ({h['error_rate_pct']}%)")
    rt = r["response_time"]
    if rt["measured"]:
        out += ["", f"Response time ({rt['measured']} measured): "
                    f"average {rt['avg_seconds']}s, p95 {rt['p95_seconds']}s, "
                    f"slowest {rt['max_seconds']}s."]
        for row in rt["slowest_paths"][:5]:
            out.append(f"  avg {row['avg_seconds']}s  {row['name']} "
                       f"({row['count']} hits)")
    sus = r["suspicious"]
    out += ["", "SUSPICIOUS TRAFFIC",
            f"  Flagged requests: {sus['flagged_requests']} "
            f"(attack-like: {sus['attack_like_requests']})"]
    for row in sus["by_flag"]:
        out.append(f"  {row['count']:>7}  {row['flag']} — {row['meaning']}")
    for agg in sus["aggregate"]:
        out.append(f"  ! {agg['ip']}: {agg['count']}× {agg['flag']} — "
                   f"{agg['meaning']}")
    if sus["examples"]:
        out.append("  Examples (first attack-like requests):")
        for ex in sus["examples"]:
            target = ex["path"] + ("?" + ex["query"] if ex["query"] else "")
            out.append(f"    {ex['ip']} {ex['method']} {target} "
                       f"→ {ex['status']} [{', '.join(ex['flags'])}]")
    out += ["", "Built by ADIN — adin-company.netlify.app"]
    return "\n".join(out)


def html_report(report: dict, source: str) -> str:
    """One self-contained HTML page. All log data is escaped — a log line is
    attacker-controlled text and must never become live markup."""
    r = report
    e = html.escape

    def table(title: str, rows: list[dict]) -> str:
        body = "".join(
            f"<tr><td class='n'>{row['count']}</td><td>{e(str(row['name']))}</td></tr>"
            for row in rows) or "<tr><td colspan='2'>(none)</td></tr>"
        return f"<section><h2>{e(title)}</h2><table>{body}</table></section>"

    max_hour = max((h["requests"] for h in r["requests_per_hour"]), default=0)
    bars = "".join(
        f"<div class='bar{' spike' if h['spike'] else ''}' "
        f"title='{e(h['hour'])}: {h['requests']} requests, "
        f"{h['server_errors']} server errors' "
        f"style='height:{max(4, round(100 * h['requests'] / max_hour)) if max_hour else 4}%'></div>"
        for h in r["requests_per_hour"])
    flags = "".join(
        f"<tr><td class='n'>{row['count']}</td><td><code>{e(row['flag'])}</code></td>"
        f"<td>{e(row['meaning'])}</td></tr>"
        for row in r["suspicious"]["by_flag"]) or \
        "<tr><td colspan='3'>(none)</td></tr>"
    examples = "".join(
        f"<tr><td>{e(ex['ip'])}</td><td>{e(ex['method'])}</td>"
        f"<td><code>{e(ex['path'] + ('?' + ex['query'] if ex['query'] else ''))}</code></td>"
        f"<td class='n'>{e(str(ex['status']))}</td>"
        f"<td>{e(', '.join(ex['flags']))}</td></tr>"
        for ex in r["suspicious"]["examples"]) or \
        "<tr><td colspan='5'>(none)</td></tr>"
    classes = "".join(
        f"<div class='stat'><b>{r['status_classes'][k]}</b><span>{k}</span></div>"
        for k in ("2xx", "3xx", "4xx", "5xx"))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ADIN Log Lens — {e(source)}</title>
<style>
body{{font-family:system-ui,sans-serif;background:#101418;color:#e8edf2;
margin:0;padding:24px;line-height:1.5}}
main{{max-width:960px;margin:auto}} h1{{font-size:28px;margin:0 0 4px}}
.sub{{color:#9fb0c0}} .verdict{{background:#18222c;border-left:4px solid #4da3ff;
padding:14px 16px;border-radius:8px;margin:18px 0}}
.stats{{display:flex;gap:12px;flex-wrap:wrap;margin:14px 0}}
.stat{{background:#18222c;border-radius:10px;padding:12px 18px;text-align:center}}
.stat b{{display:block;font-size:24px}} .stat span{{color:#9fb0c0}}
section{{margin:26px 0}} table{{width:100%;border-collapse:collapse}}
td{{padding:6px 10px;border-bottom:1px solid #26313d;word-break:break-all}}
td.n{{text-align:right;width:70px;color:#9fb0c0}}
.chart{{display:flex;align-items:flex-end;gap:2px;height:120px;
background:#18222c;border-radius:10px;padding:10px}}
.bar{{flex:1;background:#4da3ff;border-radius:2px 2px 0 0;min-width:3px}}
.bar.spike{{background:#ff5c5c}} code{{color:#ffd479}}
footer{{color:#9fb0c0;margin-top:36px}}
</style></head><body><main>
<h1>ADIN Log Lens</h1>
<p class="sub">{e(source)} · {r['total_requests']} requests ·
{r['unique_ips']} unique IPs · {e(human_bytes(r['bytes_sent']))} sent</p>
<div class="verdict"><strong>Verdict:</strong> {e(r['verdict'])}</div>
<div class="stats">{classes}</div>
<section><h2>Requests per hour (red = error spike)</h2>
<div class="chart">{bars or '<p>(no timestamps)</p>'}</div></section>
{table('Top pages', r['top_paths'])}
{table('Top visitors (IPs)', r['top_ips'])}
{table('Most-missing pages (404)', r['top_404_paths'])}
<section><h2>Suspicious traffic</h2><table>{flags}</table></section>
<section><h2>Attack-like examples</h2><table>{examples}</table></section>
<footer>Built by ADIN — adin-company.netlify.app · Log Lens reads locally;
your log never leaves your computer.</footer>
</main></body></html>"""


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="log_lens.py",
        description="ADIN Log Lens — understand an Apache/Nginx access log "
                    "in simple words: traffic, errors, attack probes.")
    parser.add_argument("logfile", help="access log to read, or - for stdin")
    parser.add_argument("--top", type=int, default=10,
                        help="how many rows in each top list (default 10)")
    parser.add_argument("--format", choices=("text", "json"), default="text",
                        help="report format (default text)")
    parser.add_argument("--html", metavar="FILE",
                        help="also write a self-contained HTML report to FILE")
    parser.add_argument("--fail-on-suspicious", action="store_true",
                        help="exit 1 if any attack-like request is found "
                             "(for cron/CI alerts)")
    parser.add_argument("--max-5xx-rate", type=float, metavar="PCT",
                        help="exit 1 if server-error rate is above PCT percent")
    parser.add_argument("--version", action="version",
                        version=f"ADIN Log Lens {VERSION}")
    args = parser.parse_args(argv)
    if args.top < 1:
        parser.error("--top must be at least 1")

    try:
        if args.logfile == "-":
            lines = sys.stdin.read().splitlines()
            source = "stdin"
        else:
            lines = Path(args.logfile).read_text(
                encoding="utf-8", errors="replace").splitlines()
            source = args.logfile
    except OSError as exc:
        print(f"Log Lens: cannot read {args.logfile}: {exc.strerror or exc}",
              file=sys.stderr)
        return 2

    entries, skipped = parse_lines(lines)
    report = analyze(entries, skipped=skipped, top=args.top)

    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(text_report(report, source))

    if args.html:
        try:
            Path(args.html).write_text(html_report(report, source),
                                       encoding="utf-8")
        except OSError as exc:
            print(f"Log Lens: cannot write {args.html}: {exc.strerror or exc}",
                  file=sys.stderr)
            return 2
        print(f"HTML report written to {args.html}", file=sys.stderr)

    if args.fail_on_suspicious and (
            report["suspicious"]["attack_like_requests"] > 0
            or report["suspicious"]["aggregate"]):
        print("GATE FAILED: attack-like traffic found.", file=sys.stderr)
        return 1
    if (args.max_5xx_rate is not None
            and report["server_error_rate_pct"] > args.max_5xx_rate):
        print(f"GATE FAILED: server-error rate "
              f"{report['server_error_rate_pct']}% > {args.max_5xx_rate}%.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
