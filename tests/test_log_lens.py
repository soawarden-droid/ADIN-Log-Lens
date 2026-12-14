"""Tests for ADIN Log Lens. Run: python3 -m unittest discover -s tests -v"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import log_lens as ll  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def line(ip="203.0.113.7", time="13/Dec/2026:10:00:00 +0000",
         request="GET / HTTP/1.1", status=200, size=1000,
         referer="-", agent="Mozilla/5.0", rtime=None):
    text = (f'{ip} - - [{time}] "{request}" {status} {size} '
            f'"{referer}" "{agent}"')
    if rtime is not None:
        text += f" {rtime}"
    return text


def report_of(lines, **kwargs):
    entries, skipped = ll.parse_lines(lines)
    return ll.analyze(entries, skipped=skipped, **kwargs)


class TestParsing(unittest.TestCase):
    def test_combined_line(self):
        e = ll.parse_line(line(request="GET /products?id=3 HTTP/1.1",
                               status=200, size=2326, agent="Firefox"))
        self.assertEqual(e.ip, "203.0.113.7")
        self.assertEqual(e.method, "GET")
        self.assertEqual(e.path, "/products")
        self.assertEqual(e.query, "id=3")
        self.assertEqual(e.status, 200)
        self.assertEqual(e.size, 2326)
        self.assertEqual(e.agent, "Firefox")
        self.assertEqual(e.when.hour, 10)

    def test_common_format_no_agent(self):
        e = ll.parse_line('203.0.113.7 - frank [10/Oct/2026:13:55:36 +0000] '
                          '"GET /index.html HTTP/1.0" 200 2326')
        self.assertIsNotNone(e)
        self.assertEqual(e.user, "frank")
        self.assertEqual(e.agent, "-")

    def test_ipv6_address(self):
        e = ll.parse_line(line(ip="2001:db8::1"))
        self.assertEqual(e.ip, "2001:db8::1")

    def test_dash_status_and_size(self):
        e = ll.parse_line(line(status="-", size="-"))
        self.assertIsNone(e.status)
        self.assertEqual(e.size, 0)

    def test_response_time_field(self):
        e = ll.parse_line(line(rtime="0.042"))
        self.assertAlmostEqual(e.response_time, 0.042)

    def test_no_response_time(self):
        self.assertIsNone(ll.parse_line(line()).response_time)

    def test_garbage_line_skipped(self):
        entries, skipped = ll.parse_lines(["not a log line", line(), ""])
        self.assertEqual(len(entries), 1)
        self.assertEqual(skipped, 1)  # blank line ignored, not skipped

    def test_broken_request_degrades(self):
        e = ll.parse_line(line(request="-", status=400))
        self.assertEqual(e.method, "UNKNOWN")

    def test_absolute_url_target(self):
        e = ll.parse_line(line(request="GET http://example.com/a?b=1 HTTP/1.1"))
        self.assertEqual(e.path, "/a")
        self.assertEqual(e.query, "b=1")


class TestDetection(unittest.TestCase):
    def flags_for(self, request, agent="Mozilla/5.0"):
        e = ll.parse_line(line(request=request, agent=agent))
        return ll.flag_entry(e)

    def test_sql_injection_plain(self):
        self.assertIn("sql_injection", self.flags_for(
            "GET /p?id=1 UNION SELECT password FROM users HTTP/1.1"))

    def test_sql_injection_url_encoded(self):
        self.assertIn("sql_injection", self.flags_for(
            "GET /p?id=1%20UNION%20SELECT%20x HTTP/1.1"))

    def test_sql_or_1_equals_1(self):
        self.assertIn("sql_injection",
                      self.flags_for("GET /p?id=' OR '1'='1 HTTP/1.1"))

    def test_xss(self):
        self.assertIn("xss_attempt", self.flags_for(
            "GET /s?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1"))

    def test_path_traversal(self):
        self.assertIn("path_traversal",
                      self.flags_for("GET /static/../../etc/passwd HTTP/1.1"))

    def test_encoded_traversal(self):
        self.assertIn("path_traversal",
                      self.flags_for("GET /static/%2e%2e%2fsecret HTTP/1.1"))

    def test_env_hunting(self):
        self.assertIn("sensitive_file", self.flags_for("GET /.env HTTP/1.1"))
        self.assertIn("sensitive_file",
                      self.flags_for("GET /.git/config HTTP/1.1"))

    def test_admin_probe(self):
        self.assertIn("admin_probe", self.flags_for("GET /wp-login.php HTTP/1.1"))

    def test_command_injection(self):
        self.assertIn("command_injection",
                      self.flags_for("GET /ping?host=x;cat+/etc/passwd HTTP/1.1"))

    def test_template_injection(self):
        self.assertIn("template_injection",
                      self.flags_for("GET /p?name={{7*7}} HTTP/1.1"))

    def test_scanner_agent(self):
        self.assertIn("scanner_tool",
                      self.flags_for("GET / HTTP/1.1", agent="sqlmap/1.8"))

    def test_automated_client_is_not_attack(self):
        flags = self.flags_for("GET / HTTP/1.1", agent="python-requests/2.32")
        self.assertIn("automated_client", flags)
        self.assertNotIn("scanner_tool", flags)

    def test_normal_request_clean(self):
        self.assertEqual(self.flags_for(
            "GET /products/shoes?color=red&size=42 HTTP/1.1"), [])

    def test_normal_words_not_flagged(self):
        # "selection", "environment", "admin" in a blog slug must stay clean.
        self.assertEqual(self.flags_for(
            "GET /blog/union-selection-and-environment HTTP/1.1"), [])


class TestAnalysis(unittest.TestCase):
    def test_counts_and_classes(self):
        r = report_of([line(status=200), line(status=301),
                       line(status=404), line(status=500)])
        self.assertEqual(r["total_requests"], 4)
        self.assertEqual(r["status_classes"]["2xx"], 1)
        self.assertEqual(r["status_classes"]["5xx"], 1)
        self.assertEqual(r["server_error_rate_pct"], 25.0)

    def test_unique_ips_and_top(self):
        r = report_of([line(ip="203.0.113.1"), line(ip="203.0.113.1"),
                       line(ip="203.0.113.2")])
        self.assertEqual(r["unique_ips"], 2)
        self.assertEqual(r["top_ips"][0],
                         {"name": "203.0.113.1", "count": 2})

    def test_top_limit(self):
        lines = [line(request=f"GET /p{i} HTTP/1.1") for i in range(15)]
        self.assertEqual(len(report_of(lines, top=5)["top_paths"]), 5)

    def test_bytes(self):
        r = report_of([line(size=1000), line(size=3000)])
        self.assertEqual(r["bytes_sent"], 4000)
        self.assertEqual(r["avg_response_bytes"], 2000)

    def test_error_spike_hour(self):
        lines = [line(time="13/Dec/2026:13:0%d:00 +0000" % i, status=500)
                 for i in range(6)]
        lines += [line(time="13/Dec/2026:13:30:00 +0000") for _ in range(6)]
        lines += [line(time="13/Dec/2026:14:00:00 +0000") for _ in range(10)]
        r = report_of(lines)
        self.assertEqual(len(r["error_spike_hours"]), 1)
        self.assertEqual(r["error_spike_hours"][0]["hour"], "2026-12-13 13:00")
        self.assertEqual(r["busiest_hour"]["requests"], 12)

    def test_few_errors_not_spike(self):
        lines = [line(status=500)] + [line() for _ in range(50)]
        self.assertEqual(report_of(lines)["error_spike_hours"], [])

    def test_not_found_flood(self):
        lines = [line(ip="198.51.100.9", status=404,
                      request=f"GET /guess-{i} HTTP/1.1") for i in range(25)]
        agg = report_of(lines)["suspicious"]["aggregate"]
        self.assertEqual(agg[0]["flag"], "not_found_flood")
        self.assertEqual(agg[0]["count"], 25)

    def test_login_brute_force(self):
        lines = [line(ip="198.51.100.9", request="POST /login HTTP/1.1")
                 for _ in range(12)]
        agg = report_of(lines)["suspicious"]["aggregate"]
        self.assertEqual(agg[0]["flag"], "login_brute_force")

    def test_normal_login_not_brute_force(self):
        lines = [line(request="POST /login HTTP/1.1") for _ in range(3)]
        self.assertEqual(report_of(lines)["suspicious"]["aggregate"], [])

    def test_response_time_stats(self):
        lines = [line(rtime=str(v)) for v in (0.1, 0.2, 0.3, 0.4, 1.0)]
        rt = report_of(lines)["response_time"]
        self.assertEqual(rt["measured"], 5)
        self.assertAlmostEqual(rt["avg_seconds"], 0.4)
        self.assertEqual(rt["max_seconds"], 1.0)
        self.assertGreater(rt["p95_seconds"], 0.4)

    def test_slowest_path_needs_three_hits(self):
        lines = [line(request="GET /slow HTTP/1.1", rtime="2.0")] * 3
        lines += [line(request="GET /once HTTP/1.1", rtime="9.0")]
        slow = report_of(lines)["response_time"]["slowest_paths"]
        self.assertEqual([s["name"] for s in slow], ["/slow"])

    def test_empty_log(self):
        r = report_of([])
        self.assertEqual(r["total_requests"], 0)
        self.assertIn("No readable", r["verdict"])

    def test_verdict_high_errors(self):
        r = report_of([line(status=500)] * 5 + [line()] * 5)
        self.assertIn("HIGH", r["verdict"])

    def test_verdict_clean(self):
        r = report_of([line()] * 10)
        self.assertIn("No server errors", r["verdict"])
        self.assertIn("No attack-like", r["verdict"])

    def test_human_bytes(self):
        self.assertEqual(ll.human_bytes(512), "512 B")
        self.assertEqual(ll.human_bytes(2048), "2.0 KB")
        self.assertEqual(ll.human_bytes(5 * 1024 * 1024), "5.0 MB")


class TestReportsAndCli(unittest.TestCase):
    def run_cli(self, *args, stdin=None):
        return subprocess.run(
            [sys.executable, str(ROOT / "log_lens.py"), *args],
            capture_output=True, text=True, input=stdin)

    def test_sample_log_end_to_end(self):
        sample = ROOT / "examples" / "sample-access.log"
        proc = self.run_cli(str(sample))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ADIN Log Lens", proc.stdout)
        self.assertIn("Error spike", proc.stdout)
        self.assertIn("login_brute_force", proc.stdout)
        self.assertIn("not_found_flood", proc.stdout)

    def test_json_format(self):
        proc = self.run_cli(str(ROOT / "examples" / "sample-access.log"),
                            "--format", "json")
        data = json.loads(proc.stdout)
        self.assertEqual(data["tool"], "ADIN Log Lens")
        self.assertGreater(data["total_requests"], 300)
        self.assertGreater(data["suspicious"]["attack_like_requests"], 0)

    def test_stdin(self):
        proc = self.run_cli("-", stdin=line() + "\n")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Requests read : 1", proc.stdout)

    def test_missing_file_exit_2(self):
        proc = self.run_cli("/no/such/file.log")
        self.assertEqual(proc.returncode, 2)

    def test_fail_on_suspicious_gate(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log",
                                         delete=False) as fh:
            fh.write(line(request="GET /.env HTTP/1.1") + "\n")
            path = fh.name
        proc = self.run_cli(path, "--fail-on-suspicious")
        self.assertEqual(proc.returncode, 1)

    def test_max_5xx_gate(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log",
                                         delete=False) as fh:
            fh.write("\n".join([line(status=500)] * 5 + [line()] * 5))
            path = fh.name
        self.assertEqual(self.run_cli(path, "--max-5xx-rate", "10").returncode, 1)
        self.assertEqual(self.run_cli(path, "--max-5xx-rate", "60").returncode, 0)

    def test_html_report_escapes_attacker_text(self):
        lines = [line(request="GET /s?q=<script>alert(1)</script> HTTP/1.1",
                      agent="<img src=x onerror=alert(1)>")]
        entries, skipped = ll.parse_lines(lines)
        page = ll.html_report(ll.analyze(entries, skipped), "test.log")
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;script&gt;", page)

    def test_html_written_by_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.html"
            proc = self.run_cli(str(ROOT / "examples" / "sample-access.log"),
                                "--html", str(out))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("ADIN Log Lens", out.read_text())


if __name__ == "__main__":
    unittest.main()
