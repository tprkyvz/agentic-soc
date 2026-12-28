import pytest

from src.agentic_soc.utils.parsers import parse_ssh_line, parse_ssh_lines, parse_web_line


def web(path: str, status: int = 404):
    return parse_web_line(
        f'203.0.113.7 - - [30/Jul/2026:16:45:12 +0000] "GET {path} HTTP/1.1" {status} 162 "-" "curl/8"',
        source="access.log",
        line_no=3,
    )


@pytest.mark.parametrize(
    "line, action, username, ip",
    [
        ("Failed password for root from 192.0.2.1 port 22 ssh2", "failed_password", "root", "192.0.2.1"),
        ("Failed password for invalid user bob from 192.0.2.1 port 22 ssh2", "failed_password", "bob", "192.0.2.1"),
        ("Invalid user admin from 192.0.2.1 port 22", "invalid_user", "admin", "192.0.2.1"),
        ("Accepted publickey for alice from 192.0.2.1 port 22 ssh2", "accepted", "alice", "192.0.2.1"),
        ("Accepted keyboard-interactive/pam for alice from 192.0.2.1 port 22 ssh2", "accepted", "alice", "192.0.2.1"),
        ("Failed keyboard-interactive/pam for invalid user bob from 192.0.2.1 port 22 ssh2", "failed_password", "bob", "192.0.2.1"),
        ("Failed password for root from 2001:db8::1 port 22 ssh2", "failed_password", "root", "2001:db8::1"),
        ("Invalid user  from 192.0.2.1 port 22", "invalid_user", None, "192.0.2.1"),
        ("sshd[1]: Server listening on 0.0.0.0 port 22.", "other", None, None),
    ],
)
def test_ssh_line(line, action, username, ip):
    event = parse_ssh_line(line)
    assert (event.action, event.username, event.source_ip) == (action, username, ip)


def test_ssh_username_cannot_spoof_source_ip():
    line = "Failed password for invalid user x from 198.51.100.9 port 1 from 192.0.2.1 port 22 ssh2"
    assert parse_ssh_line(line).source_ip == "192.0.2.1"


@pytest.mark.parametrize(
    "message, attempts",
    [
        ("Failed password for root from 192.0.2.1 port 22 ssh2", 1),
        ("message repeated 40 times: [ Failed password for root from 192.0.2.1 port 22 ssh2]", 40),
        ("Failed password for invalid user message repeated 40 times: [ x from 192.0.2.1 port 22 ssh2", 1),
    ],
    ids=["single", "shortened by rsyslog", "claimed by a username"],
)
def test_repeated_ssh_line(message, attempts):
    event = parse_ssh_line(f"Jun 23 14:01:03 server sshd[1]: {message}")
    assert (event.action, event.source_ip, event.attempts) == ("failed_password", "192.0.2.1", attempts)


def test_unrelated_and_blank_lines_are_skipped_but_still_counted():
    lines = ["kernel: usb connected", "", "Failed password for root from 192.0.2.1 port 22 ssh2"]
    events = parse_ssh_lines(lines, "auth.log")
    assert [(e.source, e.line_no, e.raw) for e in events] == [("auth.log", 3, lines[2])]


def test_missing_timestamp_is_none():
    assert parse_ssh_line("Invalid user a from 192.0.2.1 port 22").timestamp is None
    stamped = parse_ssh_line("Jun 23 14:01:03 server sshd[1]: Invalid user a from 192.0.2.1 port 22")
    assert (stamped.timestamp.month, stamped.timestamp.hour) == (6, 14)


@pytest.mark.parametrize(
    "path, signature",
    [
        ("/p?id=1+UNION+SELECT+a,b+FROM+users", "union_select"),
        ("/p?id=1%20UNION%20SELECT%20a", "union_select"),
        ("/p?id=1/**/UNION/**/SELECT/**/a", "union_select"),
        ("/p?id=1+OR+1=1", "boolean_tautology"),
        ("/p?id=1'+OR+'1'='1", "quote_injection"),
        ("/login?user=admin'--&pass=x", "sql_comment_terminator"),
        ("/login?user=admin'--", "sql_comment_terminator"),
        ("/p?id=1%2527%2520OR%25201%253D1", "boolean_tautology"),
        ("/p?id=1%25252527%252520OR%2525201=1", "boolean_tautology"),
        ("/p?id=1;WAITFOR+DELAY+'0:0:5'", "sleep_benchmark"),
    ],
)
def test_sqli_signatures(path, signature):
    event = web(path)
    assert event.action == "sqli_attempt"
    assert signature in event.signatures


@pytest.mark.parametrize("path", ["/c?n=<script>alert(1)</script>", "/c?n=%3Cscript%3Ealert(1)", "/c?u=javascript:x", "/c?n=<details+open+ontoggle=x>", "/c?n=%253Cscript%253E"])
def test_xss(path):
    assert web(path).action == "xss_attempt"


@pytest.mark.parametrize("path", ["/", "/search?q=coffee+maker", "/p?id=7", "/a--b", "/search?q=rock+and+roll", "/s?online=1&once=true"])
def test_benign_web(path):
    event = web(path, 200)
    assert (event.action, event.signatures) == ("benign", [])


def test_web_event_fields():
    event = web("/p?id=7", 200)
    assert (event.source, event.line_no, event.log_type, event.source_ip) == ("access.log", 3, "web", "203.0.113.7")
    assert event.details == {"method": "GET", "path": "/p?id=7", "status_code": 200}


def test_malformed_web_line_is_skipped():
    assert parse_web_line("not an access log line") is None
