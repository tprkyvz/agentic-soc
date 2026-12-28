"""
utils/parsers.py – Ham log satırlarını yapılandırılmış nesnelere dönüştürme.

Desteklenen log formatları:
  - OpenSSH auth.log (syslog formatı)
  - Nginx/Apache combined access log (web SQLi/XSS senaryosu)
  - Docker stream çıktısı (aynı format, prefix farklı olabilir)
  - sudo and su messages (auth.log)
  - UFW / iptables messages (kernel log)

parse_any_line picks the parser for each line, for files that mix these.
"""

import re
import urllib.parse
from datetime import datetime, timedelta

from ..engine.models import Event


# ---------------------------------------------------------------------------
# Regex kalıpları
# ---------------------------------------------------------------------------

# The username is attacker-controlled and may itself contain " from <ip> port <n>".
# The greedy (.*) makes the last occurrence win, which is the one sshd wrote.

# Örnek: "Failed password for root from 192.168.1.100 port 54321 ssh2"
# With PAM, sshd may ask for the password through "keyboard-interactive/pam".
_FAILED_PASSWORD = re.compile(
    r"Failed (?:password|keyboard-interactive/pam) for (?:invalid user )?(.*) from (\S+) port (\d+)",
    re.IGNORECASE,
)

# Örnek: "Invalid user admin from 192.168.1.100 port 54321"
_INVALID_USER = re.compile(
    r"Invalid user (.*) from (\S+) port (\d+)",
    re.IGNORECASE,
)

# Örnek: "Accepted password for bedian from 10.0.0.1 port 22 ssh2"
_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (.*) from (\S+) port (\d+)",
    re.IGNORECASE,
)

# Newer rsyslog versions write "2026-12-17T10:00:00.123456+03:00"
_ISO_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")

# The program that wrote a syslog line: "Jun 23 14:05:01 host sshd[123]: ..."
_SYSLOG_PROGRAM = re.compile(r"^(?:\w{3}\s+\d{1,2}\s+[\d:]{8}|\d{4}-\S+)\s+\S+\s+([\w./-]+)(?:\[\d+\])?:\s*(.*)$")

# The process ID connects the end of a session, which names no address, with its login.
_SSHD_PID = re.compile(r"\bsshd(?:-session)?\[(\d+)\]:")
_SESSION_CLOSED = "pam_unix(sshd:session): session closed for user"

# rsyslog can shorten equal lines: "message repeated 5 times: [ Failed password for ... ]". Matched only at the
# start of the message, so that a username cannot claim a number.
_REPEATED = re.compile(r"message repeated (\d{1,9}) times: \[ ")

# Syslog timestamp: "Jun 23 14:05:01"
_SYSLOG_TS = re.compile(
    r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)


# ---------------------------------------------------------------------------
# Parse fonksiyonları
# ---------------------------------------------------------------------------

def _parse_timestamp(line: str) -> datetime | None:
    """Syslog tarih damgasını parse et; bulunamazsa None döndür."""
    m = _ISO_TS.match(line)
    if m:
        return datetime.fromisoformat(m.group(1))
    m = _SYSLOG_TS.match(line)
    if m:
        try:
            ts_str = m.group(1)
            # Yıl bilgisi yok, mevcut yılı kullan. A date in the future is from last year:
            # a log from December is usually still read in January.
            now = datetime.now()
            timestamp = datetime.strptime(f"{now.year} {ts_str}", "%Y %b %d %H:%M:%S")
            return timestamp if timestamp <= now + timedelta(days=1) else timestamp.replace(year=now.year - 1)
        except ValueError:
            pass
    return None


_SSH_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("failed_password", _FAILED_PASSWORD),
    ("invalid_user", _INVALID_USER),
    ("accepted", _ACCEPTED),
]


def parse_ssh_line(raw_line: str, source: str = "", line_no: int | None = None) -> Event | None:
    """
    Tek bir SSH log satırını parse et.

    Args:
        raw_line: Ham log satırı (syslog formatı veya Docker stream çıktısı)
        source:   Dosya yolu veya container adı
        line_no:  Kaynaktaki satır numarası (1'den başlar)

    Returns:
        Event nesnesi ya da ilgisiz bir satırsa None
    """
    line = raw_line.strip()
    if not line:
        return None

    common = {
        "source": source, "line_no": line_no, "raw": line,
        "timestamp": _parse_timestamp(line), "log_type": "ssh",
    }

    m = _SSHD_PID.search(line)
    pid = m.group(1) if m else None
    repeated = _REPEATED.match(_program(line)[1])
    attempts = int(repeated.group(1)) if repeated else 1

    for action, pattern in _SSH_PATTERNS:
        m = pattern.search(line)
        if m:
            return Event(
                **common,
                action=action,
                username=m.group(1) or None,
                source_ip=m.group(2),
                details={"port": m.group(3), "pid": pid, "attempts": attempts},
            )

    # SSH ile ilgili ama kategorize edilemeyen satır
    lower = line.lower()
    if any(kw in lower for kw in ("sshd", "ssh", "auth")):
        return Event(**common, action="other", details={"pid": pid, "session_closed": _SESSION_CLOSED in line})

    return None


def parse_ssh_lines(lines: list[str], source: str = "") -> list[Event]:
    return parse_lines(parse_ssh_line, lines, source)


# ---------------------------------------------------------------------------
# Web (Nginx/Apache combined access log) parse desteği
# ---------------------------------------------------------------------------

# Nginx'in varsayılan "main" log_format'ı (Apache "combined" ile aynı yapıda):
#   $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
_ACCESS_LOG_LINE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>[^\s"]+)\s+HTTP/[\d.]+"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referrer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)

# nginx $time_local örneği: "30/Jul/2026:16:45:12 +0000" – SSH'in syslog
# formatından farklı, ayrı bir parser gerekiyor.
_WEB_TS_FORMAT = "%d/%b/%Y:%H:%M:%S %z"

_MAX_DECODING = 3

_SEP = r"(?:\s|/\*.*?\*/)"  # SQL token ayırıcı: boşluk veya satır-içi yorum (/**/)

_SQLI_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("union_select", re.compile(rf"\bunion\b{_SEP}*\bselect\b", re.IGNORECASE)),
    # Tırnaksız (OR 1=1) ve tırnaklı (OR '1'='1') tautoloji biçimlerinin ikisini de yakalar.
    ("boolean_tautology", re.compile(
        rf"\b(?:or|and)\b{_SEP}+['\"]?\d+['\"]?{_SEP}*=\s*['\"]?\d+['\"]?", re.IGNORECASE
    )),
    # "&" ends the parameter value, so "admin'--&pass=x" is a terminator too.
    ("sql_comment_terminator", re.compile(r"--(?=\s|&|$)|/\*.*?\*/\s*--?", re.IGNORECASE)),
    ("stacked_query", re.compile(r";\s*(?:drop|delete|update|insert|alter)\b", re.IGNORECASE)),
    ("sleep_benchmark", re.compile(r"\b(?:sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b", re.IGNORECASE)),
    ("information_schema", re.compile(r"information_schema|sysobjects|syscolumns", re.IGNORECASE)),
    ("quote_injection", re.compile(rf"'{_SEP}*(?:or|and){_SEP}*'", re.IGNORECASE)),
]

_XSS_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("script_tag", re.compile(r"<\s*script\b", re.IGNORECASE)),
    # Common handlers anywhere, any handler inside a tag. Matching all of them outside
    # of tags would report parameters such as "online=1".
    ("event_handler", re.compile(
        r"\bon(?:error|load|mouseover|focus|click)\s*=|<[^>]*\bon[a-z]+\s*=", re.IGNORECASE
    )),
    ("javascript_uri", re.compile(r"javascript\s*:", re.IGNORECASE)),
    ("html_vector_tag", re.compile(r"<\s*(?:img|svg|iframe)\b", re.IGNORECASE)),
    ("document_cookie", re.compile(r"document\.(?:cookie|location)", re.IGNORECASE)),
    ("alert_call", re.compile(r"\balert\s*\(", re.IGNORECASE)),
]


def decode_url(text: str) -> str:
    """Decode percent-encoding repeatedly: attackers encode twice to get past filters that decode once."""
    for _ in range(_MAX_DECODING):
        decoded = urllib.parse.unquote_plus(text, errors="replace")
        if decoded == text:
            break
        text = decoded
    return text


def find_signatures(text: str) -> dict[str, list[str]]:
    """Names of the attack signatures in already decoded text, keyed by action. Empty if none match."""
    found = {
        action: [name for name, pattern in patterns if pattern.search(text)]
        for action, patterns in (("sqli_attempt", _SQLI_PATTERNS), ("xss_attempt", _XSS_PATTERNS))
    }
    return {action: names for action, names in found.items() if names}


def _parse_web_timestamp(ts_str: str) -> datetime | None:
    """Nginx $time_local damgasını parse et; bulunamazsa None döndür."""
    try:
        # Syslog lines carry no time zone, so it is dropped to keep the logs of one machine comparable.
        return datetime.strptime(ts_str, _WEB_TS_FORMAT).replace(tzinfo=None)
    except ValueError:
        return None


def parse_web_line(raw_line: str, source: str = "", line_no: int | None = None) -> Event | None:
    """
    Tek bir Nginx/Apache combined access log satırını parse et.

    Path+query tamamen decode edilip (bkz. decode_url) imza taraması yapılır; düz metin ve
    yüzde-kodlu (%27, %2527) payload'lar aynı desenlerle yakalanır.

    Returns:
        Event nesnesi ya da satır formatı eşleşmiyorsa None.
    """
    line = raw_line.strip()
    if not line:
        return None

    m = _ACCESS_LOG_LINE.match(line)
    if not m:
        return None

    decoded_path = decode_url(m.group("path"))

    found = find_signatures(decoded_path)

    return Event(
        source=source,
        line_no=line_no,
        raw=line,
        timestamp=_parse_web_timestamp(m.group("ts")),
        log_type="web",
        action=next(iter(found), "benign"),  # SQLi wins if both match
        source_ip=m.group("ip"),
        signatures=[name for names in found.values() for name in names],
        details={
            "method": m.group("method"),
            "path": m.group("path"),
            "status_code": int(m.group("status")),
        },
    )


def parse_web_lines(lines: list[str], source: str = "") -> list[Event]:
    return parse_lines(parse_web_line, lines, source)


# ---------------------------------------------------------------------------
# sudo and su
# ---------------------------------------------------------------------------

# "bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/ls"
_SUDO = re.compile(
    r"^\s*(?P<user>[\w.@+-]+\$?) : "
    r"(?:(?P<attempts>\d+) incorrect password attempts? ; |(?P<denied>user NOT in sudoers|"
    r"user NOT authorized on host|command not allowed) ; )?"
    r".*?\bUSER=(?P<target>\S+) ;.*?\bCOMMAND=(?P<command>.*)$"
)
# "FAILED SU (to root) bob on pts/0" and "(to root) bob on pts/0"
_SU = re.compile(r"^(?P<failed>FAILED SU )?\(to (?P<target>\S+)\) (?P<user>[\w.@+-]+\$?) on\b")

_SHELL = r"(?:/\w+)*/(?:ba|z|da|k|c)?sh\b"

# Commands that have no ordinary administrative use when run through sudo.
_CLEAR_SUDO_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("reverse_shell", re.compile(r"/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b.*\s-\w*[ec]\b|\bsocat\b.*\bexec\b", re.IGNORECASE)),
    ("shell_escape", re.compile(
        rf"\bfind\b.*-exec\s+{_SHELL}|\b(?:vim?|less|more|man|nmap|awk|gawk|ed)\b.*(?:!\s*(?:/\S*)?sh\b|{_SHELL}|system\()"
        rf"|\b(?:perl|python[\d.]*|ruby|lua)\b\s+-\w*[ce]\b.*(?:{_SHELL}|pty|system|exec)"
        rf"|\btar\b.*--checkpoint-action"
    )),
    ("setuid_bit", re.compile(r"\bchmod\s+(?:-\S+\s+)*(?:[ugoa]*\+\w*s|0?[4-7][0-7]{3})\b")),
    ("log_tampering", re.compile(
        r"\b(?:rm|shred|truncate|unlink)\b.*(?:/var/log/(?:auth|secure|syslog|messages|wtmp|btmp|lastlog|audit)|_history\b)"
        r"|\bhistory\s+-c\b"
    )),
]
# Commands that attackers use, but administrators as well.
_AMBIGUOUS_SUDO_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("shadow_access", re.compile(r"/etc/g?shadow\b")),
    ("sudoers_change", re.compile(r"/etc/sudoers|\bvisudo\b")),
    ("account_change", re.compile(r"\b(?:useradd|adduser)\b|\bgpasswd\s+-a\b|\busermod\b.*\b(?:sudo|wheel|root)\b|\bpasswd\s+root\b")),
    ("ssh_key_change", re.compile(r"\bauthorized_keys\b")),
    ("security_service_off", re.compile(
        r"\b(?:stop|disable|mask|kill)\b.*\b(?:auditd|fail2ban|ufw|firewalld|apparmor|rsyslog)\b"
        r"|\bufw\s+disable\b|\bsetenforce\s+0\b|\biptables\s+(?:-F|--flush)"
    )),
    ("remote_script", re.compile(r"\b(?:curl|wget)\b.*\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|da)?sh\b")),
]
CLEAR_SUDO_SIGNATURES = {name for name, _ in _CLEAR_SUDO_PATTERNS}


def _program(line: str) -> tuple[str | None, str]:
    """Name of the program that wrote a syslog line, and its message."""
    m = _SYSLOG_PROGRAM.match(line)
    return (m.group(1), m.group(2)) if m else (None, line)


def parse_sudo_line(raw_line: str, source: str = "", line_no: int | None = None) -> Event | None:
    """
    Parse a sudo or su line. There is no source IP: the suspect is the local account.

    Actions: "sudo_command", "sudo_failed" (wrong password; the number is in
    details["attempts"]), "sudo_denied" (not permitted), "other".
    """
    line = raw_line.strip()
    program, message = _program(line)
    if program not in ("sudo", "su"):
        return None

    common = {
        "source": source, "line_no": line_no, "raw": line,
        "timestamp": _parse_timestamp(line), "log_type": "sudo",
    }
    if program == "su":
        m = _SU.match(message)
        if not m:
            return Event(**common, action="other")
        return Event(
            **common,
            action="sudo_failed" if m["failed"] else "sudo_command",
            username=m["user"],
            details={"attempts": 1, "target": m["target"], "command": "su"},
        )

    m = _SUDO.match(message)
    if not m:
        return Event(**common, action="other")
    action = "sudo_failed" if m["attempts"] else "sudo_denied" if m["denied"] else "sudo_command"
    return Event(
        **common,
        action=action,
        username=m["user"],
        signatures=[
            name for name, pattern in _CLEAR_SUDO_PATTERNS + _AMBIGUOUS_SUDO_PATTERNS if pattern.search(m["command"])
        ],
        details={"attempts": int(m["attempts"] or 1), "target": m["target"], "command": m["command"]},
    )


# ---------------------------------------------------------------------------
# Firewall (UFW, iptables)
# ---------------------------------------------------------------------------

_FIREWALL_FIELD = re.compile(r"\b(SRC|DST|PROTO|SPT|DPT)=(\S+)")
_FIREWALL_BLOCKED = re.compile(r"\b(?:BLOCK|DROP|DENY|REJECT)", re.IGNORECASE)


def parse_firewall_line(raw_line: str, source: str = "", line_no: int | None = None) -> Event | None:
    """Parse a UFW or iptables LOG line. Actions: "blocked" and "allowed"."""
    line = raw_line.strip()
    program, message = _program(line)
    if program not in ("kernel", None):
        return None
    fields = dict(_FIREWALL_FIELD.findall(message))
    if not {"SRC", "DST", "PROTO"} <= fields.keys():
        return None
    prefix = message.split("IN=", 1)[0]
    return Event(
        source=source,
        line_no=line_no,
        raw=line,
        timestamp=_parse_timestamp(line),
        log_type="firewall",
        action="blocked" if _FIREWALL_BLOCKED.search(prefix) else "allowed",
        source_ip=fields["SRC"],
        details={
            "target": fields["DST"],
            "protocol": fields["PROTO"],
            "source_port": int(fields["SPT"]) if fields.get("SPT", "").isdigit() else None,
            "port": int(fields["DPT"]) if fields.get("DPT", "").isdigit() else None,
        },
    )


# ---------------------------------------------------------------------------
# Any of the above
# ---------------------------------------------------------------------------

def parse_any_line(raw_line: str, source: str = "", line_no: int | None = None) -> Event | None:
    """
    Pick the parser by the program that wrote the line, not by its content: a
    username or a URL could be made to look like a line of another log.
    """
    line = raw_line.strip()
    program, _ = _program(line)
    if program is None:
        parsers = (parse_web_line, parse_firewall_line, parse_ssh_line)
    elif program.startswith("sshd"):
        parsers = (parse_ssh_line,)
    else:
        parsers = (parse_sudo_line, parse_firewall_line)
    for parse in parsers:
        event = parse(line, source, line_no)
        if event:
            return event
    return None


def parse_lines(parse_line, lines: list[str], source: str = "") -> list[Event]:
    """Apply one of the line parsers to a whole file, numbering the lines from 1."""
    events = (parse_line(line, source, n) for n, line in enumerate(lines, 1))
    return [e for e in events if e is not None]
