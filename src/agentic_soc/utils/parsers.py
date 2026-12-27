"""
utils/parsers.py – Ham log satırlarını yapılandırılmış nesnelere dönüştürme.

Desteklenen log formatları:
  - OpenSSH auth.log (syslog formatı)
  - Nginx/Apache combined access log (web SQLi/XSS senaryosu)
  - Docker stream çıktısı (aynı format, prefix farklı olabilir)
"""

import re
import urllib.parse
from datetime import datetime

from ..engine.models import Event


# ---------------------------------------------------------------------------
# Regex kalıpları
# ---------------------------------------------------------------------------

# The username is attacker-controlled and may itself contain " from <ip> port <n>".
# The greedy (.*) makes the last occurrence win, which is the one sshd wrote.

# Örnek: "Failed password for root from 192.168.1.100 port 54321 ssh2"
_FAILED_PASSWORD = re.compile(
    r"Failed password for (?:invalid user )?(.*) from (\S+) port (\d+)",
    re.IGNORECASE,
)

# Örnek: "Invalid user admin from 192.168.1.100 port 54321"
_INVALID_USER = re.compile(
    r"Invalid user (.*) from (\S+) port (\d+)",
    re.IGNORECASE,
)

# Örnek: "Accepted password for bedian from 10.0.0.1 port 22 ssh2"
_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (.*) from (\S+) port (\d+)",
    re.IGNORECASE,
)

# Syslog timestamp: "Jun 23 14:05:01"
_SYSLOG_TS = re.compile(
    r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)


# ---------------------------------------------------------------------------
# Parse fonksiyonları
# ---------------------------------------------------------------------------

def _parse_timestamp(line: str) -> datetime | None:
    """Syslog tarih damgasını parse et; bulunamazsa None döndür."""
    m = _SYSLOG_TS.match(line)
    if m:
        try:
            ts_str = m.group(1)
            # Yıl bilgisi yok, mevcut yılı kullan
            return datetime.strptime(f"{datetime.now().year} {ts_str}", "%Y %b %d %H:%M:%S")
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

    for action, pattern in _SSH_PATTERNS:
        m = pattern.search(line)
        if m:
            return Event(
                **common,
                action=action,
                username=m.group(1) or None,
                source_ip=m.group(2),
                details={"port": m.group(3)},
            )

    # SSH ile ilgili ama kategorize edilemeyen satır
    lower = line.lower()
    if any(kw in lower for kw in ("sshd", "ssh", "auth")):
        return Event(**common, action="other")

    return None


def parse_ssh_lines(lines: list[str], source: str = "") -> list[Event]:
    """Birden fazla satırı parse et, None sonuçları filtrele."""
    events = (parse_ssh_line(line, source, n) for n, line in enumerate(lines, 1))
    return [e for e in events if e is not None]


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
        return datetime.strptime(ts_str, _WEB_TS_FORMAT)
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
    """Birden fazla web log satırını parse et, None sonuçları filtrele."""
    events = (parse_web_line(line, source, n) for n, line in enumerate(lines, 1))
    return [e for e in events if e is not None]
