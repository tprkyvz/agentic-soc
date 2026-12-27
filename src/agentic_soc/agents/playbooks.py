"""
agents/playbooks.py – Vetted knowledge for reports: MITRE mapping, actions, commands.

Written by hand on purpose. When the model wrote the commands, it proposed
overwriting an nginx config and removing the root password. Commands here only
read logs or add a firewall rule that can be deleted again.
"""

import ipaddress

from ..engine.models import MitigationResult

MITRE = {
    "brute_force": ("T1110.001", "Brute Force: Password Guessing"),
    "credential_stuffing": ("T1110.004", "Brute Force: Credential Stuffing"),
    "sql_injection": ("T1190", "Exploit Public-Facing Application"),
    "xss": ("T1190", "Exploit Public-Facing Application"),
}
_DEFAULT_MITRE = {"ssh": ("T1110", "Brute Force"), "web": ("T1190", "Exploit Public-Facing Application")}

# attack type -> (intent, impact), both conditional on the attack being real
_MOTIVES = {
    "brute_force": (
        "Şifre deneyerek bir hesaba girmek.",
        "Ele geçirilen hesapla sisteme erişim, veri sızıntısı ve ağdaki diğer makinelere sıçrama.",
    ),
    "credential_stuffing": (
        "Başka yerden sızmış kullanıcı adı ve şifrelerle giriş yapmak.",
        "Aynı şifreyi kullanan hesapların ele geçirilmesi.",
    ),
    "sql_injection": (
        "Veritabanı sorgularını değiştirerek veri okumak veya değiştirmek.",
        "Veritabanındaki bilgilerin sızması, değiştirilmesi veya silinmesi.",
    ),
    "xss": (
        "Diğer kullanıcıların tarayıcısında kod çalıştırmak.",
        "Oturum çerezlerinin çalınması ve kullanıcılar adına işlem yapılması.",
    ),
}
_DEFAULT_MOTIVE = ("Loglardan belirlenemedi.", "Loglardan belirlenemedi.")

_INTERNAL_NETWORKS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128")
]

_SSH_HARDENING = [
    "fail2ban kur ve SSH için etkinleştir",
    "Root girişini ve şifreyle girişi kapat, SSH anahtarına geç (önce anahtarla girebildiğini doğrula)",
]
_SSH_LONG_TERM = [
    "SSH erişimini VPN veya bastion host arkasına al",
    "Uzaktan erişimde çok faktörlü kimlik doğrulama kullan",
]
_WEB_LONG_TERM = [
    "Uygulamanın veritabanı hesabına yalnızca gereken yetkileri ver",
    "Düzenli güvenlik testi ve kod incelemesi yap",
]
_WEB_HARDENING = {
    "sql_injection": [
        "Tüm sorguları parametreli sorgulara (prepared statement) geçir",
        "OWASP CRS kurallarıyla bir WAF etkinleştir",
    ],
    "xss": [
        "Kullanıcı girdisini ekrana yazarken bağlama göre encode et",
        "Content-Security-Policy ekle, oturum çerezlerini HttpOnly ve Secure yap",
    ],
}
_WEB_HARDENING_DEFAULT = [
    "Kullanıcı girdisini doğrula, parametreli sorgu ve çıktı encode kullan",
    "OWASP CRS kurallarıyla bir WAF etkinleştir",
]


def mitre(attack_type: str, service: str) -> tuple[str, str]:
    return MITRE.get(attack_type, _DEFAULT_MITRE[service])


def motive(attack_type: str) -> tuple[str, str]:
    return _MOTIVES.get(attack_type, _DEFAULT_MOTIVE)


def _valid_ip(source_ip: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The source field comes from the log, so it must be a real address before it enters a command."""
    try:
        ip = ipaddress.ip_address(source_ip or "")
    except ValueError:
        return None
    # A zone ID ("fe80::1%...") is free text.
    return None if getattr(ip, "scope_id", None) else ip


def _commands(service: str, ip, block: bool) -> list[str]:
    if ip is None:
        return []
    if service == "ssh":
        commands = [
            f"sudo journalctl -u ssh -u sshd --no-pager | grep -wF -- '{ip}'",
            f"last -i | grep -wF -- '{ip}'",
        ]
    else:
        commands = [f"sudo grep -wF -- '{ip}' /var/log/nginx/access.log"]
    if block:
        commands.append(f"sudo ufw prepend deny from {ip}")
    return commands


def actions(service: str, attack_type: str, outcome: str, confirmed: bool, source_ip: str | None) -> MitigationResult:
    """Actions for a case. An unconfirmed case gets checks only: nothing that would lock out an innocent person."""
    ip = _valid_ip(source_ip)
    name = str(ip) if ip else "kaynak"

    if not confirmed:
        if service == "ssh":
            immediate = [
                "Hesabın sahibine başka bir kanaldan ulaş ve denemeleri kendisinin yapıp yapmadığını sor",
                "Hesabı bir servis veya zamanlanmış görev kullanıyorsa kayıtlı şifresini kontrol et",
                "Doğrulanana kadar IP'yi engelleme, ama yeni girişleri izle",
            ]
            short_term = ["Kullanıcı doğrulamazsa şifreyi sıfırla ve olayı saldırı olarak ele al"]
        else:
            immediate = [
                "İşaretlenen istekleri elle incele: metin kod mu, sıradan yazı mı?",
                "Doğrulanana kadar IP'yi engelleme",
            ]
            short_term = ["Yanlış alarmsa ilgili imzayı bu sayfa için istisnaya al"]
        return MitigationResult(
            immediate_actions=immediate,
            short_term_actions=short_term,
            long_term_actions=[],
            example_commands=_commands(service, ip, block=False),
        )

    immediate = [f"{name} adresini güvenlik duvarında engelle"]
    if ip and any(ip in network for network in _INTERNAL_NETWORKS):
        immediate.append("Bu bir iç ağ adresi: cihazı bul ve ele geçirilmiş olabileceğini varsay")

    if service == "ssh":
        if outcome == "succeeded":
            immediate += [
                "Giriş yapılan hesabı ele geçirilmiş say: açık oturumları kapat, şifresini değiştir",
                "authorized_keys, cron ve yeni kullanıcı hesaplarında kalıcılık izi ara",
            ]
        else:
            immediate.append("Aynı kullanıcı adlarına başka IP'lerden deneme olup olmadığını kontrol et")
        short_term, long_term = _SSH_HARDENING, _SSH_LONG_TERM
    else:
        if outcome == "unproven":
            immediate.append(
                "HTTP 200 dönen isteklerin gerçekten çalışıp çalışmadığını uygulama ve veritabanı loglarından kontrol et"
            )
        short_term, long_term = _WEB_HARDENING.get(attack_type, _WEB_HARDENING_DEFAULT), _WEB_LONG_TERM

    return MitigationResult(
        immediate_actions=immediate,
        short_term_actions=short_term,
        long_term_actions=long_term,
        example_commands=_commands(service, ip, block=True),
    )
