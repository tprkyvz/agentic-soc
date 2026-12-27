"""
agents/playbooks.py – Vetted knowledge for reports: MITRE mapping, actions, commands.

Written by hand on purpose. When the model wrote the commands, it proposed
overwriting an nginx config and removing the root password. Commands here only
read logs or add a firewall rule that can be deleted again.
"""

import re

from ..engine.models import MitigationResult
from ..utils.network import is_internal, parse_ip

_ACCOUNT_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}")

MITRE = {
    "brute_force": ("T1110.001", "Brute Force: Password Guessing"),
    "credential_stuffing": ("T1110.004", "Brute Force: Credential Stuffing"),
    "sql_injection": ("T1190", "Exploit Public-Facing Application"),
    "xss": ("T1190", "Exploit Public-Facing Application"),
    "privilege_escalation": ("T1548.003", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching"),
    "port_scan": ("T1046", "Network Service Discovery"),
}
_DEFAULT_MITRE = {
    "ssh": ("T1110", "Brute Force"),
    "web": ("T1190", "Exploit Public-Facing Application"),
    "sudo": ("T1548", "Abuse Elevation Control Mechanism"),
    "firewall": ("T1046", "Network Service Discovery"),
}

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
    "privilege_escalation": (
        "Sıradan bir hesaptan root yetkisine geçmek.",
        "Sistemin tamamının ele geçirilmesi, kalıcı arka kapı bırakılması ve izlerin silinmesi.",
    ),
    "port_scan": (
        "Saldırılabilecek açık servisleri bulmak.",
        "Tek başına zarar vermez, ama çoğu zaman bir saldırının ilk adımıdır.",
    ),
}
_DEFAULT_MOTIVE = ("Loglardan belirlenemedi.", "Loglardan belirlenemedi.")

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


_FIREWALL_HARDENING = [
    "Dışarıya açık portları gözden geçir, gerekmeyenleri kapat",
    "Yönetim servislerini (SSH, veritabanı) yalnızca bilinen adreslere aç",
]
_FIREWALL_LONG_TERM = ["Dışarıdan görünen servisleri düzenli olarak kendin tara"]
_SUDO_HARDENING = [
    "sudoers dosyasını gözden geçir: her hesaba yalnızca gereken komutlar için yetki ver",
    "Kabuk açabilen programlara (vim, find, python) sudo izni verme",
]
_SUDO_LONG_TERM = ["sudo kayıtlarını, saldırganın silemeyeceği uzak bir log sunucusuna gönder"]

# What to check first while it is unclear whether the case is an attack.
_CHECKS = {
    "ssh": (
        [
            "Hesabın sahibine başka bir kanaldan ulaş ve denemeleri kendisinin yapıp yapmadığını sor",
            "Hesabı bir servis veya zamanlanmış görev kullanıyorsa kayıtlı şifresini kontrol et",
            "Doğrulanana kadar IP'yi engelleme, ama yeni girişleri izle",
        ],
        ["Kullanıcı doğrulamazsa şifreyi sıfırla ve olayı saldırı olarak ele al"],
    ),
    "web": (
        [
            "İşaretlenen istekleri elle incele: metin kod mu, sıradan yazı mı?",
            "Doğrulanana kadar IP'yi engelleme",
        ],
        ["Yanlış alarmsa ilgili imzayı bu sayfa için istisnaya al"],
    ),
    "sudo": (
        [
            "Hesabın sahibine bu komutları kendisinin çalıştırıp çalıştırmadığını sor",
            "Planlı bir bakım veya değişiklik kaydı olup olmadığına bak",
            "Doğrulanana kadar hesabı engelleme, ama oturumlarını izle",
        ],
        ["Kullanıcı doğrulamazsa hesabı kilitle ve olayı saldırı olarak ele al"],
    ),
    "firewall": (
        [
            "Kaynağın yetkili bir tarama aracı veya kendi kullandığın bir servis olup olmadığını kontrol et",
            "Doğrulanana kadar IP'yi engelleme",
        ],
        ["Yetkili bir araçsa adresini istisna listesine ekle"],
    ),
}


# sudo signature -> (phase of the attack, Turkish and English text, MITRE technique)
SUDO_STEPS = {
    "reverse_shell": ("Uzaktan kontrol", "dışarıya kabuk bağlantısı açtı", "opened a reverse shell", "T1059.004"),
    "shell_escape": ("Yetki yükseltme", "sudo ile root kabuğu açtı", "opened a root shell through sudo", "T1548.003"),
    "setuid_bit": ("Yetki yükseltme", "dosyaya setuid izni verdi", "made a file setuid", "T1548.001"),
    "log_tampering": ("İz silme", "güvenlik loglarını sildi", "deleted security logs", "T1685.006"),
    "shadow_access": ("Kimlik bilgisi çalma", "parola özetlerine erişti", "accessed the password hashes", "T1003.008"),
    "sudoers_change": ("Kalıcılık", "sudo yetkilerine erişti", "accessed the sudo rules", "T1548.003"),
    "account_change": ("Kalıcılık", "hesap ekledi veya yetkilendirdi", "added or promoted an account", "T1136.001"),
    "ssh_key_change": ("Kalıcılık", "SSH anahtar dosyasına erişti", "accessed the authorized SSH keys", "T1098.004"),
    "security_service_off": ("İz silme", "güvenlik servisini durdurdu", "stopped a security service", "T1685"),
    "remote_script": ("Araç indirme", "internetten betik indirip çalıştırdı", "downloaded and ran a script", "T1105"),
}


def incident_actions(sources: list[str], accounts: list[str], got_in: bool) -> list[str]:
    """Order matters: contain first, then find out how far the attacker got."""
    if len(sources) == 1:
        actions = [f"{parse_ip(sources[0]) or 'Kaynak'} adresini engelle"]
    else:
        actions = [
            f"Komutları hangi oturumun çalıştırdığı belli değil ({', '.join(sources)}): "
            "hesabı kullanan kişilere sor, adresleri henüz engelleme"
        ]
    if accounts:
        actions += [
            f"Şu hesapları kilitle ve oturumlarını kapat: {', '.join(accounts)}",
            "Sunucuyu ağdan ayır; kanıtları korumak için kapatma veya yeniden kurma",
            "Kalıcılık izi ara: yeni hesaplar, SSH anahtarları, cron, setuid dosyalar",
            "Sunucudaki tüm parola ve anahtarları değiştir; başka yerde kullanılanları da",
        ]
    elif got_in:
        actions += [
            "Giriş yapılan hesabı kilitle ve oturumlarını kapat",
            "Girişten sonra yapılan işlemleri incele",
        ]
    else:
        actions.append("Aynı adresin denediği diğer servisleri kontrol et")
    return actions


def mitre(attack_type: str, service: str) -> tuple[str, str]:
    return MITRE.get(attack_type, _DEFAULT_MITRE[service])


def motive(attack_type: str) -> tuple[str, str]:
    return _MOTIVES.get(attack_type, _DEFAULT_MOTIVE)


def _commands(service: str, suspect: str, block: bool) -> list[str]:
    """Commands for a suspect taken from the log. None if it is not a plain address or account name."""
    if service == "sudo":
        if not _ACCOUNT_NAME.fullmatch(suspect):
            return []
        return [
            f"sudo journalctl _COMM=sudo --no-pager | grep -wF -- '{suspect}'",
            f"last -- '{suspect}'",
            f"sudo -l -U '{suspect}'",
        ]

    ip = parse_ip(suspect)
    if ip is None:
        return []
    commands = {
        "ssh": [
            f"sudo journalctl -u ssh -u sshd --no-pager | grep -wF -- '{ip}'",
            f"last -i | grep -wF -- '{ip}'",
        ],
        "web": [f"sudo grep -wF -- '{ip}' /var/log/nginx/access.log"],
        "firewall": [f"sudo journalctl -k --no-pager | grep -wF -- 'SRC={ip}'"],
    }[service]
    return commands + [f"sudo ufw prepend deny from {ip}"] if block else commands


def _immediate_actions(service: str, outcome: str, suspect: str) -> list[str]:
    if service == "sudo":
        actions = ["Hesabı kilitle ve açık oturumlarını kapat"]
        if outcome == "succeeded":
            actions += [
                "Komut root yetkisiyle çalıştı: sistemi ele geçirilmiş say ve ağdan ayır",
                "Yeni kullanıcı, setuid dosya, cron ve authorized_keys değişikliği ara",
            ]
        return actions + ["Bu hesaba nasıl girildiğini bul: önceki SSH girişlerini incele"]

    ip = parse_ip(suspect)
    actions = [f"{ip or 'Kaynak'} adresini güvenlik duvarında engelle"]
    if is_internal(suspect):
        actions.append("Bu bir iç ağ adresi: cihazı bul ve ele geçirilmiş olabileceğini varsay")
    if service == "ssh" and outcome == "succeeded":
        actions += [
            "Giriş yapılan hesabı ele geçirilmiş say: açık oturumları kapat, şifresini değiştir",
            "authorized_keys, cron ve yeni kullanıcı hesaplarında kalıcılık izi ara",
        ]
    elif service == "ssh":
        actions.append("Aynı kullanıcı adlarına başka IP'lerden deneme olup olmadığını kontrol et")
    elif service == "web" and outcome == "unproven":
        actions.append(
            "HTTP 200 dönen isteklerin gerçekten çalışıp çalışmadığını uygulama ve veritabanı loglarından kontrol et"
        )
    elif service == "firewall":
        actions.append("Aynı adresin diğer loglarda (SSH, web) görünüp görünmediğine bak")
    return actions


def actions(service: str, attack_type: str, outcome: str, confirmed: bool, suspect: str) -> MitigationResult:
    """Actions for a case. An unconfirmed case gets checks only: nothing that would lock out an innocent person."""
    if not confirmed:
        immediate, short_term = _CHECKS[service]
        return MitigationResult(
            immediate_actions=immediate,
            short_term_actions=short_term,
            long_term_actions=[],
            example_commands=_commands(service, suspect, block=False),
        )

    short_term, long_term = {
        "ssh": (_SSH_HARDENING, _SSH_LONG_TERM),
        "web": (_WEB_HARDENING.get(attack_type, _WEB_HARDENING_DEFAULT), _WEB_LONG_TERM),
        "sudo": (_SUDO_HARDENING, _SUDO_LONG_TERM),
        "firewall": (_FIREWALL_HARDENING, _FIREWALL_LONG_TERM),
    }[service]
    return MitigationResult(
        immediate_actions=_immediate_actions(service, outcome, suspect),
        short_term_actions=short_term,
        long_term_actions=long_term,
        example_commands=_commands(service, suspect, block=True),
    )
