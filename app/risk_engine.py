import ipaddress
import re
from urllib.parse import urlparse

from app.schemas import HopRecord, RiskLevel, RiskSignal

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "rebrand.ly",
}

SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".mov", ".top", ".xyz"}


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def evaluate_risk(
    input_url: str,
    final_url: str | None,
    hops: list[HopRecord],
    blocked_reason: str | None,
) -> tuple[int, RiskLevel, list[RiskSignal]]:
    signals: list[RiskSignal] = []
    score = 0

    parsed_input = urlparse(input_url)
    target_url = final_url or input_url
    parsed_target = urlparse(target_url)

    input_host = (parsed_input.hostname or "").lower()
    target_host = (parsed_target.hostname or "").lower()

    # 1. Protokol kontrolü
    if parsed_target.scheme != "https":
        signals.append(
            RiskSignal(
                code="NO_HTTPS",
                label="Şifresiz bağlantı",
                points=20,
                detail=f"Hedef adres HTTPS kullanmıyor ({parsed_target.scheme or 'bilinmiyor'}).",
            )
        )

    # 2. Doğrudan IP adresi kullanımı
    if target_host and _is_ip_host(target_host):
        signals.append(
            RiskSignal(
                code="IP_HOST",
                label="Alan adı yerine IP",
                points=30,
                detail=f"Hedef doğrudan IP adresine ({target_host}) gidiyor.",
            )
        )

    # 3. Kısaltma servisi kullanımı
    if input_host in SHORTENER_DOMAINS:
        signals.append(
            RiskSignal(
                code="SHORTENER",
                label="Kısaltılmış bağlantı",
                points=15,
                detail=f"Girdi URL'si bilinen bir kısaltma servisi ({input_host}).",
            )
        )

    # 4. Yönlendirme sayısı
    redirect_count = max(len(hops) - 1, 0)
    if redirect_count >= 4:
        signals.append(
            RiskSignal(
                code="LONG_REDIRECT_CHAIN",
                label="Uzun yönlendirme zinciri",
                points=25,
                detail=f"{redirect_count} adet yönlendirme adımı tespit edildi.",
            )
        )
    elif redirect_count >= 2:
        signals.append(
            RiskSignal(
                code="MULTI_REDIRECT",
                label="Çoklu yönlendirme",
                points=12,
                detail=f"{redirect_count} adet yönlendirme adımı tespit edildi.",
            )
        )

    # 5. Alan adı değişimi (domain hop)
    if input_host and target_host and input_host != target_host:
        signals.append(
            RiskSignal(
                code="DOMAIN_SHIFT",
                label="Alan adı değişimi",
                points=15,
                detail=f"{input_host} adresinden {target_host} adresine geçildi.",
            )
        )

    # 6. Şüpheli TLD ve Punycode (IDN homograph ipucu)
    if any(target_host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        signals.append(
            RiskSignal(
                code="SUSPICIOUS_TLD",
                label="Yüksek riskli uzantı",
                points=18,
                detail=f"Hedef alan adı ({target_host}) sık kötüye kullanılan bir uzantı taşıyor.",
            )
        )

    if "xn--" in target_host:
        signals.append(
            RiskSignal(
                code="PUNYCODE_DOMAIN",
                label="Punycode alan adı",
                points=22,
                detail="Uluslararası karakter/homograph saldırısı ihtimali (xn--).",
            )
        )

    # 7. URL içinde @ veya aşırı uzun sorgu
    if "@" in target_url or re.search(r"https?://[^/]+@", target_url):
        signals.append(
            RiskSignal(
                code="AT_SYMBOL_URL",
                label="URL içinde @ işareti",
                points=30,
                detail="Kullanıcı bilgisi gizleme/yanıltma deseni tespit edildi.",
            )
        )

    # 8. Bağlantı/döngü hatası
    if blocked_reason:
        score += 45
        signals.append(RiskSignal(code="SSRF_BLOCKED", label="Özel Ağ / SSRF Engeli", points=45, detail=f"Hedef engellendi: {blocked_reason}"))
        signals.append(
            RiskSignal(
                code="RESOLUTION_ERROR",
                label="Çözümleme uyarısı",
                points=20,
                detail=blocked_reason,
            )
        )

    score = min(sum(s.points for s in signals), 100)

    if score >= 60:
        level = RiskLevel.HIGH
    elif score >= 30:
        level = RiskLevel.MEDIUM
    else:
        level = RiskLevel.LOW

    return score, level, signals
