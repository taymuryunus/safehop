import ipaddress
from urllib.parse import urlparse

import tldextract

_DOMAIN_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    include_psl_private_domains=True,
)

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

BRAND_DOMAINS = {
    "paypal": ("paypal.com",),
    "google": ("google.com",),
    "microsoft": ("microsoft.com",),
    "apple": ("apple.com",),
    "amazon": ("amazon.com",),
    "facebook": ("facebook.com",),
    "instagram": ("instagram.com",),
    "netflix": ("netflix.com",),
    "binance": ("binance.com",),
}



def _get_registered_domain(host: str) -> str:
    normalized_host = host.lower().strip(".")
    if not normalized_host:
        return ""

    try:
        ipaddress.ip_address(normalized_host.strip("[]"))
        return normalized_host
    except ValueError:
        pass

    extracted = _DOMAIN_EXTRACTOR(normalized_host)
    if not extracted.domain or not extracted.suffix:
        return normalized_host

    return f"{extracted.domain}.{extracted.suffix}"

def _detect_brand_impersonation(host: str) -> str | None:
    normalized_host = host.lower().strip(".")
    labels = normalized_host.split(".")

    for brand, official_domains in BRAND_DOMAINS.items():
        if not any(label == brand or label.startswith(brand + "-") for label in labels):
            continue

        if any(
            normalized_host == domain or normalized_host.endswith("." + domain)
            for domain in official_domains
        ):
            continue

        return brand

    return None



def _normalize_lookalike(value: str) -> str:
    return value.translate(str.maketrans({
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
    }))


def _edit_distance_at_most_one(first: str, second: str) -> bool:
    if abs(len(first) - len(second)) > 1:
        return False

    i = j = differences = 0

    while i < len(first) and j < len(second):
        if first[i] == second[j]:
            i += 1
            j += 1
            continue

        differences += 1
        if differences > 1:
            return False

        if len(first) > len(second):
            i += 1
        elif len(second) > len(first):
            j += 1
        else:
            i += 1
            j += 1

    if i < len(first) or j < len(second):
        differences += 1

    return differences <= 1


def _detect_brand_lookalike(host: str) -> str | None:
    normalized_host = host.lower().strip(".")

    for brand, official_domains in BRAND_DOMAINS.items():
        if any(
            normalized_host == domain or normalized_host.endswith("." + domain)
            for domain in official_domains
        ):
            continue

        labels = [
            part
            for label in normalized_host.split(".")
            for part in label.split("-")
            if part
        ]

        for label in labels:
            if label == brand:
                continue

            normalized_label = _normalize_lookalike(label)

            if normalized_label == brand:
                return brand

            if _edit_distance_at_most_one(normalized_label, brand):
                return brand

    return None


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

    parsed_input = urlparse(input_url)
    target_url = final_url or input_url
    parsed_target = urlparse(target_url)

    input_host = (parsed_input.hostname or "").lower().rstrip(".")
    target_host = (parsed_target.hostname or "").lower().rstrip(".")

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

    # 5. Kayıtlı alan adı değişimi (registrable domain hop)
    input_registered_domain = _get_registered_domain(input_host)
    target_registered_domain = _get_registered_domain(target_host)

    if (
        input_registered_domain
        and target_registered_domain
        and input_registered_domain != target_registered_domain
    ):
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

    # 7. Marka taklidi şüphesi
    impersonated_brand = _detect_brand_impersonation(target_host)
    if impersonated_brand:
        signals.append(
            RiskSignal(
                code="BRAND_IMPERSONATION",
                label="Marka taklidi şüphesi",
                points=25,
                detail=f"Hedef alan adı, {impersonated_brand} markasını resmi alan adı dışında kullanıyor.",
            )
        )

    # 8. Marka alan adına yazım benzerliği
    # Marka taklidi zaten tespit edildiyse aynı davranışı tekrar puanlama.
    lookalike_brand = None
    if not impersonated_brand:
        lookalike_brand = _detect_brand_lookalike(target_host)

    if lookalike_brand:
        signals.append(
            RiskSignal(
                code="BRAND_LOOKALIKE",
                label="Marka benzeri alan adı",
                points=25,
                detail=f"Hedef alan adı, {lookalike_brand} markasının yazımına benziyor.",
            )
        )

    # 7. URL içinde @ veya aşırı uzun sorgu
    if parsed_target.username is not None or parsed_target.password is not None:
        signals.append(
            RiskSignal(
                code="AT_SYMBOL_URL",
                label="URL içinde @ işareti",
                points=30,
                detail="Kullanıcı bilgisi gizleme/yanıltma deseni tespit edildi.",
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
