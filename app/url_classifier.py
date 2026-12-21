from urllib.parse import urlparse

import tldextract

_DOMAIN_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    include_psl_private_domains=True,
)

KNOWN_DOMAINS = {
    "finance": {
        "paypal.com",
        "stripe.com",
        "wise.com",
    },
    "crypto": {
        "coinbase.com",
        "binance.com",
        "kraken.com",
    },
    "social": {
        "facebook.com",
        "instagram.com",
        "x.com",
        "linkedin.com",
        "tiktok.com",
    },
    "shopping": {
        "amazon.com",
        "ebay.com",
        "etsy.com",
    },
    "cloud": {
        "dropbox.com",
        "github.com",
    },
    "government": {
        "usa.gov",
    },
    "shortener": {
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
    },
}

EXACT_HOST_CATEGORIES = {
    "drive.google.com": "cloud",
}


def get_registered_domain(host: str) -> str:
    normalized_host = host.lower().strip(".")
    if not normalized_host:
        return ""

    extracted = _DOMAIN_EXTRACTOR(normalized_host)

    if not extracted.domain or not extracted.suffix:
        return normalized_host

    return f"{extracted.domain}.{extracted.suffix}"


def classify_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return "unknown"

    if not host:
        return "unknown"

    if host in EXACT_HOST_CATEGORIES:
        return EXACT_HOST_CATEGORIES[host]

    registered_domain = get_registered_domain(host)

    for category, domains in KNOWN_DOMAINS.items():
        if registered_domain in domains:
            return category

    return "unknown"
