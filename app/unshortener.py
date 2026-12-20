from urllib.parse import urljoin

import httpx

from app.config import get_settings
from app.schemas import HopRecord
from app.ssrf_guard import inspect_target_host
from app.pinned_backend import PinnedIPBackend


async def resolve_redirect_chain(
    start_url: str,
) -> tuple[str | None, list[HopRecord], str | None]:

    settings = get_settings()
    current_url = start_url
    hops: list[HopRecord] = []
    seen_urls: set[str] = set()

    timeout = httpx.Timeout(settings.request_timeout_seconds)

    headers = {
        "User-Agent": f"{settings.app_name}/1.0 (link-analyzer)",
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    }

    # HTTPX TLS ve HTTP işleme katmanını koru.
    # TCP bağlantılarını doğrulanmış IP'ye sabitle.
    transport = httpx.AsyncHTTPTransport(trust_env=False)
    transport._pool._network_backend = PinnedIPBackend()

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        headers=headers,
        transport=transport,
        trust_env=False,
    ) as client:

        for step in range(1, settings.max_redirects + 1):

            if current_url in seen_urls:
                return current_url, hops, "Yönlendirme döngüsü tespit edildi."

            seen_urls.add(current_url)

            allowed, reason = inspect_target_host(current_url)

            if not allowed:
                return (
                    current_url,
                    hops,
                    f"SSRF koruması isteği engelledi: {reason}",
                )

            try:
                async with client.stream("GET", current_url) as response:
                    status_code = response.status_code
                    location = response.headers.get("location")

            except httpx.TimeoutException:
                return current_url, hops, "İstek zaman aşımına uğradı."

            except httpx.HTTPError as exc:
                return (
                    current_url,
                    hops,
                    f"HTTP bağlantı hatası: {exc.__class__.__name__}",
                )

            hops.append(
                HopRecord(
                    step=step,
                    url=current_url,
                    status_code=status_code,
                    location=location,
                )
            )

            if status_code in (301, 302, 303, 307, 308) and location:
                current_url = urljoin(current_url, location)
                continue

            return current_url, hops, None

    return (
        current_url,
        hops,
        f"Maksimum yönlendirme sınırı ({settings.max_redirects}) aşıldı.",
    )
