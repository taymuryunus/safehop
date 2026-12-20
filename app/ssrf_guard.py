import ipaddress
import socket
from urllib.parse import urlparse


def _is_private_or_reserved(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    return (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def inspect_target_host(raw_url: str) -> tuple[bool, str | None]:
    candidate = (raw_url or "").strip()
    if not candidate:
        return False, "MISSING_HOST"

    if "://" not in candidate:
        candidate = "http://" + candidate

    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return False, "INVALID_HOST"

    try:
        port = parsed.port
    except ValueError:
        return False, "INVALID_PORT"

    if parsed.scheme.lower() not in {"http", "https"}:
        return False, "INVALID_SCHEME"

    if not host:
        return False, "MISSING_HOST"

    if parsed.username is not None or parsed.password is not None:
        return False, "URL_CREDENTIALS_NOT_ALLOWED"

    if port is not None and not (1 <= port <= 65535):
        return False, "INVALID_PORT"

    if (
        host in {"localhost", "localhost.localdomain"}
        or host.endswith(".local")
    ):
        return False, "SSRF_LOCAL_HOST"

    try:
        ip = ipaddress.ip_address(host.split("%")[0])
        if _is_private_or_reserved(str(ip)):
            return False, "SSRF_PRIVATE_IP"
        return True, None
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(
            host,
            port if port is not None else (
                443 if parsed.scheme.lower() == "https" else 80
            ),
            type=socket.SOCK_STREAM,
        )
    except (socket.gaierror, OSError):
        return False, "DNS_RESOLUTION_FAILED"

    if not infos:
        return False, "DNS_NO_ADDRESSES"

    for info in infos:
        sockaddr = info[4] if len(info) > 4 else None
        if not sockaddr:
            return False, "DNS_INVALID_ADDRESS"

        ip_str = str(sockaddr[0]).split("%")[0]

        try:
            if _is_private_or_reserved(ip_str):
                return False, "SSRF_RESOLVED_PRIVATE_IP"
        except ValueError:
            return False, "DNS_INVALID_ADDRESS"

    return True, None
