import ipaddress
import socket
from urllib.parse import urlparse


def _is_private_or_reserved(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    return (
        addr.is_private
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

    parsed = urlparse(candidate)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "MISSING_HOST"

    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        return False, "SSRF_LOCAL_HOST"

    try:
        if _is_private_or_reserved(host):
            return False, "SSRF_PRIVATE_IP"
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return True, None

    for info in infos:
        sockaddr = info[4] if len(info) > 4 else None
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%")[0]
        try:
            if _is_private_or_reserved(ip_str):
                return False, "SSRF_RESOLVED_PRIVATE_IP"
        except ValueError:
            continue

    return True, None
