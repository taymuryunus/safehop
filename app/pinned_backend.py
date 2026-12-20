import ipaddress
import socket

import anyio
import httpcore

from httpcore._backends.anyio import AnyIOBackend


class PinnedIPBackend(httpcore.AsyncNetworkBackend):
    """
    DNS sonuçlarını doğrular ve TCP bağlantısını
    doğrulanan IP adresine kurar.

    HTTP Core, TLS aşamasında orijinal hostname'i
    kullanmaya devam eder.
    """

    def __init__(self):
        self.backend = AnyIOBackend()

    @staticmethod
    def _is_safe_ip(ip_string: str) -> bool:
        try:
            ip = ipaddress.ip_address(ip_string.split("%")[0])
            return ip.is_global
        except ValueError:
            return False

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ):
        try:
            # IP literal ise doğrudan doğrula.
            try:
                ip = ipaddress.ip_address(host.split("%")[0])
                addresses = [str(ip)]
            except ValueError:
                with anyio.fail_after(timeout):
                    infos = await anyio.to_thread.run_sync(
                        lambda: socket.getaddrinfo(
                            host,
                            port,
                            type=socket.SOCK_STREAM,
                        ),
                        abandon_on_cancel=True,
                    )

                addresses = []

                for info in infos:
                    sockaddr = info[4]

                    if not sockaddr:
                        raise OSError("DNS geçersiz adres döndürdü.")

                    ip_string = str(sockaddr[0]).split("%")[0]

                    if not self._is_safe_ip(ip_string):
                        raise OSError(
                            "SSRF engeli: DNS özel veya global olmayan IP döndürdü."
                        )

                    if ip_string not in addresses:
                        addresses.append(ip_string)

            if not addresses:
                raise OSError("DNS adres döndürmedi.")

            for ip_string in addresses:
                if not self._is_safe_ip(ip_string):
                    raise OSError("SSRF engeli: Güvensiz IP adresi.")

            last_error = None

            for ip_string in addresses:
                try:
                    return await self.backend.connect_tcp(
                        host=ip_string,
                        port=port,
                        timeout=timeout,
                        local_address=local_address,
                        socket_options=socket_options,
                    )
                except (httpcore.NetworkError, httpcore.ConnectTimeout) as exc:
                    last_error = exc

            if last_error:
                raise last_error

            raise OSError("TCP bağlantısı kurulamadı.")

        except TimeoutError as exc:
            raise httpcore.ConnectTimeout(
                "DNS çözümleme zaman aşımına uğradı."
            ) from exc
        except OSError as exc:
            raise httpcore.ConnectError(str(exc)) from exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options=None,
    ):
        return await self.backend.connect_unix_socket(
            path=path,
            timeout=timeout,
            socket_options=socket_options,
        )
