import ipaddress
import os
import socket
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443, 8080, 8443, 1010, 1011, 1012}

class UnsafeTargetError(ValueError):
    """Raised when a URL must not be scanned."""


def _allow_private() -> bool:
    # Only for testing against your own local server (Phase 9).
    return os.getenv("ALLOW_PRIVATE_TARGETS", "false").lower() == "true"


def _is_blocked(ip_text: str) -> bool:
    ip = ipaddress.ip_address(ip_text.split("%")[0])
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (not ip.is_global) or ip.is_multicast


def validate_url(raw_url: str) -> dict:
    raw_url = raw_url.strip()
    if "://" not in raw_url:
        raw_url = "https://" + raw_url

    parsed = urlparse(raw_url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise UnsafeTargetError("Only http and https URLs can be scanned.")

    host = parsed.hostname
    if not host:
        raise UnsafeTargetError("The URL has no host name.")
    if parsed.username or parsed.password:
        raise UnsafeTargetError("URLs containing credentials are not allowed.")

    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        raise UnsafeTargetError("The URL has an invalid port.")
    if port not in ALLOWED_PORTS:
        raise UnsafeTargetError(f"Port {port} is not allowed.")

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise UnsafeTargetError("The host name could not be resolved.")

    ips = sorted({info[4][0] for info in infos})
    if not _allow_private():
        for ip in ips:
            if _is_blocked(ip):
                raise UnsafeTargetError(
                    "This address is private or internal and cannot be scanned."
                )

    return {"url": parsed.geturl(), "host": host, "port": port, "ips": ips}