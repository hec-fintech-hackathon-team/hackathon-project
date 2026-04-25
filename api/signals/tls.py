"""TLS certificate age signal - checks how old the SSL certificate is."""

import asyncio
import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse


async def score(url: str, **ctx) -> float:
    """
    Score based on TLS certificate age.

    < 7 days: 1.0 (very new cert, suspicious)
    7-29 days: 0.6
    >= 30 days: 0.0 (established cert)
    SSL failure: 0.5
    """
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        port = parsed.port or 443

        if not hostname:
            return 0.5

        def _get_cert() -> dict:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=3) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    return ssock.getpeercert()

        cert = await asyncio.to_thread(_get_cert)

        if not cert or "notBefore" not in cert:
            return 0.5

        # Parse notBefore date
        not_before_str = cert["notBefore"]
        not_before = datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z")
        not_before = not_before.replace(tzinfo=timezone.utc)

        # Calculate certificate age in days
        now = datetime.now(timezone.utc)
        cert_age_days = (now - not_before).days

        # Score based on age
        if cert_age_days < 7:
            return 1.0
        elif cert_age_days < 30:
            return 0.6
        else:
            return 0.0

    except Exception:
        return 0.5
