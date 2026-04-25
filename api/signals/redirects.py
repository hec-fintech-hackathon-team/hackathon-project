"""Redirect chain depth signal - counts HTTP redirects."""

import httpx


async def score(url: str, **ctx) -> float:
    """
    Score based on redirect chain depth.

    0 redirects: 0.0
    1 redirect: 0.1
    2 redirects: 0.3
    3 redirects: 0.6
    >= 4 redirects: 1.0
    Timeout/error: 0.0
    """
    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            max_redirects=10,
            timeout=5.0
        ) as client:
            response = await client.get(url)
            depth = len(response.history)

        # Score based on redirect depth
        if depth == 0:
            return 0.0
        elif depth == 1:
            return 0.1
        elif depth == 2:
            return 0.3
        elif depth == 3:
            return 0.6
        else:
            return 1.0

    except Exception:
        return 0.0
