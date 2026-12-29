"""Redirect chain validation — every hop must be in scope."""
from urllib.parse import urlparse


def validate_redirect_chain(urls: list[str], validator) -> tuple[bool, str]:
    """Validate each URL in a redirect chain.

    Args:
        urls: list of URLs in the chain (including initial + all redirects)
        validator: object with .is_in_scope(hostname) method

    Returns:
        (ok, reason). If any hop fails → False.
    """
    if not urls:
        return True, "empty chain"

    for i, url in enumerate(urls):
        try:
            host = urlparse(url).hostname or ""
        except Exception as e:
            return False, f"hop {i}: invalid URL ({type(e).__name__})"
        if not host:
            return False, f"hop {i}: no host in URL"
        if not validator.is_in_scope(host):
            return False, f"hop {i}: out of scope ({host})"
    return True, "all hops in scope"
