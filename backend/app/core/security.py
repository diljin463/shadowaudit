from urllib.parse import urlparse


def validate_audit_target(url: str, allow_external: bool = False) -> str:
    """Blocks SSRF attacks and restricts probes to localhost testbeds during dev mode."""
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Invalid URL scheme: only http and https are permitted.")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise ValueError("Invalid URL: missing hostname.")

    # Block cloud metadata and private LAN ranges
    blocked_prefixes = ("169.254.", "10.", "192.168.", "172.16.")
    if hostname.startswith(blocked_prefixes):
        raise ValueError(f"Blocked internal network target: {hostname}")

    if not allow_external and hostname not in ("127.0.0.1", "localhost"):
        raise ValueError(
            "External targets are locked in dev mode (ALLOW_EXTERNAL_TARGETS=false). "
            "Use http://127.0.0.1:8001 or http://127.0.0.1:8002."
        )

    return url