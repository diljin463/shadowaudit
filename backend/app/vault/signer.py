import base64
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

KEY_DIR = Path("keys")
PRIVATE_KEY_PATH = KEY_DIR / "shadowaudit_ed25519_private.pem"
PUBLIC_KEY_PATH = KEY_DIR / "shadowaudit_ed25519_public.pem"


def ensure_ed25519_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Loads or generates a persistent Ed25519 asymmetric keypair for the audit node."""
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    if PRIVATE_KEY_PATH.exists() and PUBLIC_KEY_PATH.exists():
        priv = serialization.load_pem_private_key(PRIVATE_KEY_PATH.read_bytes(), password=None)
        pub = serialization.load_pem_public_key(PUBLIC_KEY_PATH.read_bytes())
        return priv, pub  # type: ignore[return-value]

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    PRIVATE_KEY_PATH.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    PUBLIC_KEY_PATH.write_bytes(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return priv, pub


def sign_hex_digest(digest_hex: str) -> dict[str, str]:
    """Signs a SHA-256 hex string with Ed25519 and returns base64 signature + public PEM."""
    priv, _ = ensure_ed25519_keypair()
    sig = priv.sign(digest_hex.encode("utf-8"))
    return {
        "algorithm": "Ed25519",
        "signature_b64": base64.b64encode(sig).decode("ascii"),
        "public_key_pem": PUBLIC_KEY_PATH.read_text(encoding="utf-8"),
    }


def verify_hex_signature(digest_hex: str, signature_b64: str, public_key_pem: str) -> bool:
    """Independently verifies an Ed25519 signature over a SHA-256 hex digest."""
    try:
        pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        pub.verify(base64.b64decode(signature_b64), digest_hex.encode("utf-8"))  # type: ignore[union-attr]
        return True
    except Exception:
        return False