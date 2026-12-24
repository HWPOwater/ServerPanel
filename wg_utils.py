"""WireGuard Curve25519 key generation and secure password helpers."""

from __future__ import annotations

import base64
import secrets
import string
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


@dataclass(frozen=True)
class WireGuardKeyPair:
    private_key: str
    public_key: str


def generate_wg_keypair() -> WireGuardKeyPair:
    """Generate a valid WireGuard Curve25519 keypair encoded in base64."""
    private_obj = X25519PrivateKey.generate()
    public_obj = private_obj.public_key()

    private_bytes = private_obj.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = public_obj.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    return WireGuardKeyPair(
        private_key=base64.b64encode(private_bytes).decode("ascii"),
        public_key=base64.b64encode(public_bytes).decode("ascii"),
    )


def generate_password(length: int = 12) -> str:
    """Generate a strong, easy-to-read password without ambiguous characters."""
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    special = "!@#$%&*"
    all_chars = upper + lower + digits

    # Guarantee at least one of each category
    chars = [
        secrets.choice(upper),
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(digits),
        secrets.choice(special),
    ]
    remaining = max(0, length - len(chars))
    chars.extend(secrets.choice(all_chars) for _ in range(remaining))

    # Cryptographically secure shuffle
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)
