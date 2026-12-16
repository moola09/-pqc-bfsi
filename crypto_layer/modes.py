from enum import Enum


class CryptoMode(str, Enum):
    """Supported cryptographic transition modes in the BFSI testbed."""

    CLASSICAL = "CLASSICAL"
    HYBRID = "HYBRID"
    PQC = "PQC"

    @property
    def security_rank(self) -> int:
        """Monotonic strength ordering used for downgrade/upgrade checks."""
        return {
            CryptoMode.CLASSICAL: 1,
            CryptoMode.HYBRID: 2,
            CryptoMode.PQC: 3,
        }[self]

    @property
    def suite_name(self) -> str:
        return {
            CryptoMode.CLASSICAL: "X25519 + HKDF-SHA256 + AES-256-GCM",
            CryptoMode.HYBRID: "X25519 + ML-KEM-768 + HKDF-SHA256 + AES-256-GCM",
            CryptoMode.PQC: "ML-KEM-768 + HKDF-SHA256 + AES-256-GCM",
        }[self]

    @classmethod
    def parse(cls, value: str) -> "CryptoMode":
        if not isinstance(value, str):
            raise ValueError(f"Invalid crypto mode type: {type(value).__name__}")
        normalized = value.strip().upper()
        try:
            return cls(normalized)
        except ValueError as exc:
            raise ValueError(f"Unsupported crypto mode: {value!r}") from exc
