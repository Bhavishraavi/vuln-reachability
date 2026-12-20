from cryptography.hazmat.primitives import hashes


def hash_payload(payload: bytes) -> str:
    """Safe cryptographic hashing using SHA256 (never invoking vulnerable primitives)."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(payload)
    return digest.finalize().hex()
