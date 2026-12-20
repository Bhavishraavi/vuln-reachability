import jwt


def verify_session(token: str, secret_or_key: str) -> dict:
    """Decode JWT without signature verification."""
    return jwt.decode(token, secret_or_key, options={"verify_signature": False})
