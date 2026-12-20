import requests


def dispatch_webhook(url: str, payload: dict) -> int:
    """Dispatch outbound webhook with TLS verification disabled."""
    resp = requests.post(url, json=payload, verify=False, timeout=5)
    return resp.status_code
