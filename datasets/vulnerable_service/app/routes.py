"""HTTP API entrypoints exposing request handlers."""

from fastapi import APIRouter

from app.services import auth, integrity, manifest, notifier, reporter

router = APIRouter()


@router.post("/ingest")
def ingest_config(raw_yaml: str):
    return manifest.parse_config(raw_yaml)


@router.post("/render")
def render_report(template_src: str, data: dict):
    return reporter.render_html(template_src, data)


@router.post("/auth/session")
def validate_session(token: str, public_key: str):
    return auth.verify_session(token, public_key)


@router.post("/notify")
def send_webhook(url: str, event: dict):
    return notifier.dispatch_webhook(url, event)


@router.get("/health/digest")
def health_digest(payload: bytes):
    return {"sha256": integrity.hash_payload(payload)}
