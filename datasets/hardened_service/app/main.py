"""Hardened API handlers enforcing safe library configurations."""

from fastapi import APIRouter
import jinja2
from lxml import etree
import requests
import yaml

router = APIRouter()


@router.post("/ingest")
def safe_ingest(raw_yaml: str) -> dict:
    return yaml.safe_load(raw_yaml)


@router.post("/render")
def safe_render(template_src: str, data: dict) -> str:
    env = jinja2.Environment(autoescape=True)
    return env.from_string(template_src).render(**data)


@router.post("/xml")
def safe_xml_parse(raw_xml: bytes):
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    return etree.fromstring(raw_xml, parser=parser)


@router.get("/fetch")
def safe_fetch(url: str) -> int:
    resp = requests.get(url, verify=True, timeout=5)
    return resp.status_code


def main():
    return safe_fetch("https://status.example.internal")
