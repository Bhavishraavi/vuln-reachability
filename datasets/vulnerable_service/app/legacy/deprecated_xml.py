from lxml import etree


def legacy_parse_xml(raw_xml: bytes):
    """Unused XML parser helper unreachable from any FastAPI route or CLI."""
    return etree.fromstring(raw_xml)
