import yaml


def parse_config(raw_yaml: str) -> dict:
    """Unsafe YAML deserialization reachable via POST /ingest."""
    return yaml.load(raw_yaml, Loader=yaml.FullLoader)
