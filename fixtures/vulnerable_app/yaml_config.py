import yaml


def parse_config(payload: str) -> dict:
    """REACHABLE: handle_request -> parse_config."""
    return yaml.load(payload)


def parse_vendor_manifest(payload: str) -> dict:
    """UNREACHABLE: the vendor integration was removed, the parser was not."""
    return yaml.load(payload)
