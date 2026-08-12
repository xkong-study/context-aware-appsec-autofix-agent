import yaml


def parse_config(payload: str) -> dict:
    return yaml.load(payload)
