"""An entire module nobody imports for its behaviour any more."""

import subprocess


def import_legacy_dump(path: str) -> str:
    """UNREACHABLE: kept for reference after the migration finished."""
    return subprocess.run("cat " + path, shell=True, capture_output=True, text=True).stdout
