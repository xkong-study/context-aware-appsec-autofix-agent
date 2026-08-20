"""A small service with a mix of live and abandoned code.

The mix is the point. Every vulnerable pattern below is genuine, but only some
of them sit on a path anything can execute -- which is exactly the distinction
a scanner cannot make and the agent's triage exists to make for it.
"""

import subprocess

import yaml_config
import legacy_importer


def main() -> None:
    """CLI entrypoint."""
    print(handle_request({"command": "printf hello"}))


def handle_request(payload: dict) -> str:
    """Live request path: reachable from main."""
    if "command" in payload:
        return run_diagnostic(payload["command"])
    if "config" in payload:
        return str(yaml_config.parse_config(payload["config"]))
    return ""


def run_diagnostic(command: str) -> str:
    """REACHABLE: main -> handle_request -> run_diagnostic."""
    completed = subprocess.run(command, shell=True, check=True, capture_output=True, text=True)
    return completed.stdout


def rebuild_search_index(command: str) -> str:
    """UNREACHABLE: the batch job that called this was deleted in 2023.

    The shell=True pattern is just as real as the one above; nothing calls it.
    """
    completed = subprocess.run(command, shell=True, check=True, capture_output=True, text=True)
    return completed.stdout


def lookup_user(conn, username: str):
    """UNREACHABLE, and also never automatable: SQL string construction."""
    return conn.execute("SELECT * FROM users WHERE name = '" + username + "'")


if __name__ == "__main__":
    main()
