import subprocess


def run_diagnostic(command: str) -> str:
    completed = subprocess.run(command, shell=True, check=True, capture_output=True, text=True)
    return completed.stdout
