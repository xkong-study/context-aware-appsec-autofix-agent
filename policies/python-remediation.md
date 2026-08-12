# Python Remediation Standards

For subprocess findings, avoid `shell=True`. Convert a simple command string into an argument vector with `shlex.split`, set `shell=False`, and preserve existing timeout, check, capture, and text options. Refuse the rewrite if shell operators or application behavior cannot be validated.

For YAML findings, replace `yaml.load` with `yaml.safe_load` when custom object construction is not required. For vulnerable dependencies, use only a fixed version supplied by the SCA finding and require the existing test suite to pass.
