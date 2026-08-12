# Auto-Fix Policy

Auto-fix is permitted only for a bounded, deterministic transformation with a directly affected file and a reproducible verification command.

The agent must work in an isolated copy, produce a unified diff, restrict the patch to 100 lines, and pass compilation and tests. It must not automatically change production infrastructure, CI credentials, authentication design, authorization rules, cryptography, database queries, or secret-management code.

Unsupported or critical findings without an approved skill require human review and risk-acceptance guidance. Tool calls must be permission scoped and all decisions must retain evidence, selected skill, verification output, trace ID, latency, and policy result.
