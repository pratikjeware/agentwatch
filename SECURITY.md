# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/pratikjeware/agentwatch/security/advisories/new).
Do not open a public issue for a security problem.

Include what you found, how to reproduce it, and the impact you expect. You
should get an acknowledgement within 7 days and a status update at least every
14 days until the report is resolved.

## Scope

In scope: the `agentwatch` package, collectors, hook logger, mcp-tap, scripts,
CI configuration and detection content (for example a rule that can be trivially
bypassed, or a parser that can be crashed by crafted telemetry).

Out of scope: the deliberately malicious, defanged components under `lab/`
(they are meant to misbehave inside the lab), and third-party agents or MCP
servers themselves.

## Supported versions

Until v1.0.0, only the latest commit on `main` receives fixes.
