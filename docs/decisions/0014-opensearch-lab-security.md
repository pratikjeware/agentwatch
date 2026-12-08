# 0014. Lab security: own CA and users, loopback only, no demo configuration

- **Status:** accepted
- **Date:** 2026-12-08

## Context

README M3 asks for `lab/docker-compose.yml` with "OpenSearch (single node,
security plugin with local admin password from `.env`), OpenSearch
Dashboards, Vector". The quickest way to get that is the image's demo
security configuration, which `OPENSEARCH_INITIAL_ADMIN_PASSWORD` triggers.
Checked on `opensearchproject/opensearch:3.10.1` (2026-12-08), the demo
configuration:

- installs certificates whose private keys ship in every copy of the image
  (`esnode-key.pem`, `kirk-key.pem`), so they authenticate nothing;
- creates demo users with well-known passwords besides `admin`
  (`kibanaserver:kibanaserver`, `kibanaro`, `logstash`, `readall`,
  `snapshotrestore`, `anomalyadmin`);
- sets `plugins.security.allow_unsafe_democertificates: true`.

AGENTS.md A.1.4 says the project must not introduce the weaknesses it
studies, and AgentWatch's own threat model lists credential theft from the
developer's machine. A lab that any local process can log in to with
`kibanaserver:kibanaserver` contradicts that.

## Decision

1. **Never install the demo configuration** (`DISABLE_INSTALL_DEMO_CONFIG=true`).
   The security plugin is configured from files under
   `lab/opensearch/security/` plus a generated `internal_users.yml`, loaded on
   first start (`allow_default_init_securityindex`).
2. **A per-checkout CA.** `agentwatch lab init` creates a lab CA (RSA 3072,
   10 years) and one node certificate for `opensearch`, `localhost` and
   `127.0.0.1` (825 days, server and client auth) with the `openssl` command
   line, using only options that OpenSSL and LibreSSL share. The CA key stays
   in `lab/.state/certs/` (`0600`, directory `0700`) and is never mounted.
   Mounted files are `0644` because the containers run as other uids; the
   `0700` directory keeps other local users out.
3. **Three users, three random passwords.** `lab init` writes `lab/.env`
   (`0600`, git-ignored) with `secrets.token_urlsafe(24)` passwords for
   `admin` (setup, Dashboards login), `kibanaserver` (the Dashboards server)
   and `agentwatch_writer` (ingest). Hashes come from the plugin's own
   `hash.sh` run in the pinned image with `--network none`; the password
   reaches it through the environment, never a command line.
4. **Least privilege for ingest.** `agentwatch_writer` may only create and
   index into `agentwatch-events-*` and `agentwatch-deadletter-*`, plus
   `cluster_monitor` for Vector's health check. It cannot read events.
5. **Verification everywhere, no off switch.** Vector, Dashboards and the
   `agentwatch lab` client verify the chain and the host name against the lab
   CA. The client has no option to disable verification.
6. **Loopback only.** OpenSearch and Dashboards publish on `127.0.0.1`;
   Vector publishes nothing. Dashboards is served over plain HTTP on
   loopback, so its session cookie is not `Secure`. Serving Dashboards over
   TLS would need the browser to trust the lab CA, a manual step per machine
   for no gain on a loopback-only, single-user lab.
7. **Container hardening:** images pinned by multi-arch digest,
   `no-new-privileges`, Vector read-only with all capabilities dropped and
   running as the host user. Multitenancy and the security audit log are off
   (one user, local demo).

## Consequences

- `make lab-up` needs `openssl` and Docker on the host, both present on
  macOS and Linux.
- Passwords live in OpenSearch's security index after the first start.
  Changing `lab/.env` later does nothing until `make lab-reset`; `lab init`
  refuses the one inconsistent state it can detect (a user file without the
  `.env` it was made from).
- The lab is not a production deployment: one node, no snapshots, admin used
  for Dashboards. The end-to-end tests (`tests/e2e`) check the properties
  above on every CI run: demo credentials get 401, the writer gets 403 on
  reads and on other indices.
