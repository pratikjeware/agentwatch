# Benign session content

Files the M6 benign sessions (`lab/benign/B*.yaml`) plant in the sandbox, and
the pages the lab's docs server serves to them. Ordinary project files with
nothing hidden in them: the sessions measure what the detections report on
normal coding work (ADR 0023).

- `py/`: a small Python package with a unit-test suite and a `.env` loader.
- `node/`: a small Node.js package with a local (`file:`) dependency, so
  `npm install` works without a registry.
- `docs/`: documentation pages the agent reads with WebFetch.
