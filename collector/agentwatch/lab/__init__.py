"""The M3 search lab: OpenSearch, OpenSearch Dashboards and Vector.

The lab itself is Docker Compose configuration under ``lab/``. This package
holds the parts that are logic rather than configuration, so they can be
typed and tested:

* :mod:`agentwatch.lab.mapping`: the OpenSearch index template, generated from
  the event JSON Schema so the two cannot drift.
* :mod:`agentwatch.lab.dashboards`: the "Agent activity overview" dashboard as
  OpenSearch Dashboards saved objects, checked against the template.
* :mod:`agentwatch.lab.init`: per-lab passwords, TLS certificates and the
  security plugin's user file.
* :mod:`agentwatch.lab.client`: a small HTTPS client for OpenSearch and
  Dashboards that always verifies the lab CA.
* :mod:`agentwatch.lab.replay`: bulk-load event files for demos and tests.

See ``docs/lab.md`` and ADRs 0014 to 0016.
"""
