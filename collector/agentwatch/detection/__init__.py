"""Detection content tooling (milestone M4).

* :mod:`~agentwatch.detection.pipeline`: the pySigma processing pipeline.
* :mod:`~agentwatch.detection.ruleset`: load ``rules/`` and check rule metadata.
* :mod:`~agentwatch.detection.engine`: evaluate rules against event files with
  the pySigma SQLite backend (the test harness and ``agentwatch rules test``).
* :mod:`~agentwatch.detection.monitors`: OpenSearch Alerting monitors for
  correlation rules.
* :mod:`~agentwatch.detection.analytics`: scheduled first-seen analytics.
* :mod:`~agentwatch.detection.docs`: per-rule reference pages.
"""
