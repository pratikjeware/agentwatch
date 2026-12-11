"""pySigma plugin entry point: makes ``sigma convert -p agentwatch`` work.

pySigma discovers pipelines in the ``sigma.pipelines`` namespace package and
reads the ``pipelines`` mapping of each sub-package. The pipeline itself lives
in :mod:`agentwatch.detection.pipeline`; this module only registers it.
"""

from agentwatch.detection.pipeline import (
    OPENSEARCH_PIPELINE_NAME,
    PIPELINE_NAME,
    agentwatch_pipeline,
    opensearch_pipeline,
)

pipelines = {PIPELINE_NAME: agentwatch_pipeline, OPENSEARCH_PIPELINE_NAME: opensearch_pipeline}

__all__ = ["pipelines"]
