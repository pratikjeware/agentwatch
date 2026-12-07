"""Telemetry source parsers.

Each module turns one decoded JSON record from a sensor into an
:class:`~agentwatch.telemetry.Observation`, or ``None`` for record types the
collector does not use:

* :mod:`agentwatch.sources.eslogger`: Apple Endpoint Security via ``eslogger``
  (macOS 13 and later).
* :mod:`agentwatch.sources.tetragon`: Cilium Tetragon JSON export (Linux).

Parsers are pure functions of the record; they never read files or the clock.
"""
