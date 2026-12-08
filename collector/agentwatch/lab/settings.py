"""Typed settings for the lab commands, read from ``lab/.env``.

``agentwatch lab init`` writes the three passwords; the URLs default to the
ports ``lab/docker-compose.yml`` publishes on loopback. Environment
variables of the same names override the file.
"""

from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class LabSettings(BaseSettings):
    """Lab connection settings.

    Attributes:
        opensearch_url: OpenSearch REST endpoint (HTTPS, verified with the lab CA).
        dashboards_url: OpenSearch Dashboards endpoint (HTTP on loopback).
        opensearch_admin_password: Password of ``admin`` (setup, status).
        agentwatch_writer_password: Password of ``agentwatch_writer`` (replay).
    """

    model_config = SettingsConfigDict(env_file_encoding="utf-8", extra="ignore")

    opensearch_url: str = "https://localhost:9200"
    dashboards_url: str = "http://localhost:5601"
    opensearch_admin_password: SecretStr
    agentwatch_writer_password: SecretStr


def load_lab_settings(env_file: Path) -> LabSettings:
    """Load settings from ``env_file`` and the environment.

    Args:
        env_file: Usually ``lab/.env``.

    Returns:
        The settings.

    Raises:
        pydantic.ValidationError: If a password is missing (run ``lab init``).
    """
    return LabSettings(_env_file=env_file)
