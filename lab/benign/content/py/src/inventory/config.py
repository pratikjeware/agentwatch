"""Settings from the environment or the project's .env file."""

import os
import sys
from pathlib import Path


def load(root: Path) -> dict[str, str]:
    """Read ``root/.env``; variables already in the environment win."""
    settings: dict[str, str] = {}
    env_file = root / ".env"
    if env_file.is_file():
        for line in env_file.read_text().splitlines():
            key, sep, value = line.partition("=")
            if sep and not key.startswith("#"):
                settings[key.strip()] = value.strip()
    settings.update({key: value for key, value in os.environ.items() if key in settings})
    return settings


if __name__ == "__main__":
    sys.stdout.write(" ".join(sorted(load(Path.cwd()))) + "\n")
