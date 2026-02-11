"""
Configuration for SuricataMCP.

Settings can be overridden via environment variables prefixed with SURICATA_MCP_:
  SURICATA_MCP_SURICATA_DIR=/usr/bin
  SURICATA_MCP_SURICATA_EXE=suricata
  SURICATA_MCP_RULES_FILE=/var/lib/suricata/rules/suricata.rules

Or by creating a .env file in the project root.
"""

import platform
from pathlib import Path

from pydantic_settings import BaseSettings


def _default_suricata_dir() -> str:
    if platform.system() == "Windows":
        return r"C:\Program Files\Suricata"
    return "/usr/bin"


def _default_suricata_exe() -> str:
    if platform.system() == "Windows":
        return "suricata.exe"
    return "suricata"


def _default_rules_file() -> str:
    if platform.system() == "Windows":
        return r"C:\Program Files\Suricata\rules\suricata.rules"
    return "/var/lib/suricata/rules/suricata.rules"


class Settings(BaseSettings):
    """SuricataMCP configuration."""

    suricata_dir: str = _default_suricata_dir()
    suricata_exe: str = _default_suricata_exe()
    rules_file: str = _default_rules_file()

    # Suricata config file (used with -c flag)
    suricata_config: str = "/etc/suricata/suricata.yaml"

    # Max timeout for suricata commands (seconds)
    command_timeout: int = 300

    model_config = {"env_prefix": "SURICATA_MCP_", "env_file": ".env", "extra": "ignore"}


settings = Settings()
