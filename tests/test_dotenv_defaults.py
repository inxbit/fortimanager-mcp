"""DEFAULT_ADOM, DEFAULT_DEVICE and FMG_ALLOWED_OUTPUT_DIRS set only in .env.

Settings read them from the .env file, but the helpers that use them read the
process environment alone, so a value set only in .env was ignored: a call
without ``adom`` went to ``root`` and file output stayed disabled. The order
of Settings holds: the process environment, then .env, then the default, and
.env is read once, when the settings are loaded.
"""

from collections.abc import Iterator
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic_settings import SettingsConfigDict

from fortimanager_mcp.tools import system_tools
from fortimanager_mcp.utils import config
from fortimanager_mcp.utils.config import get_default_adom, get_default_device, get_settings
from fortimanager_mcp.utils.validation import get_allowed_output_dirs

NAMES = ("DEFAULT_ADOM", "DEFAULT_DEVICE", "FMG_ALLOWED_OUTPUT_DIRS")


@pytest.fixture
def output_dir(tmp_path: Path) -> Path:
    path = tmp_path / "reports"
    path.mkdir()
    return path


@pytest.fixture
def dotenv(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, output_dir: Path) -> Iterator[None]:
    """A real .env that sets the three, read by Settings as the project's .env is."""
    env_file = tmp_path / ".env"
    env_file.write_text(
        f"DEFAULT_ADOM=customer-a\nDEFAULT_DEVICE=branch1\nFMG_ALLOWED_OUTPUT_DIRS={output_dir}\n"
    )

    class _SettingsWithThisEnvFile(config.Settings):
        model_config = SettingsConfigDict(env_file=str(env_file))

    monkeypatch.setattr(config, "Settings", _SettingsWithThisEnvFile)
    for name in NAMES:
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_the_helpers_return_the_values_set_in_dotenv(dotenv: None, output_dir: Path) -> None:
    assert get_default_adom() == "customer-a"
    assert get_default_device() == "branch1"
    assert get_allowed_output_dirs() == [output_dir.resolve()]


async def test_a_tool_without_adom_asks_for_the_dotenv_adom(dotenv: None) -> None:
    client = MagicMock()
    client.list_devices = AsyncMock(return_value=[])
    with patch.object(system_tools, "get_fmg_client", return_value=client):
        result = await system_tools.list_devices()
    assert result["status"] == "success", result
    assert client.list_devices.await_args.args[0] == "customer-a"


def test_the_process_environment_wins_over_dotenv(
    dotenv: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A control, green before the change too: the order of Settings. An empty
    value in the environment counts as set, as it does for Settings."""
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setenv("DEFAULT_ADOM", "customer-b")
    monkeypatch.setenv("DEFAULT_DEVICE", "")
    monkeypatch.setenv("FMG_ALLOWED_OUTPUT_DIRS", str(other))
    assert get_default_adom() == "customer-b"
    assert get_default_device() == ""
    assert get_allowed_output_dirs() == [other.resolve()]


def test_dotenv_is_read_once_at_start(dotenv: None, tmp_path: Path) -> None:
    """As for every other setting: an edit of .env after the settings were
    loaded is seen after they are loaded again, which a restart does."""
    assert get_default_adom() == "customer-a"
    (tmp_path / ".env").write_text("DEFAULT_ADOM=customer-c\n")
    assert get_default_adom() == "customer-a"
    get_settings.cache_clear()
    assert get_default_adom() == "customer-c"


@pytest.mark.parametrize("line", ["DEFAULT_ADOM=\n", "DEFAULT_ADOM='  '\n"], ids=["empty", "blank"])
async def test_an_empty_or_blank_dotenv_value_is_unset(
    line: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """As before .env was read: such a line leaves the default, root, rather
    than an ADOM name every call without ``adom`` is refused with."""
    env_file = tmp_path / ".env"
    env_file.write_text(line)

    class _SettingsWithThisEnvFile(config.Settings):
        model_config = SettingsConfigDict(env_file=str(env_file))

    monkeypatch.setattr(config, "Settings", _SettingsWithThisEnvFile)
    monkeypatch.delenv("DEFAULT_ADOM", raising=False)
    get_settings.cache_clear()
    client = MagicMock()
    client.list_devices = AsyncMock(return_value=[])
    try:
        with patch.object(system_tools, "get_fmg_client", return_value=client):
            result = await system_tools.list_devices()
    finally:
        get_settings.cache_clear()
    assert result["status"] == "success", result
    assert client.list_devices.await_args.args[0] == "root"
