"""DEFAULT_ADOM, DEFAULT_DEVICE and FMG_ALLOWED_OUTPUT_DIRS set only in .env.

Settings read them from the .env file, but the helpers that use them read the
process environment alone, so a value set only in .env was ignored: a call
without ``adom`` went to ``root`` and file output stayed disabled. The order
of Settings holds: the process environment, then .env, then the default, and
.env is read once, when the settings are loaded. An empty or blank value
counts as unset in either source.
"""

from collections.abc import Iterator
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic_settings import SettingsConfigDict

from fortimanager_mcp.tools import system_tools
from fortimanager_mcp.utils import config
from fortimanager_mcp.utils.config import get_default_adom, get_default_device, get_settings
from fortimanager_mcp.utils.validation import ValidationError, get_allowed_output_dirs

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
    """The order of Settings: a value in the process environment wins over
    .env. An empty one counts as unset there, so .env applies to it."""
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setenv("DEFAULT_ADOM", "customer-b")
    monkeypatch.setenv("DEFAULT_DEVICE", "")
    monkeypatch.setenv("FMG_ALLOWED_OUTPUT_DIRS", str(other))
    assert get_default_adom() == "customer-b"
    assert get_default_device() == "branch1"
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


#: (value in the process environment, value in .env, where the value comes
#: from). None: the name is not set there; "A" and "B": a value of its own in
#: .env and in the process environment. An empty or blank value counts as
#: unset in either source, so the next one applies: the process environment,
#: then .env, then the default.
SOURCES = [
    (None, None, "default"),
    (None, "", "default"),
    (None, "  ", "default"),
    (None, "A", "dotenv"),
    ("", None, "default"),
    ("", "", "default"),
    ("", "  ", "default"),
    ("", "A", "dotenv"),
    ("  ", None, "default"),
    ("  ", "", "default"),
    ("  ", "  ", "default"),
    ("  ", "A", "dotenv"),
    ("B", None, "env"),
    ("B", "", "env"),
    ("B", "  ", "env"),
    ("B", "A", "env"),
]


def _source_id(case: tuple[str | None, str | None, str]) -> str:
    def shown(value: str | None) -> str:
        return {None: "unset", "": "empty", "  ": "blank"}.get(value, "set")

    return f"env-{shown(case[0])}-dotenv-{shown(case[1])}"


def _read(name: str) -> str | list[Path] | None:
    """What the helper for ``name`` gives; None for no output directory."""
    if name == "DEFAULT_ADOM":
        return get_default_adom()
    if name == "DEFAULT_DEVICE":
        return get_default_device()
    try:
        return get_allowed_output_dirs()
    except ValidationError:
        return None


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("case", SOURCES, ids=[_source_id(c) for c in SOURCES])
def test_an_empty_or_blank_value_is_unset_in_either_source(
    name: str,
    case: tuple[str | None, str | None, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Both sources behave the same: an empty or blank value is no value,
    in the process environment as in .env. The environment is set before
    the settings are loaded, as at a start."""
    env, dotenv_value, winner = case
    dir_a = tmp_path / "from-dotenv"
    dir_b = tmp_path / "from-env"
    dir_a.mkdir()
    dir_b.mkdir()
    values = {
        "DEFAULT_ADOM": ("customer-a", "customer-b", "root"),
        "DEFAULT_DEVICE": ("branch1", "branch2", ""),
        "FMG_ALLOWED_OUTPUT_DIRS": (str(dir_a), str(dir_b), None),
    }[name]
    env_file = tmp_path / ".env"
    if dotenv_value is None:
        env_file.write_text("")
    else:
        env_file.write_text(f"{name}='{values[0] if dotenv_value == 'A' else dotenv_value}'\n")

    class _SettingsWithThisEnvFile(config.Settings):
        model_config = SettingsConfigDict(env_file=str(env_file))

    monkeypatch.setattr(config, "Settings", _SettingsWithThisEnvFile)
    for other in NAMES:
        monkeypatch.delenv(other, raising=False)
    if env is not None:
        monkeypatch.setenv(name, values[1] if env == "B" else env)
    get_settings.cache_clear()

    expected = {"dotenv": values[0], "env": values[1], "default": values[2]}[winner]
    if name == "FMG_ALLOWED_OUTPUT_DIRS" and expected is not None:
        assert _read(name) == [Path(expected).resolve()]
    else:
        assert _read(name) == expected


@pytest.mark.parametrize("blank", ["", "  "], ids=["empty", "blank"])
async def test_a_tool_without_adom_skips_an_empty_or_blank_process_value(
    blank: str, dotenv: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DEFAULT_ADOM empty or blank in the process environment, customer-a in
    .env: the call goes to customer-a. Before, it was refused ("ADOM name
    cannot be empty")."""
    monkeypatch.setenv("DEFAULT_ADOM", blank)
    get_settings.cache_clear()
    client = MagicMock()
    client.list_devices = AsyncMock(return_value=[])
    with patch.object(system_tools, "get_fmg_client", return_value=client):
        result = await system_tools.list_devices()
    assert result["status"] == "success", result
    assert client.list_devices.await_args.args[0] == "customer-a"
