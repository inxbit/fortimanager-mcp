"""find_fortimanager_tool says when its list of tools is cut.

In dynamic mode the search lists at most 20 tools. For the categories with
more (device_config, policy, object, security_profile and
security_profile_advanced) ``count`` gave the full number and ``tools`` held
20, with nothing saying the rest were left out.
"""

from typing import Any

import pytest

from fortimanager_mcp import server


class _ToolCollector:
    """Captures the tool functions register_dynamic_tools registers."""

    def __init__(self) -> None:
        self.fns: dict[str, Any] = {}

    def tool(self) -> Any:
        def decorator(fn: Any) -> Any:
            self.fns[fn.__name__] = fn
            return fn

        return decorator


@pytest.fixture
def find_tool() -> Any:
    collector = _ToolCollector()
    server.register_dynamic_tools(collector)  # type: ignore[arg-type]
    return collector.fns["find_fortimanager_tool"]


async def test_a_cut_list_says_how_many_are_not_shown(find_tool: Any) -> None:
    result = await find_tool("policy")
    assert result["count"] == 27
    assert len(result["tools"]) == 20
    assert result["not_shown"] == 7
    assert result["note"] == (
        "Only 20 of the 27 matching tools are listed. A term that holds a category "
        "name, such as policy, lists that whole category again: search with another "
        "word of a tool's name, such as local or service, to list the others."
    )


async def test_a_list_that_fits_is_unchanged(find_tool: Any) -> None:
    """A control: 20 tools or fewer, no new key."""
    result = await find_tool("policy_sync")
    assert result["count"] == 2
    assert len(result["tools"]) == 2
    assert set(result) == {"found", "count", "tools", "usage"}


async def test_the_advice_of_the_note_lists_a_tool_left_out(find_tool: Any) -> None:
    """A control, green before the change too: what the note says holds. The
    full name of a tool left out of "policy" holds "policy" and lists that
    category again; "local", a word of its name, lists it."""
    left_out = "get_local_in_policy"
    assert left_out not in {t["name"] for t in (await find_tool("policy"))["tools"]}
    assert left_out not in {t["name"] for t in (await find_tool(left_out))["tools"]}
    assert left_out in {t["name"] for t in (await find_tool("local"))["tools"]}
