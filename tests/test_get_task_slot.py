"""get_task frees the task slot of a task it reads in an end state.

A task started through the server holds one of TASK_CONCURRENCY_LIMIT slots
until it is seen to end, or for TASK_SLOT_TTL. Only wait_for_task freed it,
although several docstrings offer get_task beside it to follow a task: five
tasks followed with get_task to their end left all five slots held, and a
sixth start was refused with task_slots_exhausted for half an hour.
"""

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from fortimanager_mcp.tools import system_tools
from fortimanager_mcp.utils import task_guard
from fortimanager_mcp.utils.task_guard import TaskSlotsExhausted, in_flight, spawn_guarded


@pytest.fixture(autouse=True)
def _clean_slots() -> Any:
    task_guard._reset()
    yield
    task_guard._reset()


async def _start(task_id: int) -> None:
    async def submit() -> dict[str, Any]:
        return {"task": task_id}

    await spawn_guarded("execute_script_on_device", submit)


def _client(task: Any) -> MagicMock:
    client = MagicMock()
    client.get_task = AsyncMock(return_value=task)
    client.get_task_line = AsyncMock(return_value=[])
    return client


@pytest.mark.parametrize("state", [4, 8, 3, 7, 5, "done"])
async def test_an_ended_task_read_with_get_task_frees_its_slot(state: int | str) -> None:
    for task_id in (101, 102, 103, 104, 105):
        await _start(task_id)
    with pytest.raises(TaskSlotsExhausted):
        await _start(106)

    client = _client({"id": 0, "state": state})
    with patch.object(system_tools, "get_fmg_client", return_value=client):
        for task_id in (101, 102, 103, 104, 105):
            result = await system_tools.get_task(task_id)
            assert result["status"] == "success", result
    assert in_flight() == 0
    await _start(106)
    assert in_flight() == 1


@pytest.mark.parametrize("state", [0, 1, 2, 6, 9, 10])
async def test_a_task_not_ended_keeps_its_slot(state: int) -> None:
    """A control: pending, running, cancelling, aborting, to_continue and
    unknown are not end states."""
    await _start(101)
    client = _client({"id": 101, "state": state})
    with patch.object(system_tools, "get_fmg_client", return_value=client):
        result = await system_tools.get_task(101)
    assert result["status"] == "success", result
    assert in_flight() == 1


async def test_only_the_slot_of_the_task_read_is_freed() -> None:
    await _start(101)
    await _start(102)
    client = _client({"id": 101, "state": 4})
    with patch.object(system_tools, "get_fmg_client", return_value=client):
        await system_tools.get_task(101)
        await system_tools.get_task(101)
    assert [slot["task_id"] for slot in task_guard._SLOTS.values()] == [102]


async def test_the_slot_is_freed_when_the_lines_read_fails() -> None:
    """The state was read; a failed read of the task's lines after it does
    not keep the slot."""
    await _start(101)
    client = _client({"id": 101, "state": 4})
    client.get_task_line = AsyncMock(side_effect=RuntimeError("read timed out"))
    with patch.object(system_tools, "get_fmg_client", return_value=client):
        result = await system_tools.get_task(101, include_details=True)
    assert result["status"] == "error"
    assert in_flight() == 0


async def test_a_task_that_is_not_an_object_is_returned_as_before() -> None:
    await _start(101)
    client = _client([{"id": 101, "state": 4}])
    with patch.object(system_tools, "get_fmg_client", return_value=client):
        result = await system_tools.get_task(101)
    assert result == {"status": "success", "task": [{"id": 101, "state": 4}]}
    assert in_flight() == 1
