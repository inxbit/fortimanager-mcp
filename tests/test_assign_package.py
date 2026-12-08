"""assign_package adds to a package's installation targets (#150 item 1).

Measured on FortiManager 8.0.2: an update of a package's ``scope member``
replaces the whole list. Assigning ``fw1`` and ``fw2``, then ``fw3``, left
the package with ``fw3`` alone, and the answer said "assigned to 1
device(s)". These tests run the real client and pyfmg over a fake HTTP
layer that keeps the package's list the way that measurement shows: a read
returns it, an update replaces it.
"""

import json
from typing import Any

import pytest
import requests

from fortimanager_mcp.tools import policy_tools
from tests.appliance_wire import Wire, new_client

PKG_URL = "/pm/pkg/adom/root/branch_pkg"

FW1 = {"name": "fw1", "vdom": "root"}
FW2 = {"name": "fw2", "vdom": "root"}
FW3 = {"name": "fw3", "vdom": "root"}
BRANCHES = {"name": "branches"}  # a device group: no vdom


class PackageWire(Wire):
    """A ``Wire`` holding one package whose update replaces ``scope member``."""

    def __init__(self, scope_member: list[dict[str, Any]] | None) -> None:
        super().__init__()
        #: ``None``: the package has no ``scope member`` key at all.
        self.scope_member = scope_member
        #: The ``scope member`` each update sent, in order.
        self.writes: list[Any] = []
        #: (code, message) a read of the package answers instead of the package.
        self.read_fails: tuple[int, str] | None = None

    def package(self) -> dict[str, Any]:
        record: dict[str, Any] = {"name": "branch_pkg", "type": "pkg", "obj ver": 4}
        if self.scope_member is not None:
            record["scope member"] = self.scope_member
        return record

    def send(self, request: requests.PreparedRequest) -> requests.Response:
        call = json.loads(request.body or b"{}")
        params = call["params"][0]
        if params["url"] == PKG_URL:
            if call["method"] == "update":
                self.writes.append(params["data"]["scope member"])
                self.scope_member = params["data"]["scope member"]
                self.answers[PKG_URL] = (0, "OK", {"name": "branch_pkg"})
            elif self.read_fails is not None:
                self.answers[PKG_URL] = (*self.read_fails, None)
            else:
                self.answers[PKG_URL] = (0, "OK", self.package())
        return super().send(request)


@pytest.fixture
def package_wire(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Install a ``PackageWire`` built from the given ``scope member``."""

    def install(scope_member: list[dict[str, Any]] | None) -> PackageWire:
        wire = PackageWire(scope_member)
        monkeypatch.setattr(
            requests.adapters.HTTPAdapter,
            "send",
            lambda adapter, request, **kwargs: wire.send(request),
        )
        client = new_client("session")
        monkeypatch.setattr(policy_tools, "get_fmg_client", lambda: client)
        return wire

    return install


async def _assign(devices: list[dict[str, str]]) -> dict[str, Any]:
    return await policy_tools.assign_package(adom="root", package="branch_pkg", devices=devices)


def _package_calls(wire: PackageWire) -> list[tuple[str, str]]:
    return [call for call in wire.calls if call[1] == PKG_URL]


class TestAssignPackageAdds:
    @pytest.mark.asyncio
    async def test_a_second_assignment_keeps_the_first_targets(self, package_wire: Any) -> None:
        """The measured case: fw1 and fw2, then fw3."""
        wire = package_wire(None)

        first = await _assign([FW1, FW2])
        second = await _assign([FW3])

        assert wire.writes == [[FW1, FW2], [FW1, FW2, FW3]]
        assert wire.scope_member == [FW1, FW2, FW3]
        assert _package_calls(wire) == [
            ("get", PKG_URL),
            ("update", PKG_URL),
            ("get", PKG_URL),
            ("update", PKG_URL),
        ]
        assert first == {
            "status": "success",
            "message": "Package branch_pkg: 2 target(s) added, 2 in total",
            "added": [FW1, FW2],
            "targets": [FW1, FW2],
        }
        assert second == {
            "status": "success",
            "message": "Package branch_pkg: 1 target(s) added, 3 in total",
            "added": [FW3],
            "targets": [FW1, FW2, FW3],
        }

    @pytest.mark.asyncio
    async def test_a_target_already_present_is_not_doubled(self, package_wire: Any) -> None:
        wire = package_wire([FW1, FW2])

        result = await _assign([FW2, FW3, FW3])

        assert wire.writes == [[FW1, FW2, FW3]]
        assert result["added"] == [FW3]
        assert result["targets"] == [FW1, FW2, FW3]

    @pytest.mark.asyncio
    async def test_nothing_new_writes_nothing(self, package_wire: Any) -> None:
        wire = package_wire([FW1, FW2])

        result = await _assign([FW2])

        assert wire.writes == []
        assert _package_calls(wire) == [("get", PKG_URL)]
        assert result == {
            "status": "success",
            "message": "Package branch_pkg: every requested target is already assigned, "
            "nothing was written",
            "added": [],
            "targets": [FW1, FW2],
        }

    @pytest.mark.asyncio
    async def test_a_device_group_in_the_list_is_kept(self, package_wire: Any) -> None:
        wire = package_wire([BRANCHES, FW1])

        result = await _assign([FW3])

        assert wire.writes == [[BRANCHES, FW1, FW3]]
        assert result["targets"] == [BRANCHES, FW1, FW3]


class TestAssignPackageNeedsATarget:
    @pytest.mark.asyncio
    async def test_an_empty_list_is_refused_before_anything_is_sent(
        self, package_wire: Any
    ) -> None:
        """The package and its read would both answer, so the refusal is the
        only reason nothing is sent."""
        wire = package_wire([FW1, FW2])

        result = await _assign([])

        assert wire.calls == []
        assert result == {
            "status": "error",
            "message": "devices must name at least one target",
            "error_code": "validation_error",
        }


class TestAssignPackageReadFirst:
    @pytest.mark.asyncio
    async def test_a_failed_read_writes_nothing(self, package_wire: Any) -> None:
        wire = package_wire([FW1, FW2])
        wire.read_fails = (-3, "Object does not exist")

        result = await _assign([FW3])

        assert wire.writes == []
        assert _package_calls(wire) == [("get", PKG_URL)]
        assert result["status"] == "error"
        assert result["error_code"] == "not_found"
        assert result["message"].startswith(
            "Could not read the current targets of package branch_pkg, so nothing was assigned: "
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "scope_member",
        [
            {"name": "fw1", "vdom": "root"},
            [{"vdom": "root"}],
            ["fw1"],
            [{"name": "fw1", "vdom": 0}],
        ],
    )
    async def test_a_list_that_cannot_be_read_writes_nothing(
        self, package_wire: Any, scope_member: Any
    ) -> None:
        """Writing back a list the tool could not read would drop the entries
        it did not understand, since the update replaces the list."""
        wire = package_wire(scope_member)

        result = await _assign([FW3])

        assert wire.writes == []
        assert result["status"] == "error"
        assert result["error_code"] == "api_error"
        assert result["message"] == (
            "Could not read the current targets of package branch_pkg, so nothing was "
            "assigned: its scope member is not a list of named entries"
        )
