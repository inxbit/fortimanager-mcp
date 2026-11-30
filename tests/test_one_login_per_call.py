"""Rejected credentials are presented once per tool call, in the tools whose
reads swallowed every error.

get_device_bgp_status makes three live reads and add_model_device looks up
the device, its serial, a saved blueprint or every object an inline one
names, each through a helper that caught every error and went on. With
connect_on_demand each read connects first, so with credentials FortiManager
rejects, one call logged in 3 to 17 times, past FortiManager's default
admin-lockout-threshold of 3. Those helpers let an authentication error
through now, as the protocol probe of create_service_tcp_udp does (#107).
"""

import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
import requests

from fortimanager_mcp.tools import dvm_tools, sdwan_tools
from fortimanager_mcp.utils.errors import AuthenticationError, ResourceNotFoundError
from tests.appliance_wire import AUTH, Wire, new_client

BOTH = pytest.mark.parametrize("auth", list(AUTH))

#: What a tool answers for the rejection, per mode (tests/test_rejected_login.py).
REFUSED = {
    "session": "Login failed - invalid credentials",
    "token": "FortiManager token verification failed: No permission for the resource",
}


def reject(wire: Wire, auth: str) -> None:
    """Make FortiManager reject the credentials of ``auth``."""
    if auth == "session":
        wire.login = (-22, "Login fail")
    else:
        wire.answers["/sys/status"] = (-11, "No permission for the resource", None)


def attempts(wire: Wire, auth: str) -> int:
    """Requests that presented the credentials."""
    return wire.logins() if auth == "session" else wire.calls.count(("get", "/sys/status"))


@BOTH
async def test_get_device_bgp_status(
    wire: Wire, auth: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    reject(wire, auth)
    client = new_client(auth)
    monkeypatch.setattr(sdwan_tools, "get_fmg_client", lambda: client)
    result = await sdwan_tools.get_device_bgp_status(adom="root", device="fw1")
    assert attempts(wire, auth) == 1
    assert result == {"error": REFUSED[auth], "error_code": "authentication_error"}


#: add_model_device arguments per case, beside adom, name and serial_number.
MODEL_DEVICE: dict[str, dict[str, Any]] = {
    "no blueprint": {},
    "inline blueprint": {
        "device_blueprint": {
            "pkg": "branch_pkg",
            "template-group": "branch_templates",
            "templates": ["branch_tpl1", "branch_tpl2"],
            "cliprofs": ["branch_cli"],
            "dev-group": ["emea_spokes"],
        }
    },
    "saved blueprint": {"device_blueprint": "branch_bp"},
    "saved blueprint, confirm": {"device_blueprint": "branch_bp", "confirm": True},
}


@BOTH
@pytest.mark.parametrize("case", list(MODEL_DEVICE))
async def test_add_model_device(
    wire: Wire, auth: str, case: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without confirm, a saved blueprint that could not be read was a
    confirmation_required; the reason it could not be read is the answer."""
    reject(wire, auth)
    client = new_client(auth)
    monkeypatch.setattr(dvm_tools, "get_fmg_client", lambda: client)
    result = await dvm_tools.add_model_device(
        adom="root", name="branch9", serial_number="FGVM020000123459", **MODEL_DEVICE[case]
    )
    assert attempts(wire, auth) == 1
    assert result == {
        "status": "error",
        "message": REFUSED[auth],
        "error_code": "authentication_error",
    }


@BOTH
@pytest.mark.parametrize(
    "call",
    [
        lambda: sdwan_tools.get_device_bgp_status(adom="root", device="fw1"),
        lambda: dvm_tools.add_model_device(
            adom="root",
            name="branch9",
            serial_number="FGVM020000123459",
            device_blueprint="branch_bp",
            confirm=True,
        ),
    ],
    ids=["get_device_bgp_status", "add_model_device"],
)
async def test_an_accepted_login_is_presented_once(
    wire: Wire, auth: str, call: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A control, green before the change too."""
    client = new_client(auth)
    monkeypatch.setattr(sdwan_tools, "get_fmg_client", lambda: client)
    monkeypatch.setattr(dvm_tools, "get_fmg_client", lambda: client)
    await call()
    assert attempts(wire, auth) == 1


async def test_a_rejected_login_at_the_add_is_not_followed_by_a_lookup() -> None:
    """After a failed add, the tool looks the device up to say whether the
    add left one behind. After an authentication error that lookup would
    present the same credentials again, so it is not made."""
    client = MagicMock()
    client.get = AsyncMock(side_effect=ResourceNotFoundError("Object does not exist"))
    client.get_device = AsyncMock(side_effect=ResourceNotFoundError("Object does not exist"))
    client.list_devices = AsyncMock(return_value=[])
    client.add_device = AsyncMock(side_effect=AuthenticationError("Login failed", code=-22))
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(dvm_tools, "get_fmg_client", lambda: client)
        result = await dvm_tools.add_model_device(
            adom="root", name="branch9", serial_number="FGVM020000123459"
        )
    assert result["error_code"] == "authentication_error", result
    assert "partially_created" not in result
    assert "device_present" not in result
    assert client.get_device.await_count == 1


class _SessionEndsAfter(Wire):
    """A token that FortiManager accepts until ``url`` is read, and rejects
    from then on: every request answers -11, and so does the verification
    read of the new connect. With an API token a -11 makes the client
    connect again once."""

    def __init__(self, url: str) -> None:
        super().__init__()
        self.url = url
        self.ended = False

    def send(self, request: requests.PreparedRequest) -> requests.Response:
        url = json.loads(request.body or b"{}")["params"][0]["url"]
        if self.ended and url != "/sys/status":
            self.answers[url] = (-11, "No permission for the resource", None)
        response = super().send(request)
        if url == self.url:
            self.ended = True
            self.answers["/sys/status"] = (-11, "No permission for the resource", None)
        return response


def _answer_with(monkeypatch: pytest.MonkeyPatch, wire: Wire) -> None:
    monkeypatch.setattr(
        requests.adapters.HTTPAdapter, "send", lambda adapter, request, **kwargs: wire.send(request)
    )


async def test_diagnose_ipsec_tunnel_stops_at_a_rejected_login_after_the_first_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rejected login on the first read already ended the call. One after
    it left each later read to log in again, and each failure only marked
    its source unverified."""
    gateway = "/pm/config/device/fw1/vdom/root/vpn/ipsec/phase1-interface/HUB1"
    wire = _SessionEndsAfter(gateway)
    wire.answers[gateway] = (0, "OK", {"name": "HUB1", "interface": "port1"})
    _answer_with(monkeypatch, wire)
    client = new_client("token")
    monkeypatch.setattr(sdwan_tools, "get_fmg_client", lambda: client)
    result = await sdwan_tools.diagnose_ipsec_tunnel(
        device="fw1", tunnel="HUB1", adom="root", hub_device="hub1"
    )
    # The first verification read was accepted, the second one rejected.
    assert wire.calls.count(("get", "/sys/status")) == 2
    assert result == {"error": REFUSED["token"], "error_code": "authentication_error"}


async def test_add_model_device_stops_at_a_rejected_login_after_the_first_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The serial lookup, the add and the lookup after the failed add each
    logged in again."""
    wire = _SessionEndsAfter("/dvmdb/adom/root/device/branch9")
    _answer_with(monkeypatch, wire)
    client = new_client("token")
    monkeypatch.setattr(dvm_tools, "get_fmg_client", lambda: client)
    result = await dvm_tools.add_model_device(
        adom="root", name="branch9", serial_number="FGVM020000123459"
    )
    assert wire.calls.count(("get", "/sys/status")) == 2
    assert result == {
        "status": "error",
        "message": REFUSED["token"],
        "error_code": "authentication_error",
    }


#: The add of a model device with a saved blueprint runs as task 77, which
#: ends in error with one failed step.
ADD_TASK = "/task/task/77"


def _add_answers(wire: Wire) -> None:
    wire.answers["/dvmdb/adom/root/device/branch9"] = (-3, "Object does not exist", None)
    wire.answers["/dvmdb/adom/root/device"] = (0, "OK", [])
    wire.answers["/pm/config/adom/root/obj/fmg/device/blueprint/branch_bp"] = (
        0,
        "OK",
        {"name": "branch_bp"},
    )
    wire.answers["/dvm/cmd/add/device"] = (0, "OK", {"taskid": 77})
    wire.answers[ADD_TASK] = (
        0,
        "OK",
        {
            "id": 77,
            "state": "error",
            "line": [
                {
                    "history": [
                        {
                            "state": 5,
                            "detail": "2026-11-30 10:00:00:Pre-run CLI template "
                            "[branch_cli] error: example",
                        }
                    ]
                }
            ],
        },
    )


async def test_a_rejected_login_after_a_failed_add_task_keeps_the_task_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The add was sent and its task failed. The lookup after it, which says
    whether the add left a device behind, meets a rejected login: what that
    lookup would have said is unknown, and the answer about the task stays."""
    wire = _SessionEndsAfter(ADD_TASK)
    _add_answers(wire)
    _answer_with(monkeypatch, wire)
    client = new_client("token")
    monkeypatch.setattr(dvm_tools, "get_fmg_client", lambda: client)
    result = await dvm_tools.add_model_device(
        adom="root",
        name="branch9",
        serial_number="FGVM020000123459",
        device_blueprint="branch_bp",
        confirm=True,
    )
    # Accepted once, rejected once at the lookup, and nothing after it.
    assert wire.calls.count(("get", "/sys/status")) == 2
    assert result == {
        "status": "error",
        "error_code": "model_device_task_failed",
        "task_id": 77,
        "task_state": "error",
        "task_errors": ["Pre-run CLI template [branch_cli] error: example"],
        "partially_created": False,
        "message": "Adding model device branch9 did not complete cleanly",
    }


async def test_a_rejected_login_after_a_failed_add_keeps_the_add_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The add was sent and FortiManager answered it with an error. The
    lookup after it meets a rejected login: the answer is the add's error,
    and the rejection does not escape the tool."""
    wire = _SessionEndsAfter("/dvm/cmd/add/device")
    _add_answers(wire)
    wire.answers["/dvm/cmd/add/device"] = (-1, "Internal error", None)
    _answer_with(monkeypatch, wire)
    client = new_client("token")
    monkeypatch.setattr(dvm_tools, "get_fmg_client", lambda: client)
    result = await dvm_tools.add_model_device(
        adom="root", name="branch9", serial_number="FGVM020000123459"
    )
    assert wire.calls.count(("get", "/sys/status")) == 2
    assert result == {
        "status": "error",
        "error_code": "api_error",
        "message": "Internal server error occurred",
    }
