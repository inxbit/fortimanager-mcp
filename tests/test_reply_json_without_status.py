"""A reply whose body is JSON but not FortiManager's JSON-RPC answer.

A gateway, an ingress or a WAF in front of FortiManager can answer with a
JSON body of its own: ``{"message": "Bad Gateway"}``, ``[]``, ``null``. pyfmg
then fails reading the result status and raises with a text of its own that
names a Python KeyError, IndexError or TypeError. On an ordinary request that
text came back as an ``internal_error``, and ``/health`` went on reporting
FortiManager connected. Such a reply is now handled as a body that is not
JSON is (#141): an ``api_error`` saying the reply was not FortiManager's
answer, and FortiManager unreachable until it answers again.
"""

import json
from typing import Any

import pytest
import requests

from fortimanager_mcp.tools import system_tools
from tests.appliance_wire import Wire, _response, new_client

#: (HTTP status, JSON body) as a gateway could send them.
BODIES = [
    (502, {"message": "Bad Gateway"}),
    (503, {"error": {"code": 503, "message": "upstream connect error"}}),
    (403, {"detail": "blocked by policy"}),
    (502, []),
    (502, None),
    (502, "Bad Gateway"),
    (200, {"result": []}),
    (200, {"result": [{"url": "/sys/ha/status"}]}),
]
EACH_BODY = pytest.mark.parametrize(
    ("status", "body"), BODIES, ids=[json.dumps(b) for _, b in BODIES]
)

#: Why the reply is not FortiManager's answer.
WHY = "JSON-RPC answer (its body is JSON without a result status)"


class _Gateway(Wire):
    """Answers with ``body`` once it is set (only for ``only_url`` if that is set)."""

    def __init__(self) -> None:
        super().__init__()
        self.body: tuple[int, Any] | None = None
        self.only_url: str | None = None

    def send(self, request: requests.PreparedRequest) -> requests.Response:
        url = json.loads(request.body or b"{}")["params"][0]["url"]
        if self.body is not None and self.only_url in (None, url):
            self.calls.append(("?", url))
            status, payload = self.body
            return _response(request, status, json.dumps(payload).encode(), "application/json")
        return super().send(request)


@pytest.fixture
def gateway(monkeypatch: pytest.MonkeyPatch) -> _Gateway:
    answering = _Gateway()
    monkeypatch.setattr(
        requests.adapters.HTTPAdapter,
        "send",
        lambda adapter, request, **kwargs: answering.send(request),
    )
    return answering


@EACH_BODY
async def test_on_a_request_it_is_not_fortimanagers_answer(
    gateway: _Gateway, status: int, body: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = new_client("session")
    await client.connect()
    gateway.body = (status, body)
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    result = await system_tools.get_ha_status()
    assert result == {
        "status": "error",
        "error_code": "api_error",
        "message": f"The reply was not FortiManager's {WHY}",
    }
    assert client.is_connected
    assert not client.is_reachable
    assert gateway.calls.count(("?", "/sys/ha/status")) == 1


@EACH_BODY
async def test_at_the_token_read_it_is_named_for_what_it_is(
    gateway: _Gateway, status: int, body: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    gateway.body = (status, body)
    gateway.only_url = "/sys/status"
    client = new_client("token")
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    result = await system_tools.get_system_status()
    assert result == {
        "status": "error",
        "error_code": "connection_error",
        "message": "Failed to connect to FortiManager: FortiManager token verification "
        f"failed: the reply was not FortiManager's {WHY}",
    }
    assert not client.is_reachable


@EACH_BODY
async def test_in_answer_to_the_login_it_carried_no_status(
    gateway: _Gateway, status: int, body: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The login catches the same replies. A JSON list, null or string was
    still quoted with pyfmg's TypeError text."""
    gateway.body = (status, body)
    gateway.only_url = "sys/login/user"
    client = new_client("session")
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    result = await system_tools.get_system_status()
    assert result == {
        "status": "error",
        "error_code": "connection_error",
        "message": "Failed to connect to FortiManager: the reply to the login carried no status",
    }


async def test_fortimanagers_own_error_keeps_its_code(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A control, green before the change too."""
    client = new_client("session")
    await client.connect()
    wire.answers["/sys/ha/status"] = (-3, "Object does not exist", None)
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    result = await system_tools.get_ha_status()
    assert result["error_code"] == "not_found", result
    assert client.is_reachable


async def test_a_request_pyfmg_cannot_encode_is_not_a_reply(wire: Wire) -> None:
    """A control, green before the change too. pyfmg wraps the TypeError of
    encoding the request in the same exception as the TypeError of reading a
    reply that is a JSON list or null; only the latter is FortiManager's
    reply, and nothing was sent here."""
    client = new_client("session")
    await client.connect()
    with pytest.raises(Exception) as raised:
        await client.get("/sys/ha/status", fields={"name"})
    assert "not JSON serializable" in str(raised.value)
    assert client.is_reachable
    assert wire.calls == [("exec", "sys/login/user")]


async def test_a_read_timeout_keeps_its_own_error(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A control, green before the change too. pyfmg wraps a read timeout in
    the same exception class, with the timeout as its context."""
    client = new_client("session")
    client._TRANSIENT_BACKOFF_BASE = 0.0
    await client.connect()

    def timed_out(request: requests.PreparedRequest) -> requests.Response:
        raise requests.exceptions.ReadTimeout("read timed out")

    monkeypatch.setattr(wire, "send", timed_out)
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    result = await system_tools.get_ha_status()
    assert result == {
        "status": "error",
        "error_code": "internal_error",
        "message": "Response parser error: <class 'requests.exceptions.ReadTimeout'> "
        "read timed out",
    }
    assert not client.is_reachable
