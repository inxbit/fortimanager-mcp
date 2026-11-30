"""A rejected login stops delete_firewall_policies_bulk at the first id.

The bulk delete sends one delete per id and goes on after a failed one, so
that one bad id does not stop the rest. With connect_on_demand every delete
connects first, so with credentials FortiManager rejects, ten ids meant ten
logins in one tool call, past FortiManager's default admin-lockout-threshold
of 3. The credentials are presented once per tool call, as for every other
tool (#107 did the same for create_service_tcp_udp).
"""

import pytest

from fortimanager_mcp.tools import policy_tools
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
async def test_a_rejected_login_is_presented_once(
    wire: Wire, auth: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    reject(wire, auth)
    client = new_client(auth)
    monkeypatch.setattr(policy_tools, "get_fmg_client", lambda: client)
    result = await policy_tools.delete_firewall_policies_bulk(
        adom="root", package="default", policyids=[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    )
    assert attempts(wire, auth) == 1
    assert result == {
        "status": "error",
        "deleted_count": 0,
        "deleted": [],
        "failed": [{"policyid": 1, "message": REFUSED[auth], "error_code": "authentication_error"}],
        "not_attempted": [2, 3, 4, 5, 6, 7, 8, 9, 10],
        "message": "Deleted 0 of 10 policies. The login failed, so the remaining 9 were not "
        "attempted: each would have logged in again with the same credentials.",
    }
    deletes = [url for method, url in wire.calls if method == "delete"]
    assert deletes == []


async def test_an_accepted_login_deletes_every_id(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A control: one login for the call, one delete per id, no new key."""
    client = new_client("session")
    monkeypatch.setattr(policy_tools, "get_fmg_client", lambda: client)
    result = await policy_tools.delete_firewall_policies_bulk(
        adom="root", package="default", policyids=[1, 2, 3]
    )
    assert wire.logins() == 1
    assert result == {
        "status": "success",
        "deleted_count": 3,
        "deleted": [1, 2, 3],
        "failed": [],
        "message": "Deleted 3 of 3 policies",
    }
