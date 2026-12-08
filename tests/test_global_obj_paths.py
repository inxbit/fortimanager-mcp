"""Object-database, workspace and script paths for the Global ADOM.

The Global ADOM has its own branch of the tree: ``obj_base()`` in
``utils/validation.py`` gives ``global`` for it and ``adom/{adom}`` for
every other ADOM. Its docstring records the evidence, measured read-only
on FortiManager 8.0.2: ``/pm/config/global/obj/firewall/address`` and
``.../service/custom`` answer, and ``/pm/config/adom/global/obj/...`` is
refused with -11. That every other object table takes the same form is
assumed, not measured.

Every request below reaches a fake pyFMG under the real client. Each verb
answers success, so a tool that stops before sending would send nothing
and fail the comparison. An ordinary ADOM is the control: its path is the
one it always had.
"""

from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from fortimanager_mcp.api.client import FortiManagerClient
from fortimanager_mcp.tools import object_tools, script_tools, system_tools
from fortimanager_mcp.tools import security_profile_advanced_tools as adv
from fortimanager_mcp.utils import adom_locks, task_guard
from fortimanager_mcp.utils.config import get_settings

VERBS = ("get", "add", "set", "update", "delete", "execute")

#: (adom given, object base it must reach)
ADOMS = [
    ("global", "/pm/config/global/obj/"),
    ("Global", "/pm/config/global/obj/"),
    ("root", "/pm/config/adom/root/obj/"),
]


def _answer_everything(fmg: MagicMock) -> None:
    for verb in VERBS:
        getattr(fmg, verb).return_value = (0, {})


def _sent(fmg: MagicMock) -> list[tuple[str, str]]:
    """(verb, url) of every request the fake received, the version probe aside."""
    return [
        (verb, call.args[0])
        for verb in VERBS
        for call in getattr(fmg, verb).call_args_list
        if call.args and call.args[0] != "/sys/status"
    ]


# (client method, arguments after adom, verb, path below the object base)
FIREWALL_AND_PROFILE_METHODS: list[tuple[str, tuple[Any, ...], str, str]] = [
    ("list_addresses", (), "get", "firewall/address"),
    ("get_address", ("h1",), "get", "firewall/address/h1"),
    ("create_address", ({"name": "h1"},), "add", "firewall/address"),
    ("update_address", ("h1", {"comment": "c"}), "update", "firewall/address/h1"),
    ("delete_address", ("h1",), "delete", "firewall/address/h1"),
    ("list_address_groups", (), "get", "firewall/addrgrp"),
    ("get_address_group", ("g1",), "get", "firewall/addrgrp/g1"),
    ("create_address_group", ({"name": "g1"},), "add", "firewall/addrgrp"),
    ("update_address_group", ("g1", {"comment": "c"}), "update", "firewall/addrgrp/g1"),
    ("delete_address_group", ("g1",), "delete", "firewall/addrgrp/g1"),
    ("list_services", (), "get", "firewall/service/custom"),
    ("get_service", ("s1",), "get", "firewall/service/custom/s1"),
    ("create_service", ({"name": "s1"},), "add", "firewall/service/custom"),
    ("update_service", ("s1", {"comment": "c"}), "update", "firewall/service/custom/s1"),
    ("delete_service", ("s1",), "delete", "firewall/service/custom/s1"),
    ("list_service_groups", (), "get", "firewall/service/group"),
    ("get_service_group", ("sg1",), "get", "firewall/service/group/sg1"),
    ("create_service_group", ({"name": "sg1"},), "add", "firewall/service/group"),
    ("update_service_group", ("sg1", {"comment": "c"}), "update", "firewall/service/group/sg1"),
    ("delete_service_group", ("sg1",), "delete", "firewall/service/group/sg1"),
    ("list_ips_sensors", (), "get", "ips/sensor"),
    ("get_ips_sensor", ("sensor1",), "get", "ips/sensor/sensor1"),
    ("create_ips_sensor", ({"name": "sensor1"},), "add", "ips/sensor"),
    ("update_ips_sensor", ("sensor1", {"comment": "c"}), "update", "ips/sensor/sensor1"),
    ("delete_ips_sensor", ("sensor1",), "delete", "ips/sensor/sensor1"),
    ("list_ips_sensor_entries", ("sensor1",), "get", "ips/sensor/sensor1/entries"),
    ("add_ips_sensor_entry", ("sensor1", {"action": "pass"}), "add", "ips/sensor/sensor1/entries"),
    ("delete_ips_sensor_entry", ("sensor1", 2), "delete", "ips/sensor/sensor1/entries/2"),
    ("list_ssl_ssh_profiles", (), "get", "firewall/ssl-ssh-profile"),
    ("get_ssl_ssh_profile", ("p1",), "get", "firewall/ssl-ssh-profile/p1"),
    ("create_ssl_ssh_profile", ({"name": "p1"},), "add", "firewall/ssl-ssh-profile"),
    ("update_ssl_ssh_profile", ("p1", {"comment": "c"}), "update", "firewall/ssl-ssh-profile/p1"),
    ("delete_ssl_ssh_profile", ("p1",), "delete", "firewall/ssl-ssh-profile/p1"),
    ("get_profile_group", ("pg1",), "get", "firewall/profile-group/pg1"),
    ("list_dlp_profiles", (), "get", "dlp/profile"),
    ("get_dlp_profile", ("d1",), "get", "dlp/profile/d1"),
    ("create_dlp_profile", ({"name": "d1"},), "add", "dlp/profile"),
    ("update_dlp_profile", ("d1", {"comment": "c"}), "update", "dlp/profile/d1"),
    ("delete_dlp_profile", ("d1",), "delete", "dlp/profile/d1"),
    ("list_waf_profiles", (), "get", "waf/profile"),
    ("get_waf_profile", ("w1",), "get", "waf/profile/w1"),
    ("create_waf_profile", ({"name": "w1"},), "add", "waf/profile"),
    ("update_waf_profile", ("w1", {"comment": "c"}), "update", "waf/profile/w1"),
    ("delete_waf_profile", ("w1",), "delete", "waf/profile/w1"),
]


class TestFirewallObjectsAndProfiles:
    """Addresses, address groups, services, service groups and the IPS,
    SSL/SSH, profile-group, DLP and WAF tables. The changelog entry for #82
    named IPS, SSL/SSH, DLP and WAF as fixed for Global, but their client
    methods built ``adom/{adom}`` themselves."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("adom", "base"), ADOMS)
    @pytest.mark.parametrize(("method", "args", "verb", "tail"), FIREWALL_AND_PROFILE_METHODS)
    async def test_client_method_reaches_the_object_base(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        method: str,
        args: tuple[Any, ...],
        verb: str,
        tail: str,
        adom: str,
        base: str,
    ) -> None:
        _answer_everything(mock_fmg_instance)

        await getattr(mock_client, method)(adom, *args)

        assert _sent(mock_fmg_instance) == [(verb, base + tail)]

    # The twelve tools of the report (#150 item 2), through the tool itself.
    @pytest.mark.asyncio
    @pytest.mark.parametrize(("adom", "base"), ADOMS)
    @pytest.mark.parametrize(
        ("module", "tool", "kwargs", "verb", "tail"),
        [
            (object_tools, "list_addresses", {}, "get", "firewall/address"),
            (object_tools, "get_address", {"name": "h1"}, "get", "firewall/address/h1"),
            (
                object_tools,
                "create_address_host",
                {"name": "h1", "ip": "192.0.2.10"},
                "add",
                "firewall/address",
            ),
            (object_tools, "delete_address", {"name": "h1"}, "delete", "firewall/address/h1"),
            (object_tools, "list_address_groups", {}, "get", "firewall/addrgrp"),
            (object_tools, "list_services", {}, "get", "firewall/service/custom"),
            (object_tools, "list_service_groups", {}, "get", "firewall/service/group"),
            (adv, "list_ips_sensors", {}, "get", "ips/sensor"),
            (adv, "get_ips_sensor", {"name": "default"}, "get", "ips/sensor/default"),
            (adv, "list_ssl_ssh_profiles", {}, "get", "firewall/ssl-ssh-profile"),
            (adv, "list_dlp_profiles", {}, "get", "dlp/profile"),
            (adv, "list_waf_profiles", {}, "get", "waf/profile"),
        ],
    )
    async def test_tool_reaches_the_object_base(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        module: Any,
        tool: str,
        kwargs: dict[str, Any],
        verb: str,
        tail: str,
        adom: str,
        base: str,
    ) -> None:
        _answer_everything(mock_fmg_instance)

        with patch.object(module, "get_fmg_client", return_value=mock_client):
            await getattr(module, tool)(adom=adom, **kwargs)

        assert _sent(mock_fmg_instance) == [(verb, base + tail)]


class TestOtherObjectTables:
    """CLI templates and template groups, metadata variables, and scripts
    on FortiManager 7.6 and later, where they live in the object database."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("adom", "base"), ADOMS)
    @pytest.mark.parametrize(
        ("method", "args", "verb", "tail"),
        [
            ("list_cli_template_groups", (), "get", "cli/template-group"),
            ("list_cli_templates", (), "get", "cli/template"),
            ("get_cli_template", ("t1",), "get", "cli/template/t1"),
            ("get_cli_template_group", ("tg1",), "get", "cli/template-group/tg1"),
            ("create_cli_template_group", ({"name": "tg1"},), "add", "cli/template-group"),
            ("delete_cli_template_group", ("tg1",), "delete", "cli/template-group/tg1"),
            ("get_metadata_variables", (), "get", "fmg/variable"),
            (
                "add_metadata_mapping",
                ("v1", "fw1", "root", "x"),
                "add",
                "fmg/variable/v1/dynamic_mapping",
            ),
            (
                "update_metadata_mapping",
                ("v1", "fw1", "root", "x"),
                "update",
                "fmg/variable/v1/dynamic_mapping/fw1/root",
            ),
        ],
    )
    async def test_client_method_reaches_the_object_base(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        method: str,
        args: tuple[Any, ...],
        verb: str,
        tail: str,
        adom: str,
        base: str,
    ) -> None:
        _answer_everything(mock_fmg_instance)

        await getattr(mock_client, method)(adom, *args)

        assert _sent(mock_fmg_instance) == [(verb, base + tail)]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("adom", "base"), ADOMS)
    @pytest.mark.parametrize(
        ("method", "args", "verb", "tail"),
        [
            ("list_scripts", (), "get", "fmg/script"),
            ("get_script", ("s1",), "get", "fmg/script/s1"),
            (
                "create_script",
                ({"name": "s1", "content": "get system status"},),
                "add",
                "fmg/script",
            ),
            ("update_script", ("s1", {"desc": "d"}), "update", "fmg/script/s1"),
            ("delete_script", ("s1",), "delete", "fmg/script/s1"),
        ],
    )
    async def test_script_on_7_6_reaches_the_object_base(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        method: str,
        args: tuple[Any, ...],
        verb: str,
        tail: str,
        adom: str,
        base: str,
    ) -> None:
        """The fake answers the version probe with 7.6, so the /pm/config
        branch runs. The older /dvmdb branch is pinned in
        ``TestScriptPaths``."""
        _answer_everything(mock_fmg_instance)
        mock_fmg_instance.get.side_effect = lambda url, **_: (
            (0, {"Version": "v7.6.5-build3653"}) if url == "/sys/status" else (0, {})
        )

        await getattr(mock_client, method)(adom, *args)

        assert _sent(mock_fmg_instance) == [(verb, base + tail)]


#: (adom given, the /dvmdb base its workspace and script requests must reach)
DVMDB_BASES = [
    ("global", "/dvmdb/global/"),
    ("Global", "/dvmdb/global/"),
    ("GLOBAL", "/dvmdb/global/"),
    ("root", "/dvmdb/adom/root/"),
]


class TestWorkspace:
    """Lock, unlock and commit of the Global ADOM use FNDN's
    ``/dvmdb/global/workspace/...``, as pyFMG's own lock helpers do. The
    maintainer measured read-only on 8.0.2 that
    ``/dvmdb/adom/global/workspace/lockinfo`` answers -11. The writes below
    were not sent to an appliance."""

    @pytest.fixture(autouse=True)
    def _no_tracked_locks(self) -> Any:
        adom_locks._reset()
        yield
        adom_locks._reset()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("adom", "base"), DVMDB_BASES)
    @pytest.mark.parametrize(
        ("method", "tail"),
        [
            ("lock_adom", "workspace/lock"),
            ("unlock_adom", "workspace/unlock"),
            ("commit_adom", "workspace/commit"),
        ],
    )
    async def test_client_method_reaches_the_workspace(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        method: str,
        tail: str,
        adom: str,
        base: str,
    ) -> None:
        _answer_everything(mock_fmg_instance)

        await getattr(mock_client, method)(adom)

        assert _sent(mock_fmg_instance) == [("execute", base + tail)]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("adom", "base"), DVMDB_BASES)
    async def test_the_tools_and_the_release_at_shutdown(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        adom: str,
        base: str,
    ) -> None:
        _answer_everything(mock_fmg_instance)

        with patch.object(system_tools, "get_fmg_client", return_value=mock_client):
            assert (await system_tools.lock_adom(adom=adom))["status"] == "success"
            assert (await system_tools.commit_adom(adom=adom))["status"] == "success"
            assert (await system_tools.unlock_adom(adom=adom))["status"] == "success"
            assert (await system_tools.lock_adom(adom=adom))["status"] == "success"
        await adom_locks.release_held_locks(mock_client)

        assert _sent(mock_fmg_instance) == [
            ("execute", base + "workspace/lock"),
            ("execute", base + "workspace/commit"),
            ("execute", base + "workspace/unlock"),
            ("execute", base + "workspace/lock"),
            ("execute", base + "workspace/unlock"),
        ]


class TestScriptPaths:
    """A script run of the Global ADOM goes to FNDN's
    ``/dvmdb/global/script/execute``, and before 7.6 the script itself is
    ``/dvmdb/global/script/<name>``, so a screen before 7.6 reads the script
    from the same branch the run executes from. Both Global forms are in
    FortiManager's API metadata as the Ansible collection publishes it. No
    Global script request was sent to an appliance."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("adom", "base"), DVMDB_BASES)
    async def test_run_reaches_the_dvmdb_base(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        adom: str,
        base: str,
    ) -> None:
        _answer_everything(mock_fmg_instance)

        await mock_client.execute_script(adom, "s1", scope=[{"name": "fw1", "vdom": "global"}])

        assert _sent(mock_fmg_instance) == [("execute", base + "script/execute")]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("adom", "base"), DVMDB_BASES)
    @pytest.mark.parametrize(
        ("method", "args", "verb", "tail"),
        [
            ("list_scripts", (), "get", "script"),
            ("get_script", ("s1",), "get", "script/s1"),
            (
                "create_script",
                ({"name": "s1", "content": "get system status"},),
                "add",
                "script",
            ),
            ("update_script", ("s1", {"desc": "d"}), "update", "script/s1"),
            ("delete_script", ("s1",), "delete", "script/s1"),
        ],
    )
    async def test_script_before_7_6_reaches_the_dvmdb_base(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        method: str,
        args: tuple[Any, ...],
        verb: str,
        tail: str,
        adom: str,
        base: str,
    ) -> None:
        _answer_everything(mock_fmg_instance)
        mock_fmg_instance.get.side_effect = lambda url, **_: (
            (0, {"Version": "v7.4.3-build2487"}) if url == "/sys/status" else (0, {})
        )

        await getattr(mock_client, method)(adom, *args)

        assert _sent(mock_fmg_instance) == [(verb, base + tail)]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("adom", "base"), DVMDB_BASES)
    @pytest.mark.parametrize(
        ("tool", "kwargs", "tail"),
        [
            ("get_script_log_latest", {}, "script/log/latest"),
            ("get_script_log_summary", {}, "script/log/summary"),
            ("get_script_log_output", {"log_id": 5011}, "script/log/output/logid/5011"),
        ],
    )
    async def test_log_without_a_device_reaches_the_dvmdb_base(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        tool: str,
        kwargs: dict[str, Any],
        tail: str,
        adom: str,
        base: str,
    ) -> None:
        """The metadata gives these three a Global form. The forms with a
        device have none there, so a Global read with ``device`` keeps
        ``/dvmdb/adom/<adom>/...`` and is not pinned here."""
        _answer_everything(mock_fmg_instance)

        with patch.object(script_tools, "get_fmg_client", return_value=mock_client):
            result = await getattr(script_tools, tool)(adom=adom, **kwargs)

        assert "error" not in result
        assert _sent(mock_fmg_instance) == [("get", base + tail)]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("tool", "kwargs", "path"),
        [
            ("get_script_log_latest", {}, "/dvmdb/adom/root/script/log/latest/device/fw1"),
            ("get_script_log_summary", {}, "/dvmdb/adom/root/script/log/summary/device/fw1"),
            (
                "get_script_log_output",
                {"log_id": 5011},
                "/dvmdb/adom/root/script/log/output/device/fw1/logid/5011",
            ),
        ],
    )
    async def test_log_with_a_device_in_an_ordinary_adom(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        tool: str,
        kwargs: dict[str, Any],
        path: str,
    ) -> None:
        _answer_everything(mock_fmg_instance)

        with patch.object(script_tools, "get_fmg_client", return_value=mock_client):
            result = await getattr(script_tools, tool)(adom="root", device="fw1", **kwargs)

        assert "error" not in result
        assert _sent(mock_fmg_instance) == [("get", path)]


# (tool, arguments besides adom and script)
SCRIPT_RUN_TOOLS: list[tuple[str, dict[str, Any]]] = [
    ("execute_script_on_device", {"device": "fw1"}),
    ("execute_script_on_devices", {"devices": ["fw1", "fw2"]}),
    ("execute_script_on_device_group", {"group": "branches"}),
    ("execute_script_on_package", {"package": "default"}),
]


class TestGlobalScriptRunWithTheScreen:
    """The safety screen reads a Global script from the Global branch
    (``/pm/config/global/obj/fmg/script/<name>`` on 7.6 and later,
    ``/dvmdb/global/script/<name>`` before), and the run goes to
    ``/dvmdb/global/script/execute`` with the same name. This shows the
    requests only: that FortiManager runs the script the screen read was
    not measured."""

    @pytest.fixture(autouse=True)
    def _fresh_settings_and_slots(self) -> Any:
        get_settings.cache_clear()
        task_guard._reset()
        yield
        get_settings.cache_clear()
        task_guard._reset()

    @staticmethod
    def _answer_a_clean_script_and_a_task(fmg: MagicMock, version: str) -> None:
        _answer_everything(fmg)
        fmg.get.side_effect = lambda url, **_: (
            (0, {"Version": version})
            if url == "/sys/status"
            else (0, {"name": "s1", "type": "cli", "target": 1, "content": "get system status"})
        )
        fmg.execute.return_value = (0, {"task": 501})

    @staticmethod
    def _every_request(fmg: MagicMock) -> list[tuple[str, str]]:
        """(verb, url) of every request, the version read included."""
        return [
            (verb, call.args[0]) for verb in VERBS for call in getattr(fmg, verb).call_args_list
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("adom", ["global", "Global", "GLOBAL"])
    @pytest.mark.parametrize(
        ("version", "screened_at"),
        [
            ("v7.6.5-build3653", "/pm/config/global/obj/fmg/script/s1"),
            ("v7.4.3-build2487", "/dvmdb/global/script/s1"),
        ],
    )
    @pytest.mark.parametrize(("tool", "kwargs"), SCRIPT_RUN_TOOLS)
    async def test_with_the_screen_on_the_run_follows_the_screened_read(
        self,
        monkeypatch: pytest.MonkeyPatch,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        tool: str,
        kwargs: dict[str, Any],
        version: str,
        screened_at: str,
        adom: str,
    ) -> None:
        """The screen reads the script from the Global branch, and the run
        names that script on the Global branch."""
        monkeypatch.setenv("FMG_SCRIPT_SAFETY", "strict")
        self._answer_a_clean_script_and_a_task(mock_fmg_instance, version)

        with patch.object(script_tools, "get_fmg_client", return_value=mock_client):
            result = await getattr(script_tools, tool)(adom=adom, script="s1", **kwargs)

        assert result["success"] is True
        assert self._every_request(mock_fmg_instance) == [
            ("get", "/sys/status"),
            ("get", screened_at),
            ("execute", "/dvmdb/global/script/execute"),
        ]
        assert mock_fmg_instance.execute.call_args.kwargs["script"] == "s1"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("version", "safety", "expected"),
        [
            (
                "v7.4.3-build2487",
                "strict",
                [
                    ("get", "/sys/status"),
                    ("get", "/dvmdb/global/script/s1"),
                    ("execute", "/dvmdb/global/script/execute"),
                ],
            ),
            (
                "not a version",
                "strict",
                [
                    ("get", "/sys/status"),
                    ("get", "/dvmdb/global/script/s1"),
                    ("execute", "/dvmdb/global/script/execute"),
                ],
            ),
            ("v7.4.3-build2487", "disabled", [("execute", "/dvmdb/global/script/execute")]),
            ("v7.6.5-build3653", "disabled", [("execute", "/dvmdb/global/script/execute")]),
        ],
    )
    @pytest.mark.parametrize(("tool", "kwargs"), SCRIPT_RUN_TOOLS)
    async def test_an_unread_version_and_the_screen_off_reach_the_global_branch(
        self,
        monkeypatch: pytest.MonkeyPatch,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        tool: str,
        kwargs: dict[str, Any],
        version: str,
        safety: str,
        expected: list[tuple[str, str]],
    ) -> None:
        monkeypatch.setenv("FMG_SCRIPT_SAFETY", safety)
        self._answer_a_clean_script_and_a_task(mock_fmg_instance, version)

        with patch.object(script_tools, "get_fmg_client", return_value=mock_client):
            result = await getattr(script_tools, tool)(adom="global", script="s1", **kwargs)

        assert result["success"] is True
        assert self._every_request(mock_fmg_instance) == expected

    @pytest.mark.asyncio
    @pytest.mark.parametrize(("tool", "kwargs"), SCRIPT_RUN_TOOLS)
    async def test_a_run_in_an_ordinary_adom_is_sent(
        self,
        monkeypatch: pytest.MonkeyPatch,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        tool: str,
        kwargs: dict[str, Any],
    ) -> None:
        """The control: the same call in ``root`` on 7.6 is screened and run."""
        monkeypatch.setenv("FMG_SCRIPT_SAFETY", "strict")
        self._answer_a_clean_script_and_a_task(mock_fmg_instance, "v7.6.5-build3653")

        with patch.object(script_tools, "get_fmg_client", return_value=mock_client):
            result = await getattr(script_tools, tool)(adom="root", script="s1", **kwargs)

        assert result["success"] is True
        assert _sent(mock_fmg_instance) == [
            ("get", "/pm/config/adom/root/obj/fmg/script/s1"),
            ("execute", "/dvmdb/adom/root/script/execute"),
        ]
