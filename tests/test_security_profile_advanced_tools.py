"""Tests for security_profile_advanced_tools module."""

from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from fortimanager_mcp.tools import security_profile_advanced_tools as spat


class TestIpsSensorTools:
    """Test IPS sensor tools."""

    @pytest.mark.asyncio
    async def test_list_ips_sensors_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test listing IPS sensors."""
        mock_fmg_instance.get.return_value = (
            0,
            [{"name": "default"}, {"name": "Custom-IPS"}],
        )

        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.list_ips_sensors(adom="root")

        assert result["status"] == "success"
        assert result["count"] == 2
        url = mock_fmg_instance.get.call_args.args[0]
        assert url == "/pm/config/adom/root/obj/ips/sensor"

    @pytest.mark.asyncio
    async def test_list_ips_sensors_not_connected(self) -> None:
        """Test listing IPS sensors when client is not connected."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=None,
        ):
            result = await spat.list_ips_sensors(adom="root")

        assert result["status"] == "error"
        assert "message" in result

    @pytest.mark.asyncio
    async def test_get_ips_sensor_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test getting a specific IPS sensor."""
        mock_fmg_instance.get.return_value = (0, {"name": "Custom-IPS", "entries": []})

        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.get_ips_sensor(adom="root", name="Custom-IPS")

        assert result["status"] == "success"
        assert result["sensor"]["name"] == "Custom-IPS"

    @pytest.mark.asyncio
    async def test_create_ips_sensor_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        configure_mock_responses: None,
    ) -> None:
        """Test creating an IPS sensor and the payload sent to FMG."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.create_ips_sensor(
                adom="root",
                name="Custom-IPS",
                scan_botnet_connections="block",
                comment="baseline",
            )

        assert result["status"] == "success"
        assert result["name"] == "Custom-IPS"
        url = mock_fmg_instance.add.call_args.args[0]
        assert url == "/pm/config/adom/root/obj/ips/sensor"
        data = mock_fmg_instance.add.call_args.kwargs["data"]
        assert data["name"] == "Custom-IPS"
        assert data["scan-botnet-connections"] == "block"
        assert data["comment"] == "baseline"

    @pytest.mark.asyncio
    async def test_create_ips_sensor_invalid_botnet_mode(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test invalid scan_botnet_connections is rejected before any API call."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.create_ips_sensor(
                adom="root",
                name="Custom-IPS",
                scan_botnet_connections="quarantine",
            )

        assert result["status"] == "error"
        mock_fmg_instance.add.assert_not_called()

    @pytest.mark.asyncio
    async def test_update_ips_sensor_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        configure_mock_responses: None,
    ) -> None:
        """Test updating an IPS sensor's top-level settings."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.update_ips_sensor(
                adom="root",
                name="Custom-IPS",
                extended_log="enable",
            )

        assert result["status"] == "success"
        data = mock_fmg_instance.update.call_args.kwargs
        assert data == {"extended-log": "enable"}

    @pytest.mark.asyncio
    async def test_update_ips_sensor_no_params(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test update with no parameters returns an error without calling FMG."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.update_ips_sensor(adom="root", name="Custom-IPS")

        assert result["status"] == "error"
        assert "No update parameters" in result["message"]
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_delete_ips_sensor_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        configure_mock_responses: None,
    ) -> None:
        """Test deleting an IPS sensor."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.delete_ips_sensor(adom="root", name="Custom-IPS")

        assert result["status"] == "success"
        url = mock_fmg_instance.delete.call_args.args[0]
        assert url == "/pm/config/adom/root/obj/ips/sensor/Custom-IPS"

    @pytest.mark.asyncio
    async def test_list_ips_sensor_signature_overrides_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test listing a sensor's signature-override entries."""
        mock_fmg_instance.get.return_value = (0, [{"id": 1, "rule": ["trojan.generic"]}])

        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.list_ips_sensor_signature_overrides(
                adom="root", sensor="Custom-IPS"
            )

        assert result["status"] == "success"
        assert result["count"] == 1
        url = mock_fmg_instance.get.call_args.args[0]
        assert url == "/pm/config/adom/root/obj/ips/sensor/Custom-IPS/entries"

    @pytest.mark.asyncio
    async def test_add_ips_sensor_signature_override_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        configure_mock_responses: None,
    ) -> None:
        """Test adding a signature override and the exact payload sent to FMG."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.add_ips_sensor_signature_override(
                adom="root",
                sensor="Custom-IPS",
                rule=["trojan.generic"],
                action="block",
                log="enable",
            )

        assert result["status"] == "success"
        assert result["sensor"] == "Custom-IPS"
        url = mock_fmg_instance.add.call_args.args[0]
        assert url == "/pm/config/adom/root/obj/ips/sensor/Custom-IPS/entries"
        data = mock_fmg_instance.add.call_args.kwargs["data"]
        assert data["rule"] == ["trojan.generic"]
        assert data["action"] == "block"
        assert data["log"] == "enable"
        assert data["status"] == "enable"  # default
        assert "id" not in data

    @pytest.mark.asyncio
    async def test_add_ips_sensor_signature_override_with_explicit_id(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        configure_mock_responses: None,
    ) -> None:
        """Test an explicit entry_id is passed through as the entry's id."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.add_ips_sensor_signature_override(
                adom="root",
                sensor="Custom-IPS",
                entry_id=42,
                severity=["critical"],
                default_action="block",
            )

        assert result["status"] == "success"
        data = mock_fmg_instance.add.call_args.kwargs["data"]
        assert data["id"] == 42
        assert data["severity"] == ["critical"]
        assert data["default-action"] == "block"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("confirm", [False, True])
    @pytest.mark.parametrize(
        ("criteria", "field"),
        [
            ({"rule": []}, "rule"),
            ({"severity": []}, "severity"),
            ({"rule": [], "severity": []}, "rule"),
            ({"rule": [], "default_action": "all"}, "rule"),
        ],
    )
    async def test_add_ips_override_refuses_an_empty_list_that_leaves_no_criterion(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        criteria: dict[str, Any],
        field: str,
        confirm: bool,
    ) -> None:
        """An empty list selects nothing; sent with no other criterion, the
        entry was stored as matching every signature (FortiManager 8.0.2,
        #150 item 19). Refused with confirm=True too: an empty list is more
        likely a list that came out empty than a wish to match everything."""
        mock_fmg_instance.add.return_value = (0, {})
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.add_ips_sensor_signature_override(
                adom="root", sensor="Custom-IPS", action="pass", confirm=confirm, **criteria
            )

        assert result == {
            "status": "error",
            "message": f"{field} is an empty list and no other criterion is given: "
            "FortiManager would store the entry as matching every signature. Give at "
            f"least one value. To add an entry that matches every signature, omit "
            f"{field} and pass confirm=True.",
            "error_code": "validation_error",
        }
        mock_fmg_instance.add.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("criteria", "sent"),
        [
            ({"rule": [], "severity": ["critical"]}, {"severity": ["critical"]}),
            ({"rule": ["trojan.generic"], "severity": []}, {"rule": ["trojan.generic"]}),
            ({"rule": [], "default_action": "block"}, {"default-action": "block"}),
            ({"severity": [], "default_status": "enable"}, {"default-status": "enable"}),
        ],
    )
    async def test_add_ips_override_sends_an_empty_list_beside_a_criterion_as_main(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        criteria: dict[str, Any],
        sent: dict[str, Any],
    ) -> None:
        """Control: an empty list beside a real criterion is dropped and the
        entry sent and answered as on main, with no warning."""
        mock_fmg_instance.add.return_value = (0, {})
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.add_ips_sensor_signature_override(
                adom="root", sensor="Custom-IPS", action="block", **criteria
            )

        assert result == {
            "status": "success",
            "sensor": "Custom-IPS",
            "message": "Signature override added to IPS sensor Custom-IPS",
        }
        mock_fmg_instance.add.assert_called_once_with(
            "/pm/config/adom/root/obj/ips/sensor/Custom-IPS/entries",
            data={"status": "enable", "action": "block", **sent},
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "criteria",
        [
            {},
            {"default_action": "all"},
            {"default_status": "all"},
            {"severity": ["all"]},
            {"severity": [" All "]},
            {"default_action": "ALL"},
            {"severity": ["critical", "all"], "default_action": "all"},
        ],
    )
    async def test_add_ips_override_without_a_criterion_is_refused_without_confirm(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        criteria: dict[str, Any],
    ) -> None:
        """No rule, a severity unset or holding "all", and a default_action
        and default_status unset or "all": the entry matches every signature
        (FortiManager 8.0.2 stores it with every filter set to "all"), so it
        is refused unless confirm=True, as a tunnel radio is in
        assign_vap_to_wtp_profile. A severity list holding "all" beside a
        level counts as "all": what FortiManager does with it is not
        measured, and the refusal can be passed with confirm=True."""
        mock_fmg_instance.add.return_value = (0, {})
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.add_ips_sensor_signature_override(
                adom="root", sensor="Custom-IPS", action="pass", **criteria
            )

        assert result == {
            "status": "error",
            "message": "This entry has no rule, its severity is unset or holds 'all', "
            "and its default_action and default_status are unset or 'all', so it matches "
            "every signature: its action 'pass' (status 'enable') would apply to all of "
            "them. Nothing was changed. Give a criterion, or pass confirm=True to add it.",
            "error_code": "validation_error",
        }
        mock_fmg_instance.add.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("criteria", "sent"),
        [
            ({}, {}),
            ({"default_action": "all"}, {"default-action": "all"}),
            ({"severity": ["all"]}, {"severity": ["all"]}),
        ],
    )
    async def test_add_ips_override_without_a_criterion_is_sent_with_confirm(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        criteria: dict[str, Any],
        sent: dict[str, Any],
    ) -> None:
        """With confirm=True it is sent as given, and the answer still says
        that the entry matches every signature."""
        mock_fmg_instance.add.return_value = (0, {})
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.add_ips_sensor_signature_override(
                adom="root", sensor="Custom-IPS", action="pass", confirm=True, **criteria
            )

        assert result == {
            "status": "success",
            "sensor": "Custom-IPS",
            "message": "Signature override added to IPS sensor Custom-IPS",
            "warning": "This entry has no rule, its severity is unset or holds 'all', "
            "and its default_action and default_status are unset or 'all', so it matches "
            "every signature, as asked: its action 'pass' (status 'enable') applies to "
            "all of them.",
        }
        mock_fmg_instance.add.assert_called_once_with(
            "/pm/config/adom/root/obj/ips/sensor/Custom-IPS/entries",
            data={"status": "enable", "action": "pass", **sent},
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("confirm", [False, True])
    @pytest.mark.parametrize(
        "criteria",
        [
            {"rule": ["trojan.generic"]},
            {"severity": ["critical"]},
            {"default_action": "block"},
            {"default_status": "enable"},
            {"severity": ["critical"], "default_action": "all"},
        ],
    )
    async def test_add_ips_override_with_a_criterion_carries_no_warning(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        criteria: dict[str, Any],
        confirm: bool,
    ) -> None:
        """Control: an entry with a criterion is sent and answered as before,
        and confirm changes nothing for it."""
        mock_fmg_instance.add.return_value = (0, {})
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.add_ips_sensor_signature_override(
                adom="root", sensor="Custom-IPS", action="block", confirm=confirm, **criteria
            )

        assert result == {
            "status": "success",
            "sensor": "Custom-IPS",
            "message": "Signature override added to IPS sensor Custom-IPS",
        }
        mock_fmg_instance.add.assert_called_once()

    @pytest.mark.asyncio
    async def test_add_ips_sensor_signature_override_invalid_action(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test an invalid action enum is rejected before any API call."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.add_ips_sensor_signature_override(
                adom="root",
                sensor="Custom-IPS",
                action="quarantine",
            )

        assert result["status"] == "error"
        mock_fmg_instance.add.assert_not_called()

    @pytest.mark.asyncio
    async def test_add_ips_sensor_signature_override_invalid_entry_id(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test an out-of-range entry_id is rejected before any API call."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.add_ips_sensor_signature_override(
                adom="root",
                sensor="Custom-IPS",
                entry_id=-1,
            )

        assert result["status"] == "error"
        mock_fmg_instance.add.assert_not_called()

    @pytest.mark.asyncio
    async def test_remove_ips_sensor_signature_override_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        configure_mock_responses: None,
    ) -> None:
        """Test removing a signature override by entry id."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.remove_ips_sensor_signature_override(
                adom="root",
                sensor="Custom-IPS",
                entry_id=42,
            )

        assert result["status"] == "success"
        url = mock_fmg_instance.delete.call_args.args[0]
        assert url == "/pm/config/adom/root/obj/ips/sensor/Custom-IPS/entries/42"

    @pytest.mark.asyncio
    async def test_remove_ips_sensor_signature_override_invalid_entry_id(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test an out-of-range entry_id is rejected before any API call."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.remove_ips_sensor_signature_override(
                adom="root",
                sensor="Custom-IPS",
                entry_id=4294967296,
            )

        assert result["status"] == "error"
        mock_fmg_instance.delete.assert_not_called()


class TestSslSshProfileTools:
    """Test SSL/SSH inspection profile tools."""

    @pytest.mark.asyncio
    async def test_list_ssl_ssh_profiles_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test listing SSL/SSH profiles."""
        mock_fmg_instance.get.return_value = (0, [{"name": "certificate-inspection"}])

        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.list_ssl_ssh_profiles(adom="root")

        assert result["status"] == "success"
        assert result["count"] == 1

    @pytest.mark.asyncio
    async def test_get_ssl_ssh_profile_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test getting a specific SSL/SSH profile."""
        mock_fmg_instance.get.return_value = (0, {"name": "Custom-Deep"})

        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.get_ssl_ssh_profile(adom="root", name="Custom-Deep")

        assert result["status"] == "success"
        assert result["profile"]["name"] == "Custom-Deep"

    @pytest.mark.asyncio
    async def test_create_ssl_ssh_profile_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        configure_mock_responses: None,
    ) -> None:
        """Test creating an SSL/SSH profile builds the nested ssl/https objects."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.create_ssl_ssh_profile(
                adom="root",
                name="Custom-Deep",
                ssl_inspection="deep-inspection",
                https_inspection="deep-inspection",
                server_cert_mode="re-sign",
            )

        assert result["status"] == "success"
        url = mock_fmg_instance.add.call_args.args[0]
        assert url == "/pm/config/adom/root/obj/firewall/ssl-ssh-profile"
        data = mock_fmg_instance.add.call_args.kwargs["data"]
        assert data["name"] == "Custom-Deep"
        assert data["ssl"] == {"inspect-all": "deep-inspection"}
        assert data["https"] == {"status": "deep-inspection"}
        assert data["server-cert-mode"] == "re-sign"

    @pytest.mark.asyncio
    async def test_create_ssl_ssh_profile_invalid_inspection_level(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test an invalid inspection level is rejected before any API call."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.create_ssl_ssh_profile(
                adom="root",
                name="Custom-Deep",
                ssl_inspection="full-inspection",
            )

        assert result["status"] == "error"
        mock_fmg_instance.add.assert_not_called()

    @pytest.mark.asyncio
    async def test_update_ssl_ssh_profile_only_specified_fields(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        configure_mock_responses: None,
    ) -> None:
        """Test update only sends the fields that were explicitly passed."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.update_ssl_ssh_profile(
                adom="root",
                name="Custom-Deep",
                comment="reviewed",
            )

        assert result["status"] == "success"
        data = mock_fmg_instance.update.call_args.kwargs
        assert data == {"comment": "reviewed"}

    @pytest.mark.asyncio
    async def test_update_ssl_ssh_profile_no_params(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test update with no parameters returns an error without calling FMG."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.update_ssl_ssh_profile(adom="root", name="Custom-Deep")

        assert result["status"] == "error"
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_delete_ssl_ssh_profile_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        configure_mock_responses: None,
    ) -> None:
        """Test deleting an SSL/SSH profile."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.delete_ssl_ssh_profile(adom="root", name="Custom-Deep")

        assert result["status"] == "success"
        url = mock_fmg_instance.delete.call_args.args[0]
        assert url == "/pm/config/adom/root/obj/firewall/ssl-ssh-profile/Custom-Deep"


class TestDlpProfileTools:
    """Test DLP profile tools."""

    @pytest.mark.asyncio
    async def test_list_dlp_profiles_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test listing DLP profiles."""
        mock_fmg_instance.get.return_value = (0, [{"name": "Custom-DLP"}])

        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.list_dlp_profiles(adom="root")

        assert result["status"] == "success"
        assert result["count"] == 1

    @pytest.mark.asyncio
    async def test_get_dlp_profile_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test getting a specific DLP profile."""
        mock_fmg_instance.get.return_value = (0, {"name": "Custom-DLP"})

        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.get_dlp_profile(adom="root", name="Custom-DLP")

        assert result["status"] == "success"
        assert result["profile"]["name"] == "Custom-DLP"

    @pytest.mark.asyncio
    async def test_create_dlp_profile_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        configure_mock_responses: None,
    ) -> None:
        """Test creating a DLP profile and the payload sent to FMG."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.create_dlp_profile(
                adom="root",
                name="Custom-DLP",
                feature_set="flow",
                dlp_log="enable",
            )

        assert result["status"] == "success"
        url = mock_fmg_instance.add.call_args.args[0]
        assert url == "/pm/config/adom/root/obj/dlp/profile"
        data = mock_fmg_instance.add.call_args.kwargs["data"]
        assert data["name"] == "Custom-DLP"
        assert data["feature-set"] == "flow"
        assert data["dlp-log"] == "enable"

    @pytest.mark.asyncio
    async def test_create_dlp_profile_invalid_feature_set(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test an invalid feature_set is rejected before any API call."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.create_dlp_profile(
                adom="root",
                name="Custom-DLP",
                feature_set="hybrid",
            )

        assert result["status"] == "error"
        mock_fmg_instance.add.assert_not_called()

    @pytest.mark.asyncio
    async def test_update_dlp_profile_no_params(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test update with no parameters returns an error without calling FMG."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.update_dlp_profile(adom="root", name="Custom-DLP")

        assert result["status"] == "error"
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_delete_dlp_profile_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        configure_mock_responses: None,
    ) -> None:
        """Test deleting a DLP profile."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.delete_dlp_profile(adom="root", name="Custom-DLP")

        assert result["status"] == "success"
        url = mock_fmg_instance.delete.call_args.args[0]
        assert url == "/pm/config/adom/root/obj/dlp/profile/Custom-DLP"


class TestWafProfileTools:
    """Test WAF profile tools."""

    @pytest.mark.asyncio
    async def test_list_waf_profiles_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test listing WAF profiles."""
        mock_fmg_instance.get.return_value = (0, [{"name": "Custom-WAF"}])

        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.list_waf_profiles(adom="root")

        assert result["status"] == "success"
        assert result["count"] == 1

    @pytest.mark.asyncio
    async def test_get_waf_profile_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test getting a specific WAF profile."""
        mock_fmg_instance.get.return_value = (0, {"name": "Custom-WAF"})

        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.get_waf_profile(adom="root", name="Custom-WAF")

        assert result["status"] == "success"
        assert result["profile"]["name"] == "Custom-WAF"

    @pytest.mark.asyncio
    async def test_create_waf_profile_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        configure_mock_responses: None,
    ) -> None:
        """Test creating a WAF profile and the payload sent to FMG."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.create_waf_profile(
                adom="root",
                name="Custom-WAF",
                extended_log="enable",
                comment="baseline",
            )

        assert result["status"] == "success"
        url = mock_fmg_instance.add.call_args.args[0]
        assert url == "/pm/config/adom/root/obj/waf/profile"
        data = mock_fmg_instance.add.call_args.kwargs["data"]
        assert data["name"] == "Custom-WAF"
        assert data["extended-log"] == "enable"
        assert data["comment"] == "baseline"

    @pytest.mark.asyncio
    async def test_create_waf_profile_invalid_status_value(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test an invalid enable/disable value is rejected before any API call."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.create_waf_profile(
                adom="root",
                name="Custom-WAF",
                external="maybe",
            )

        assert result["status"] == "error"
        mock_fmg_instance.add.assert_not_called()

    @pytest.mark.asyncio
    async def test_update_waf_profile_no_params(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
    ) -> None:
        """Test update with no parameters returns an error without calling FMG."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.update_waf_profile(adom="root", name="Custom-WAF")

        assert result["status"] == "error"
        mock_fmg_instance.update.assert_not_called()

    @pytest.mark.asyncio
    async def test_delete_waf_profile_success(
        self,
        mock_client: MagicMock,
        mock_fmg_instance: MagicMock,
        configure_mock_responses: None,
    ) -> None:
        """Test deleting a WAF profile."""
        with patch(
            "fortimanager_mcp.tools.security_profile_advanced_tools.get_fmg_client",
            return_value=mock_client,
        ):
            result = await spat.delete_waf_profile(adom="root", name="Custom-WAF")

        assert result["status"] == "success"
        url = mock_fmg_instance.delete.call_args.args[0]
        assert url == "/pm/config/adom/root/obj/waf/profile/Custom-WAF"
