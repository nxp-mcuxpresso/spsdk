#!/usr/bin/env python
#
# Copyright 2021-2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause
"""Tests for SPSDK nxpdebugmbox utility application.

This module contains comprehensive test cases for the nxpdebugmbox command-line
utility, covering debug mailbox operations, probe handling, device modes,
and debug credential generation across NXP MCU portfolio.
"""

import contextlib
import filecmp
import os
from collections.abc import Iterator
from typing import Any
from unittest.mock import MagicMock

import pytest

from spsdk.apps import nxpdebugmbox
from spsdk.apps.nxpdebugmbox import main
from spsdk.apps.utils.utils import SPSDKAppError
from spsdk.dat.debug_credential import DebugCredentialCertificate, DebugCredentialEdgeLockEnclaveV2
from spsdk.dat.dm_commands import (
    EnterISPMode,
    EraseFlash,
    GetCRPLevel,
    ProgramLifecycle,
    SetBrickedMode,
    SetFaultAnalysisMode,
)
from spsdk.utils.exceptions import SPSDKTimeoutError
from spsdk.utils.family import FamilyRevision, get_db, get_device, get_families
from spsdk.utils.misc import load_binary, use_working_directory
from tests.cli_runner import CliRunner
from tests.debuggers.debug_probe_virtual import DebugProbeVirtual


def test_command_line_interface_main(cli_runner: CliRunner) -> None:
    """Test for main menu options of the command line interface.

    This test verifies that the main CLI command displays the help message
    correctly when invoked with the --help flag.

    :param cli_runner: Click CLI test runner for invoking command line interfaces
    """
    result = cli_runner.invoke(main, ["--help"])
    assert "Show this message and exit." in result.output


def get_all_devices_and_revision(
    feature: str, sub_feature: str | None = None, append_latest: bool = True
) -> list[tuple[str, str]]:
    """Get list of tuples with complete device list with all revisions.

    The method retrieves all device families for the specified feature and sub_feature,
    then collects all available revisions for each device family.

    :param feature: Name of feature to get devices for.
    :param sub_feature: Name of sub_feature to filter devices, defaults to None.
    :param append_latest: Add also latest revision to the list, defaults to True.
    :return: List of tuples containing device family name and revision pairs.
    """
    ret = []
    families = get_families(feature, sub_feature)
    for family in families:
        device = get_device(family)
        for rev in device.revisions.revision_names(append_latest=append_latest):
            ret.append((family.name, rev))
    return ret


def test_nxpdebugmbox_invalid_probe_user_param(cli_runner: CliRunner) -> None:
    """Test for invalid debug probe user parameters.

    Verifies that the CLI properly handles and rejects invalid user parameters
    when configuring debug probe settings with virtual probe interface.

    :param cli_runner: Click CLI test runner for executing command line interface commands
    :raises AssertionError: If the command doesn't exit with expected error code 1
    """
    cmd = f"-o user_par -i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} -vv cmd -f lpc55s69 start"
    cli_runner.invoke(main, cmd.split(), expected_code=1)


def test_nxpdebugmbox_invalid_probe(cli_runner: CliRunner) -> None:
    """Test for invalid debug probe functionality.

    Verifies that the CLI properly handles and reports errors when an invalid
    debug probe is specified in the command arguments.

    :param cli_runner: Click CLI test runner instance for executing commands.
    """
    cmd = "-i virtual -vv cmd -f lpc55s69 start"
    cli_runner.invoke(main, cmd.split(), expected_code=1)


def test_nxpdebugmbox_valid_probe_user_param(cli_runner: CliRunner) -> None:
    """Test for valid debug probe user parameters.

    Verifies that the nxpdebugmbox CLI correctly handles valid user parameters
    when connecting to a virtual debug probe and executing start command.

    :param cli_runner: Click CLI test runner for invoking command line interface.
    """
    cmd = f"-o user_par=1 -i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} -vv cmd -f lpc55s69 start"
    cli_runner.invoke(main, cmd.split())


def test_nxpdebugmbox_start_exe(cli_runner: CliRunner) -> None:
    """Test for start command of nxp debug mailbox.

    This test verifies that the start command executes properly with virtual debug probe
    configuration for LPC55S69 target device.

    :param cli_runner: Click CLI runner fixture for testing command line interface.
    """
    cmd = f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} -vv cmd -f lpc55s69 start"
    cli_runner.invoke(main, cmd.split())


def test_nxpdebugmbox_exit_exe(cli_runner: CliRunner) -> None:
    """Test for exit command of nxp debug mailbox.

    This test verifies that the exit command works correctly with the NXP debug
    mailbox using a virtual debug probe interface.

    :param cli_runner: Click CLI runner instance for testing command line interface.
    """
    cmd = f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} -vv cmd -f lpc55s69 exit"
    cli_runner.invoke(main, cmd.split())


def test_nxpdebugmbox_ispmode_exe(cli_runner: CliRunner) -> None:
    """Test for ispmode command of nxp debug mailbox.

    This test verifies the ispmode command functionality by invoking it with
    virtual debug probe configuration, testing both with and without mode parameter.

    :param cli_runner: CLI runner fixture for testing command line interface.
    """
    hw_responses = '-o subs_ap={"33554440":[107941,0]}'
    cmd = f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} {hw_responses} -vv cmd -f lpc55s69 ispmode -m 0"
    cli_runner.invoke(main, cmd.split())
    cmd = f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} {hw_responses} -vv cmd -f lpc55s69 ispmode"
    cli_runner.invoke(main, cmd.split())


@pytest.mark.parametrize(
    "family,mode_args,expected_mode",
    [
        ("kw43l43z92", [], 0xF),
        ("kw43b43zc7", [], 0xF),
        ("mcxw70ac", [], 0xF),
        ("lpc55s69", [], 1),
        ("mcxn947", [], 1),
        ("kw43l43z97", ["-m", "0"], 0),
        ("lpc55s69", ["-m", "0"], 0),
    ],
)
def test_nxpdebugmbox_ispmode_default_mode(
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
    family: str,
    mode_args: list[str],
    expected_mode: int,
) -> None:
    """Test that ispmode uses the family default ISP mode when no mode is given.

    :param cli_runner: CLI runner fixture for testing command line interface.
    :param monkeypatch: Pytest monkeypatch fixture.
    :param family: Device family name.
    :param mode_args: Additional mode arguments passed to the ispmode command.
    :param expected_mode: Expected parameter of the ENTER_ISP_MODE command.
    """
    sent_params: list[Any] = []

    @contextlib.contextmanager
    def fake_open_debugmbox(*_args: Any, **_kwargs: Any) -> Iterator[MagicMock]:
        yield MagicMock()

    def fake_run(_self: EnterISPMode, params: list[int] | None = None) -> list[Any]:
        sent_params.append(params)
        return []

    monkeypatch.setattr(nxpdebugmbox, "_open_debugmbox", fake_open_debugmbox)
    monkeypatch.setattr(EnterISPMode, "run", fake_run)
    monkeypatch.setattr(EnterISPMode, "__init__", lambda _self, dm: None)

    cli_runner.invoke(main, ["-i", "virtual", "cmd", "-f", family, "ispmode", *mode_args])

    assert sent_params == [[expected_mode]]


def test_nxpdebugmbox_famode_exe(cli_runner: CliRunner) -> None:
    """Test for famode command of nxp debug mailbox.

    This test verifies the functionality of the famode command in the NXP debug
    mailbox CLI interface using a virtual debug probe connection.

    :param cli_runner: Click CLI test runner instance for invoking commands.
    """
    cmd = f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} -vv cmd -f lpc55s69 famode"
    cli_runner.invoke(main, cmd.split())


def test_nxpdebugmbox_erase_exe(cli_runner: CliRunner) -> None:
    """Test for erase command of nxp debug mailbox.

    This test verifies that the erase command executes properly through the CLI
    interface using a virtual debug probe with verbose output enabled.

    :param cli_runner: Click CLI runner instance for testing command execution.
    """
    cmd = f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} -vv cmd -f lpc55s69 erase"
    cli_runner.invoke(main, cmd.split())


def test_nxpdebugmbox_erase_password_exe(cli_runner: CliRunner) -> None:
    """Test for erase command of nxp debug mailbox with --password option.

    Verifies that the password-protected erase flow correctly sends the request
    word followed by four 32-bit password words, acknowledging each in turn,
    and accepts a final success status from the device.

    The substituted RETURN register values mimic the device responses:
    four 0xA5A5 acknowledgements with the remaining parameter count in the
    upper word (4, 3, 2, 1) followed by a final 0 (success).
    """
    # ACKs for paramlen 4..1 followed by final success status (0)
    ack_4 = (4 << 16) | 0xA5A5  # 0x4A5A5 = 304549
    ack_3 = (3 << 16) | 0xA5A5  # 0x3A5A5 = 239013
    ack_2 = (2 << 16) | 0xA5A5  # 0x2A5A5 = 173477
    ack_1 = (1 << 16) | 0xA5A5  # 0x1A5A5 = 107941
    hw_responses = '-o subs_ap={"33554440":[' f"{ack_4},{ack_3},{ack_2},{ack_1},0]" + "}"
    password = "0x000102030405060708090A0B0C0D0E0F"
    cmd = (
        f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} {hw_responses} -vv "
        f"cmd -f lpc55s69 erase -p {password}"
    )
    result = cli_runner.invoke(main, cmd.split())
    assert "Mass flash erase succeeded" in result.output


def test_nxpdebugmbox_set_bricked_mode_exe(cli_runner: CliRunner) -> None:
    """Test for set-bricked-mode command of nxp debug mailbox.

    This test verifies that the set-bricked-mode command succeeds through the CLI
    interface using a virtual debug probe. The virtual probe returns a successful
    response from the RETURN register.

    :param cli_runner: Click CLI runner instance for testing command execution.
    """
    cmd = f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} -vv cmd -f lpc55s69 set-bricked-mode"
    result = cli_runner.invoke(main, cmd.split())
    assert "Set bricked mode succeeded" in result.output


def test_nxpdebugmbox_program_lifecycle_exe(cli_runner: CliRunner) -> None:
    """Test for program-lifecycle command of nxp debug mailbox.

    Exercises the CLI subcommand against the virtual debug probe. The probe is
    primed (at AP=1 / RETURN offset 0x08 for the mcxc151 dmbox_ap_ix) with:
    ACK token (remainCount=1 << 16 | 0xA5A5 = 0x1A5A5) for the parameter,
    followed by a success status (0x0) for the final response.
    """
    hw_responses = '-o subs_ap={"16777468":[2752512],"16777224":[107941,0]}'
    cmd = (
        f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} {hw_responses} -vv "
        f"cmd -f mcxc151 program-lifecycle -l 0x96368BC7"
    )
    result = cli_runner.invoke(main, cmd.split())
    assert "Program lifecycle (0x96368bc7) succeeded" in result.output


def test_nxpdebugmbox_program_lifecycle_help(cli_runner: CliRunner) -> None:
    """The program-lifecycle subcommand exposes a --lifecycle option."""
    cmd = f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} cmd -f mcxc151 program-lifecycle --help"
    result = cli_runner.invoke(main, cmd.split())
    assert "--lifecycle" in result.output
    assert "LIFECYCLE_STATE_DP" in result.output


def test_nxpdebugmbox_program_lifecycle_unsupported_family(cli_runner: CliRunner) -> None:
    """The program-lifecycle subcommand must reject families without the flag.

    lpc55s69 does not list 'program_lifecycle' in its dat.sub_features, so the
    command must fail fast with a clear, family-named error rather than send
    an unknown opcode to the device.
    """
    cmd = (
        f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} cmd -f lpc55s69 "
        f"program-lifecycle -l 0x96368BC7"
    )
    result = cli_runner.invoke(main, cmd.split(), expected_code=1)
    assert isinstance(result.exception, SPSDKAppError)
    assert "not supported for device lpc55s69" in str(result.exception)


def test_nxpdebugmbox_program_lifecycle_by_name(cli_runner: CliRunner) -> None:
    """--lifecycle accepts a symbolic name (IN_FIELD1) from cmpa_lc.json."""
    hw_responses = '-o subs_ap={"16777468":[2752512],"16777224":[107941,0]}'
    cmd = (
        f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} {hw_responses} "
        f"cmd -f mcxc151 program-lifecycle -l IN_FIELD1"
    )
    result = cli_runner.invoke(main, cmd.split())
    assert "Program lifecycle IN_FIELD1 (0x9635f807) succeeded" in result.output


def test_nxpdebugmbox_program_lifecycle_by_deprecated_name(cli_runner: CliRunner) -> None:
    """--lifecycle also resolves deprecated_names (e.g. ROP_LEVEL1 -> IN_FIELD1)."""
    hw_responses = '-o subs_ap={"16777468":[2752512],"16777224":[107941,0]}'
    cmd = (
        f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} {hw_responses} "
        f"cmd -f mcxc151 program-lifecycle -l rop_level1"
    )
    result = cli_runner.invoke(main, cmd.split())
    assert "Program lifecycle IN_FIELD1 (0x9635f807) succeeded" in result.output


def test_nxpdebugmbox_program_lifecycle_unknown_name(cli_runner: CliRunner) -> None:
    """Unknown lifecycle names must be rejected with a helpful error."""
    cmd = (
        f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} "
        f"cmd -f mcxc151 program-lifecycle -l NOPE"
    )
    result = cli_runner.invoke(main, cmd.split(), expected_code=1)
    assert isinstance(result.exception, SPSDKAppError)
    msg = str(result.exception)
    assert "Cannot resolve lifecycle 'NOPE' for device mcxc151" in msg
    assert "DEVELOP" in msg
    assert "IN_FIELD1" in msg


def test_set_bricked_mode_handles_timeout() -> None:
    """Test that SetBrickedMode handles communication timeout as a success.

    When the device receives and processes the bricked mode command, it becomes
    permanently unresponsive. The resulting SPSDKTimeoutError on the RETURN register
    read must be treated as a successful outcome, not an error.
    """
    dm = MagicMock()
    dm.registers = {
        "REQUEST": {"address": 0x04},
        "RETURN": {"address": 0x08},
    }
    dm.command_delays = {}
    dm.spin_read.side_effect = SPSDKTimeoutError(
        "The Debug Mailbox read operation ends on timeout."
    )

    cmd = SetBrickedMode(dm=dm)
    result = cmd.run()

    dm.spin_write.assert_called_once()
    assert result == []


def test_set_bricked_mode_handles_successful_response() -> None:
    """Test that SetBrickedMode returns the response when device responds normally.

    In scenarios where the device responds to the bricked mode command (e.g. in
    simulation or test environments), the response value should be returned.
    """
    dm = MagicMock()
    dm.registers = {
        "REQUEST": {"address": 0x04},
        "RETURN": {"address": 0x08},
    }
    dm.command_delays = {}
    dm.spin_read.return_value = 0x00000000

    cmd = SetBrickedMode(dm=dm)
    result = cmd.run()

    dm.spin_write.assert_called_once()
    assert result == [0x00000000]


def test_nxpdebugmbox_erase_help(cli_runner: CliRunner) -> None:
    """Test that the erase command exposes the --password option in --help."""
    result = cli_runner.invoke(main, ["cmd", "-f", "lpc55s69", "erase", "--help"])
    assert "--password" in result.output


def test_erase_flash_no_password() -> None:
    """Test that EraseFlash with paramlen=0 sends only the request word.

    The default unauthenticated erase must write a single request word
    (command 0x03 with paramlen field = 0) and read a single return status.
    """
    dm = MagicMock()
    dm.registers = {
        "REQUEST": {"address": 0x04},
        "RETURN": {"address": 0x08},
    }
    dm.command_delays = {}
    dm.non_standard_statuses = {}
    dm.read_return.return_value = 0x00000000

    cmd = EraseFlash(dm=dm)
    result = cmd.run()

    # one write for the request word, no parameter writes
    dm.spin_write.assert_called_once_with(0x04, 0x0003)
    assert result == [0]


def test_erase_flash_with_password() -> None:
    """Test that EraseFlash with paramlen=4 sends the request and four password words.

    Verifies the full password-protected erase flow: write request word with
    paramlen=4 in the high word, then for each password word, read an ACK
    (0xA5A5 with the remaining count in the high word) and write the next
    parameter. The final read returns the success status.
    """
    dm = MagicMock()
    dm.registers = {
        "REQUEST": {"address": 0x04},
        "RETURN": {"address": 0x08},
    }
    dm.command_delays = {}
    dm.non_standard_statuses = {}
    # ACKs with remaining paramlen 4, 3, 2, 1 then final success (0)
    dm.read_return.side_effect = [
        (4 << 16) | 0xA5A5,
        (3 << 16) | 0xA5A5,
        (2 << 16) | 0xA5A5,
        (1 << 16) | 0xA5A5,
        0,
    ]

    params = [0x03020100, 0x07060504, 0x0B0A0908, 0x0F0E0D0C]
    cmd = EraseFlash(dm=dm, paramlen=4)
    result = cmd.run(params)

    # Expected writes: request word with cmd 0x03 and paramlen=4 in high word,
    # followed by four password words in order.
    expected_writes = [
        ((0x04, (4 << 16) | 0x0003),),
        ((0x04, params[0]),),
        ((0x04, params[1]),),
        ((0x04, params[2]),),
        ((0x04, params[3]),),
    ]
    actual_writes = [call.args for call in dm.spin_write.call_args_list]
    assert actual_writes == [w[0] for w in expected_writes]
    assert dm.read_return.call_count == 5
    assert result == [0]


def test_mcxc353_get_crp_non_standard_statuses_mapping() -> None:
    """The mcxc353 ROM returns raw ELS_OTP_LC_STATE bytes for GET_CRP_LEVEL.

    Verifies the database exposes the lifecycle-to-label mapping under
    ``dat.non_standard_statuses[2]`` so ``nxpdebugmbox get-crp`` can print
    the symbolic lifecycle name instead of a bare hex value.
    """
    from spsdk.dat.dm_commands import DebugMailboxCommandID
    from spsdk.utils.database import DatabaseManager
    from spsdk.utils.family import FamilyRevision, get_db

    nss = get_db(FamilyRevision("mcxc353")).get_dict(
        DatabaseManager.DAT, "non_standard_statuses", {}
    )
    crp_map = nss[DebugMailboxCommandID.GET_CRP_LEVEL.tag]
    # Names match LIFECYCLE_* in the mcxc353 ROM's life_cycle.h.
    expected = {
        0x00: "NXP_BLANK",
        0x01: "NXP_FAB",
        0x03: "DEVELOP",
        0x07: "IN_FIELD1",
        0x0F: "IN_FIELD2",
        0x7F: "NXP_FIELD_RETURN",
        0xCF: "IN_FIELD_LOCKED",
        0xFC: "NXP_DEV",
    }
    for byte, label in expected.items():
        assert crp_map[byte] == label
    assert "SHREDDED" in crp_map[0xFF]


def test_mcxc353_has_no_rom_isp() -> None:
    """MCXC353 does not advertise an ISP protocol or interfaces."""
    isp = get_db(FamilyRevision("mcxc353")).device.info.isp

    assert isp.rom.protocol is None
    assert isp.rom.interfaces == []
    assert not isp.is_protocol_supported("mboot")


def test_mcxc353_debug_mailbox_command_allowlist() -> None:
    """Command classes never gate construction on family support.

    Whether a debug mailbox command is actually implemented by a given ROM
    (e.g. the MCXC353 ROM has no handler for ENTER_ISP_MODE or SET_FA_MODE) is
    determined at runtime by the target's response, not by the SPSDK command
    class itself. Constructing any ``DebugMailboxCommand`` subclass therefore
    succeeds regardless of the family it will eventually be used with.
    """

    family = FamilyRevision("mcxc353")
    dm = MagicMock()
    dm.family = family
    dm.command_delays = {}
    assert isinstance(GetCRPLevel(dm), GetCRPLevel)
    for command in (EnterISPMode, SetFaultAnalysisMode, SetBrickedMode):
        assert isinstance(command(dm), command)


def test_mcxc353_get_crp_prints_lifecycle_label(cli_runner: CliRunner) -> None:
    """End-to-end check that ``get-crp`` prints the lifecycle label for mcxc353.

    mcxc353 has ``dmbox_ap_ix: 1``, so the RETURN register lives at
    ``(1 << 24) | 0x08 == 16777224``. Substitute it with 0x07
    (LIFECYCLE_IN_FIELD1) so the GET_CRP_LEVEL status read returns that
    raw lifecycle byte and the CLI maps it via ``dat.non_standard_statuses``.
    """
    hw_responses = '-o subs_ap={"16777468":[2752512],"16777224":[7]}'
    cmd = (
        f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} {hw_responses} -vv "
        f"cmd -f mcxc353 get-crp"
    )
    result = cli_runner.invoke(main, cmd.split())
    assert "CRP level is: IN_FIELD1." in result.output


def test_mcxc151_get_crp_prints_lifecycle_label(cli_runner: CliRunner) -> None:
    """``get-crp`` on mcxc151 maps the returned lifecycle byte to the lifecycle name.

    mcxc151 also uses ``dmbox_ap_ix: 1``; RETURN register is substituted with 0x03 (DEVELOP).
    """
    hw_responses = '-o subs_ap={"16777468":[2752512],"16777224":[3]}'
    cmd = (
        f"-i virtual -s {DebugProbeVirtual.UNIQUE_SERIAL} {hw_responses} -vv "
        f"cmd -f mcxc151 get-crp"
    )
    result = cli_runner.invoke(main, cmd.split())
    assert "CRP level is: DEVELOP." in result.output


def test_program_lifecycle_handles_timeout() -> None:
    """Test that ProgramLifecycle treats post-reset unresponsiveness as success.

    The ROM issues NVIC_SystemReset right after writing the response register,
    so a SPSDKTimeoutError while reading the final status word must be
    interpreted as a completed lifecycle transition, not an error.
    """
    dm = MagicMock()
    dm.registers = {
        "REQUEST": {"address": 0x04},
        "RETURN": {"address": 0x08},
    }
    dm.command_delays = {}
    dm.non_standard_statuses = {}
    # First read is the ACK for the parameter, second read times out.
    dm.read_return.side_effect = [
        (1 << 16) | 0xA5A5,
        SPSDKTimeoutError("The Debug Mailbox read operation ends on timeout."),
    ]

    cmd = ProgramLifecycle(dm=dm)
    result = cmd.run([0x96368BC7])

    assert result == []
    # Two spin_writes: the request word and the lifecycle value.
    assert dm.spin_write.call_count == 2


def test_enter_isp_mode_handles_timeout() -> None:
    """Test that EnterISPMode treats post-acknowledgment unresponsiveness as successful."""
    dm = MagicMock()
    dm.registers = {
        "REQUEST": {"address": 0x04},
        "RETURN": {"address": 0x08},
    }
    dm.command_delays = {}
    dm.non_standard_statuses = {}
    # The first response acknowledges the mode parameter; the reset prevents
    # the final command status response from being read.
    dm.read_return.side_effect = [
        (1 << 16) | 0xA5A5,
        SPSDKTimeoutError("The Debug Mailbox read operation ends on timeout."),
    ]

    result = EnterISPMode(dm=dm).run([0])

    assert result == []
    assert dm.spin_write.call_count == 2


def test_enter_isp_mode_propagates_pre_ack_timeout() -> None:
    """Test that EnterISPMode does not hide a timeout before parameter acknowledgment."""
    dm = MagicMock()
    dm.registers = {
        "REQUEST": {"address": 0x04},
        "RETURN": {"address": 0x08},
    }
    dm.command_delays = {}
    dm.non_standard_statuses = {}
    dm.read_return.side_effect = SPSDKTimeoutError(
        "The Debug Mailbox read operation ends on timeout."
    )

    with pytest.raises(SPSDKTimeoutError):
        EnterISPMode(dm=dm).run([0])

    assert dm.spin_write.call_count == 1


def test_program_lifecycle_paramlen() -> None:
    """ProgramLifecycle must always advertise a single 32-bit parameter."""
    dm = MagicMock()
    dm.registers = {
        "REQUEST": {"address": 0x04},
        "RETURN": {"address": 0x08},
    }
    dm.command_delays = {}
    dm.non_standard_statuses = {}

    cmd = ProgramLifecycle(dm=dm)
    assert cmd.paramlen == 1


def test_generate_rsa_dc_file(cli_runner: CliRunner, tmpdir: Any, data_dir: str) -> None:
    """Test generate debug credential file with RSA 2048 protocol.

    This test verifies the functionality of exporting a debug credential file
    using RSA 2048 encryption through the DAT CLI command. It creates a new
    debug credential file and validates that the output file is successfully generated.

    :param cli_runner: Click CLI test runner for invoking commands
    :param tmpdir: Temporary directory fixture for test file operations
    :param data_dir: Directory path containing test data files
    """
    out_file = f"{tmpdir}/dc_2048.cert"
    cmd = f"dat dc export -c new_dck_rsa2048.yml -o {out_file}"

    with use_working_directory(data_dir):
        cli_runner.invoke(main, cmd.split())
        assert os.path.isfile(out_file)


def test_generate_ecc_dc_file(cli_runner: CliRunner, tmpdir: Any, data_dir: str) -> None:
    """Test generate debug credential file with ECC protocol.

    This test verifies that the DAT (Debug Authentication Tool) can successfully
    export a debug credential file using ECC (Elliptic Curve Cryptography) protocol
    with secp256r1 curve configuration.

    :param cli_runner: Click CLI test runner for invoking command line interface
    :param tmpdir: Temporary directory fixture for test file operations
    :param data_dir: Directory path containing test data files including configuration
    """
    out_file = f"{tmpdir}/dc_secp256r1.cert"
    cmd = f"dat dc export -c new_dck_secp256.yml -o {out_file}"

    with use_working_directory(data_dir):
        cli_runner.invoke(main, cmd.split())
        assert os.path.isfile(out_file)


def test_generate_dc_file_lpc55s3x_256(cli_runner: CliRunner, tmpdir: Any, data_dir: str) -> None:
    """Test generate DC file with ECC protocol for LPC55S3x.

    This test verifies the generation of a Debug Credential (DC) file using the ECC
    secp256r1 protocol for the LPC55S3x microcontroller. It uses the DAT CLI tool
    to export a DC file based on a configuration file and validates that the output
    file is created successfully.

    :param cli_runner: CLI test runner for invoking command-line operations
    :param tmpdir: Temporary directory for test output files
    :param data_dir: Directory containing test data and configuration files
    """
    out_file = f"{tmpdir}/dc_secp256r1_lpc55s3x.cert"
    cmd = f"dat dc export -c new_dck_secp256_lpc55s3x.yml -o {out_file}"
    with use_working_directory(data_dir):
        cli_runner.invoke(main, cmd.split())
        assert os.path.isfile(out_file)


def test_generate_dc_file_mx95_a1(cli_runner: CliRunner, tmpdir: Any, data_dir: str) -> None:
    """Test generation of debug credential file with ECC protocol for MX95 A0/A1 revision.

    This test verifies that the DAT (Debug Authentication Tool) can successfully
    export a debug credential file using ECC secp256r1 protocol configuration
    specifically for MX95 A0/A1 chip revisions.

    :param cli_runner: Click CLI test runner for invoking command line interface
    :param tmpdir: Temporary directory fixture for test file operations
    :param data_dir: Directory path containing test data and configuration files
    :raises AssertionError: If the generated debug credential file is not created
    """
    out_file = f"{tmpdir}/dc_secp256r1_mx95.cert"
    cmd = f"dat dc export -c dc_mx95_a1.yaml -o {out_file}"
    with use_working_directory(data_dir):
        cli_runner.invoke(main, cmd.split())
        assert os.path.isfile(out_file)


def test_dc_get_template_mimxrtl3450_is_hybrid_ele_v2(cli_runner: CliRunner, tmpdir: Any) -> None:
    """Test the debug credential template of mimxrtl3450 is the hybrid ELE v2 (AHAB v2) one.

    The template must describe the AHAB v2 certificate with two public keys and two signers
    (ECC + PQC) instead of the legacy ELE v1 one with a single signer.

    :param cli_runner: CLI test runner for invoking SPSDK commands.
    :param tmpdir: Temporary directory for test output files.
    """
    out_file = os.path.join(tmpdir, "dc_rtl3450.yaml")
    cli_runner.invoke(main, ["dat", "dc", "get-template", "-f", "mimxrtl3450", "-o", out_file])
    with open(out_file, encoding="utf-8") as f:
        keys = {line.split(":")[0] for line in f.read().splitlines() if ":" in line}
    for key in ["public_key_0", "signer_0", "public_key_1", "signer_1"]:
        assert key in keys
    for key in ["rot_meta", "rot_id", "dck", "signer"]:
        assert key not in keys


def test_generate_dc_file_mimxrtl3450_hybrid(
    cli_runner: CliRunner, tmpdir: Any, data_dir: str
) -> None:
    """Test generation of a hybrid (ECC P-384 + ML-DSA-87) debug credential for mimxrtl3450.

    :param cli_runner: CLI test runner for invoking SPSDK commands.
    :param tmpdir: Temporary directory for test output files.
    :param data_dir: Directory containing test data and configuration files.
    """
    out_file = os.path.join(tmpdir, "dc_rtl3450.bin")
    cmd = ["dat", "dc", "export", "-c", "dc_mimxrtl3450_hybrid.yaml", "-o", out_file]
    with use_working_directory(data_dir):
        cli_runner.invoke(main, cmd)
        assert os.path.isfile(out_file)
        dc = DebugCredentialEdgeLockEnclaveV2.parse(
            load_binary(out_file), family=FamilyRevision("mimxrtl3450")
        )
    assert dc.certificate.public_key_1 is not None


def test_generate_dc_file_lpc55s3x_384(cli_runner: CliRunner, tmpdir: Any, data_dir: str) -> None:
    """Test generate DC file with ECC protocol for LPC55S3x.

    This test verifies the generation of a Debug Credential (DC) file using
    the secp384r1 ECC curve for the LPC55S3x microcontroller. It exports
    the DC file using a YAML configuration and validates that the output
    file is created successfully.

    :param cli_runner: CLI test runner for invoking SPSDK commands.
    :param tmpdir: Temporary directory for test output files.
    :param data_dir: Directory containing test data and configuration files.
    """
    out_file = f"{tmpdir}/dc_secp384r1_lpc55s3x.cert"
    cmd = f"dat dc export -c new_dck_secp384_lpc55s3x.yml -o {out_file}"
    with use_working_directory(data_dir):
        cli_runner.invoke(main, cmd.split())
        assert os.path.isfile(out_file)


@pytest.mark.parametrize(
    "config",
    ["elf2sb_config.yaml", "elf2sb_config_sp.yaml"],
)
def test_generate_rsa_with_elf2sb(tmpdir: Any, data_dir: str, config: str) -> None:
    """Test RSA key generation with elf2sb configuration integration.

    This test verifies that the DAT (Debug Authentication Tool) can generate
    identical debug credential files when RSA keys are provided through an
    elf2sb configuration file instead of being embedded in the YAML configuration.
    The test compares outputs from two different approaches to ensure consistency.

    :param tmpdir: Temporary directory for test file operations
    :param data_dir: Directory containing test data files and configurations
    :param config: Path to the elf2sb configuration file containing RSA keys
    :raises AssertionError: When CLI commands fail or generated files don't match
    """
    org_file = f"{tmpdir}/org.dc"
    new_file = f"{tmpdir}/new.dc"

    cmd1 = f"dat dc export -c org_dck_rsa_2048.yml -o {org_file}"
    # keys were removed from yaml and supplied by elf2sb config
    cmd2 = f"dat dc export -c no_key_dck_rsa_2048.yml -e {config} -o {new_file}"
    with use_working_directory(data_dir):
        result = CliRunner().invoke(main, cmd1.split())
        assert result.exit_code == 0, str(result.exception)
        result = CliRunner().invoke(main, cmd2.split())
        assert result.exit_code == 0, str(result.exception)
    assert filecmp.cmp(org_file, new_file)


@pytest.mark.parametrize(
    "family, revision",
    [(fam.name, fam.revision) for fam in DebugCredentialCertificate.get_supported_families()],
)
def test_nxpdebugmbox_get_template(
    cli_runner: CliRunner, tmpdir: Any, family: str, revision: str
) -> None:
    """Test nxpdebugmbox CLI template generation functionality.

    This test verifies that the debug authentication configuration template
    can be successfully generated using the CLI command and that the output
    file is created at the specified location.

    :param cli_runner: Click CLI test runner for invoking commands.
    :param tmpdir: Temporary directory fixture for test file operations.
    :param family: Target MCU family name for template generation.
    :param revision: Target MCU revision for template generation.
    """
    cmd = [
        "dat",
        "dc",
        "get-template",
        "-f",
        family,
        "-r",
        revision,
        "--output",
        f"{tmpdir}/debugmbox.yml",
    ]
    cli_runner.invoke(main, cmd)
    assert os.path.isfile(f"{tmpdir}/debugmbox.yml")


@pytest.mark.parametrize(
    "family, revision",
    get_all_devices_and_revision(feature="dat", sub_feature="famode_cert"),
)
def test_nxpdebugmbox_famode_get_template(
    cli_runner: CliRunner, tmpdir: Any, family: str, revision: str
) -> None:
    """Test nxpdebugmbox famode-image CLI template generation functionality.

    This test verifies that the famode-image get-templates command correctly
    generates template files in the specified output directory for the given
    family and revision parameters.

    :param cli_runner: Click CLI test runner for invoking commands.
    :param tmpdir: Temporary directory fixture for test file operations.
    :param family: Target MCU family name for template generation.
    :param revision: Target MCU revision for template generation.
    """
    cmd = [
        "famode-image",
        "get-templates",
        "-f",
        family,
        "-r",
        revision,
        "--output",
        f"{tmpdir}/debugmbox",
    ]
    cli_runner.invoke(main, cmd)
    assert os.path.isdir(f"{tmpdir}/debugmbox")


def test_nxpimage_famode_export_cli(cli_runner: CliRunner, tmpdir: Any, data_dir: str) -> None:
    """Test nxpdebugmbox famode-image CLI export functionality.

    This test verifies that the famode-image export command works correctly by:
    1. Setting up a temporary working directory
    2. Using a test configuration file to export a famode image
    3. Verifying that the output file is created successfully

    :param cli_runner: Click CLI test runner for invoking commands
    :param tmpdir: Temporary directory for test files
    :param data_dir: Path to test data directory containing configuration files
    """
    with use_working_directory(tmpdir):
        config_file = os.path.join(data_dir, "famode-image", "famode_image.yaml")
        output_file = os.path.join(tmpdir, "famode.bin")

        cmd = [
            "famode-image",
            "export",
            "-c",
            config_file,
            "-oc",
            f"masterBootOutputFile={output_file}",
        ]
        cli_runner.invoke(main, cmd)
        assert os.path.isfile(output_file)


def test_nxpimage_famode_parse_cli(cli_runner: CliRunner, tmpdir: Any, data_dir: str) -> None:
    """Test nxpdebugmbox famode-image CLI parse command.

    This test verifies that the famode-image parse command correctly processes
    a binary file and generates the expected output directory structure.

    :param cli_runner: Click CLI test runner for invoking commands.
    :param tmpdir: Temporary directory for test output files.
    :param data_dir: Path to test data directory containing input files.
    """
    with use_working_directory(data_dir):
        data_folder = os.path.join(data_dir, "famode-image")
        binary_path = os.path.join(data_folder, "famode.bin")
        out_config = os.path.join(tmpdir, "famode")
        cmd = [
            "famode-image",
            "parse",
            "-f",
            "kw45b41z5",
            "-b",
            binary_path,
            "-o",
            out_config,
        ]
        cli_runner.invoke(main, cmd)
        assert os.path.isdir(out_config)


@pytest.mark.parametrize("auth_type", ["signed", "signed-nxp"])
@pytest.mark.parametrize(
    "family", sorted({family.name for family in get_families("dat", "famode_cert")})
)
def test_nxpdebugmbox_famode_export_without_digest(
    cli_runner: CliRunner, tmpdir: Any, data_dir: str, family: str, auth_type: str
) -> None:
    """Test that the exported FA mode image has no manifest digest.

    The ROM expects the signed FA request to end right after the signature, so the image
    manifest must have no digest flag set and no digest may be appended to the image.

    :param cli_runner: Click CLI test runner for invoking commands.
    :param tmpdir: Temporary directory for test output files.
    :param data_dir: Path to test data directory containing configuration files.
    :param family: Target MCU family name.
    :param auth_type: Image authentication type of the FA mode image.
    """
    with use_working_directory(tmpdir):
        config_file = os.path.join(data_dir, "famode-image", "famode_image.yaml")
        output_file = os.path.join(tmpdir, "famode.bin")
        cmd = [
            "famode-image",
            "export",
            "-c",
            config_file,
            "-oc",
            f"family={family}",
            "-oc",
            f"outputImageAuthenticationType={auth_type}",
            "-oc",
            f"masterBootOutputFile={output_file}",
        ]
        cli_runner.invoke(main, cmd)
        with open(output_file, "rb") as f:
            data = f.read()
    manifest_offset = data.find(b"imgm")
    assert manifest_offset > 0
    manifest_size = int.from_bytes(data[manifest_offset + 12 : manifest_offset + 16], "little")
    manifest_flags = int.from_bytes(data[manifest_offset + 16 : manifest_offset + 20], "little")
    assert manifest_flags == 0
    # Only the ECDSA P-256 signature follows the manifest
    assert len(data) == manifest_offset + manifest_size + 64
