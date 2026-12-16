#!/usr/bin/env python
#
# Copyright 2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""Tests for SDP USB transport interface resolver."""

from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from spsdk.exceptions import SPSDKConnectionError
from spsdk.sdp.interfaces.usb import SdpUSBInterface
from spsdk.sdp.interfaces.usb_ocp import OcpDeviceStatus, SdpUSBOcpInterface
from spsdk.utils.interfaces.device.usb_ocp_device import OcpUsbDevice, OcpUsbIdentity


def _make_prot_cap_fifo() -> bytes:
    """Build PROT_CAP payload with magic + FIFO capability bit set."""
    payload = bytearray(b"OCP RECV")
    payload.extend(b"\x01\x00")  # version
    payload.extend((0x1000).to_bytes(2, byteorder="little"))  # capability bitmap (bit12 fifo)
    payload.extend(b"\x01")  # cms count
    payload.extend(b"\x00")  # max response time exponent
    payload.extend(b"\x00")  # heartbeat exponent
    return bytes(payload)


def test_sdp_usb_interface_scan_combines_hid_and_ocp() -> None:
    """Scan must return interfaces from both HID and OCP backends."""
    hid_iface = MagicMock()
    hid_iface.device = object()
    ocp_iface = MagicMock()
    ocp_iface.device = object()
    with (
        patch(
            "spsdk.sdp.interfaces.usb_hid.SdpUSBHidInterface.scan",
            MagicMock(return_value=[hid_iface]),
        ),
        patch(
            "spsdk.sdp.interfaces.usb_ocp.SdpUSBOcpInterface.scan",
            MagicMock(return_value=[ocp_iface]),
        ),
    ):
        result = SdpUSBInterface.scan()
    assert len(result) == 2
    assert result[0]._interface is hid_iface
    assert result[1]._interface is ocp_iface


def test_sdp_usb_interface_get_devices_merges_backends() -> None:
    """get_devices must combine device maps from both USB backends."""
    with (
        patch(
            "spsdk.sdp.interfaces.usb_hid.SdpUSBHidInterface.get_devices",
            MagicMock(return_value={"dev_hid": []}),
        ),
        patch(
            "spsdk.sdp.interfaces.usb_ocp.SdpUSBOcpInterface.get_devices",
            MagicMock(return_value={"dev_ocp": []}),
        ),
    ):
        devices = SdpUSBInterface.get_devices()
    assert sorted(devices.keys()) == ["dev_hid", "dev_ocp"]


def test_sdp_usb_interface_configure_forwards_to_backend() -> None:
    """Resolver configure must forward settings to selected backend interface."""
    backend = MagicMock()
    backend.device = object()
    interface = SdpUSBInterface(interface=backend)
    interface.configure({"foo": "bar"})
    backend.configure.assert_called_once_with({"foo": "bar"})


def test_sdp_usb_interface_write_file_forwards_to_backend() -> None:
    """Resolver write_file must forward to selected backend when available."""
    backend = MagicMock()
    backend.device = object()
    interface = SdpUSBInterface(interface=backend)
    interface.write_file(b"payload")
    backend.write_file.assert_called_once_with(b"payload")


def test_sdp_usb_ocp_interface_write_file_chunks_payload() -> None:
    """OCP FIFO write_file must split payload according to FIFO transfer-size limit."""

    class MockOcpDevice:
        """Minimal OCP device for protocol-level tests."""

        max_write_transfer_size = 4
        is_opened = True

        def __init__(self) -> None:
            self.calls: list[tuple[int, bytes]] = []
            self.read_calls: list[int] = []

        def write_command(self, command_id: int, payload: bytes) -> None:
            self.calls.append((command_id, payload))

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            self.read_calls.append(command_id)
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                status = bytearray(20)
                status[0] = 0x01  # empty=ready, full=0
                status[4:8] = (0).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                status[16:20] = (1).to_bytes(4, byteorder="little")  # 1 word = 4 bytes max transfer
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                return bytes([0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    device = MockOcpDevice()
    ocp_device: Any = device
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.write_file(b"123456789")
    assert device.calls[0] == (
        SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_CTRL,
        b"\x00\x00\x03\x00\x00\x00",
    )
    data_payloads = [payload for cmd, payload in device.calls[1:] if cmd == 0x2F]
    assert data_payloads == [b"1234", b"5678", b"9"]
    assert device.read_calls.count(SdpUSBOcpInterface.OCP_CMD_PROT_CAP) == 1
    assert device.read_calls.count(SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS) >= 2


def test_sdp_usb_ocp_interface_write_file_adapts_dynamic_fifo_chunk_size() -> None:
    """OCP FIFO write_file must adapt chunk size to current FIFO status values."""

    class MockOcpDevice:
        """Minimal OCP device for dynamic FIFO size tests."""

        max_write_transfer_size = 32
        is_opened = True

        def __init__(self) -> None:
            self.calls: list[tuple[int, bytes]] = []
            self._fifo_reads = 0

        def write_command(self, command_id: int, payload: bytes) -> None:
            self.calls.append((command_id, payload))

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                self._fifo_reads += 1
                status = bytearray(20)
                status[0] = 0x01  # empty=ready, full=0
                status[4:8] = (0).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                words = 1 if self._fifo_reads <= 2 else 2
                status[16:20] = words.to_bytes(4, byteorder="little")
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                return bytes([0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.write_file(b"123456789")
    data_payloads = [payload for cmd, payload in ocp_device.calls if cmd == 0x2F]
    assert data_payloads == [b"1234", b"56789"]


def test_sdp_usb_ocp_interface_limits_chunk_by_available_fifo_space() -> None:
    """OCP FIFO write_file must respect currently available FIFO space from indices."""

    class MockOcpDevice:
        """Minimal OCP device for available-space chunking tests."""

        max_write_transfer_size = 64
        is_opened = True

        def __init__(self) -> None:
            self.calls: list[tuple[int, bytes]] = []
            self._fifo_reads = 0

        def write_command(self, command_id: int, payload: bytes) -> None:
            self.calls.append((command_id, payload))

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                self._fifo_reads += 1
                status = bytearray(20)
                status[0] = 0x01
                status[12:16] = (4).to_bytes(4, byteorder="little")  # fifo_size_words
                status[16:20] = (16).to_bytes(4, byteorder="little")  # max_data_transfer_size_words
                if self._fifo_reads <= 2:
                    status[4:8] = (3).to_bytes(4, byteorder="little")  # write index
                    status[8:12] = (0).to_bytes(4, byteorder="little")  # read index -> 1 word free
                else:
                    status[4:8] = (2).to_bytes(4, byteorder="little")
                    status[8:12] = (0).to_bytes(4, byteorder="little")  # 2 words free
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                return bytes([0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.write_file(b"abcdef")
    data_payloads = [payload for cmd, payload in ocp_device.calls if cmd == 0x2F]
    assert data_payloads == [b"abcd", b"ef"]


def test_sdp_usb_ocp_interface_resets_full_fifo_before_transfer() -> None:
    """OCP FIFO transfer should reset FIFO index if it starts in a stuck full state."""

    class MockOcpDevice:
        """Minimal OCP device simulating full FIFO at first read only."""

        max_write_transfer_size = 8
        is_opened = True

        def __init__(self) -> None:
            self.calls: list[tuple[int, bytes]] = []
            self._fifo_reads = 0

        def write_command(self, command_id: int, payload: bytes) -> None:
            self.calls.append((command_id, payload))

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                self._fifo_reads += 1
                status = bytearray(20)
                status[0] = 0x02 if self._fifo_reads == 1 else 0x01
                status[4:8] = (0).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                status[16:20] = (256).to_bytes(4, byteorder="little")
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                return bytes([0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.write_file(b"1234")
    fifo_ctrl_writes = [
        payload
        for command_id, payload in ocp_device.calls
        if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_CTRL
    ]
    assert fifo_ctrl_writes[:3] == [
        b"\x00\x00\x01\x00\x00\x00",
        b"\x00\x01\x01\x00\x00\x00",
        b"\x00\x00\x01\x00\x00\x00",
    ]


def test_sdp_usb_ocp_interface_polls_ack_for_polling_regions() -> None:
    """OCP FIFO transfer must poll until FIFO is not full and empty=ready."""

    class MockOcpDevice:
        """Minimal OCP device for polling tests."""

        max_write_transfer_size = 4
        is_opened = True

        def __init__(self) -> None:
            self.writes: list[tuple[int, bytes]] = []
            self._fifo_status_reads = 0

        def write_command(self, command_id: int, payload: bytes) -> None:
            self.writes.append((command_id, payload))

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                self._fifo_status_reads += 1
                status = bytearray(20)
                status[4:8] = (0).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                status[16:20] = (256).to_bytes(4, byteorder="little")  # 1024 bytes max transfer
                # Not ready: full=1, empty=0.
                if self._fifo_status_reads < 3:
                    status[0] = 0x02
                else:
                    # Ready: empty=1, full=0.
                    status[0] = 0x01
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                return bytes([0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            if command_id == SdpUSBOcpInterface.OCP_CMD_RECOVERY_STATUS:
                return bytes([0x01, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.configure({"status_poll_sleep": 0.0})
    interface.write_file(b"12345678")
    assert ocp_device._fifo_status_reads >= 3


def test_sdp_usb_ocp_timeout_reports_device_and_recovery_status() -> None:
    """FIFO-ready timeout must include DEVICE_STATUS and RECOVERY_STATUS details."""

    class MockOcpDevice:
        """Minimal OCP device for timeout diagnostics tests."""

        max_write_transfer_size = 4
        is_opened = True

        def write_command(self, command_id: int, payload: bytes) -> None:
            return None

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                status = bytearray(20)
                status[0] = 0x02  # full, not ready
                status[4:8] = (1).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                status[16:20] = (1).to_bytes(4, byteorder="little")
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                return bytes([0x04, 0x00, 0x55, 0xAA, 0x34, 0x12, 0x00])
            if command_id == SdpUSBOcpInterface.OCP_CMD_RECOVERY_STATUS:
                return bytes([0x01, 0x7F])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.configure({"status_poll_count": 2, "status_poll_sleep": 0.0})
    with patch("spsdk.sdp.interfaces.usb_ocp.time.sleep", return_value=None):
        with pytest.raises(SPSDKConnectionError) as exc:
            interface.write_file(b"1234")
    assert "INDIRECT_FIFO_STATUS readiness" in str(exc.value)
    assert "DEVICE_STATUS(state=0x04" in str(exc.value)
    assert "RECOVERY_STATUS(state=0x1" in str(exc.value)


def test_sdp_usb_ocp_fifo_wait_fails_early_on_device_fatal_state() -> None:
    """FIFO wait must stop early when periodic DEVICE_STATUS detects fatal state."""

    class MockOcpDevice:
        """Minimal OCP device for fatal-state detection while polling FIFO readiness."""

        max_write_transfer_size = 4
        is_opened = True

        def __init__(self) -> None:
            self._fifo_reads = 0

        def write_command(self, command_id: int, payload: bytes) -> None:
            return None

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                self._fifo_reads += 1
                status = bytearray(20)
                status[0] = 0x02
                status[4:8] = (1).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                status[16:20] = (1).to_bytes(4, byteorder="little")
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                if self._fifo_reads < 2:
                    return bytes([0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
                return bytes([0x0F, 0x00, 0x21, 0x43, 0x00, 0x00, 0x00])
            if command_id == SdpUSBOcpInterface.OCP_CMD_RECOVERY_STATUS:
                return bytes([0x01, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.configure(
        {"status_poll_count": 50, "status_poll_sleep": 0.0, "status_snapshot_interval": 1}
    )
    with patch("spsdk.sdp.interfaces.usb_ocp.time.sleep", return_value=None):
        with pytest.raises(SPSDKConnectionError, match="fatal state"):
            interface.write_file(b"1234")


def test_sdp_usb_ocp_interface_activation_sends_recovery_ctrl() -> None:
    """Activation flow must issue RECOVERY_CTRL and poll RECOVERY_STATUS to success."""

    class MockOcpDevice:
        """Minimal OCP device for activation tests."""

        max_write_transfer_size = 8
        is_opened = True

        def __init__(self) -> None:
            self.writes: list[tuple[int, bytes]] = []
            self._recovery_reads = 0
            self._device_status_reads = 0

        def write_command(self, command_id: int, payload: bytes) -> None:
            self.writes.append((command_id, payload))

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                status = bytearray(20)
                status[0] = 0x01
                status[4:8] = (0).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                status[16:20] = (256).to_bytes(4, byteorder="little")
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                # pre-activation poll waits for recovery pending (0x04)
                self._device_status_reads += 1
                return bytes([0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            if command_id == SdpUSBOcpInterface.OCP_CMD_RECOVERY_STATUS:
                self._recovery_reads += 1
                # Activation polling: in progress then success.
                if self._recovery_reads < 3:
                    return bytes([0x02, 0x00])
                return bytes([0x03, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.configure({"activate_after_write": True, "status_poll_sleep": 0.0})
    interface.write_file(b"abc")
    assert (SdpUSBOcpInterface.OCP_CMD_RECOVERY_CTRL, b"\x00\x01\x0f") in ocp_device.writes


def test_sdp_usb_ocp_activation_timeout_includes_status_snapshot() -> None:
    """Activation timeout must include diagnostic status snapshot."""

    class MockOcpDevice:
        """Minimal OCP device for activation-timeout diagnostics."""

        max_write_transfer_size = 8
        is_opened = True

        def write_command(self, command_id: int, payload: bytes) -> None:
            return None

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                status = bytearray(20)
                status[0] = 0x01
                status[4:8] = (0).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                status[16:20] = (256).to_bytes(4, byteorder="little")
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                return bytes([0x04, 0x00, 0x10, 0x00, 0x22, 0x11, 0x00])
            if command_id == SdpUSBOcpInterface.OCP_CMD_RECOVERY_STATUS:
                return bytes([0x02, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.configure(
        {"activate_after_write": True, "status_poll_count": 2, "status_poll_sleep": 0.0}
    )
    with patch("spsdk.sdp.interfaces.usb_ocp.time.sleep", return_value=None):
        with pytest.raises(SPSDKConnectionError) as exc:
            interface.write_file(b"abc")
    assert "activation status" in str(exc.value)
    assert "DEVICE_STATUS(state=0x04" in str(exc.value)
    assert "RECOVERY_STATUS(state=0x2" in str(exc.value)


def test_sdp_usb_ocp_activation_waits_without_in_progress_state() -> None:
    """Activation must not finish early when recovery status is non-terminal but not in-progress."""

    class MockOcpDevice:
        """Minimal OCP device for activation wait behavior."""

        max_write_transfer_size = 8
        is_opened = True

        def write_command(self, command_id: int, payload: bytes) -> None:
            return None

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                status = bytearray(20)
                status[0] = 0x01
                status[4:8] = (0).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                status[16:20] = (256).to_bytes(4, byteorder="little")
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                return bytes([0x04, 0x00, 0x10, 0x00, 0x22, 0x11, 0x00])
            if command_id == SdpUSBOcpInterface.OCP_CMD_RECOVERY_STATUS:
                return bytes([0x00, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.configure(
        {"activate_after_write": True, "status_poll_count": 2, "status_poll_sleep": 0.0}
    )
    with patch("spsdk.sdp.interfaces.usb_ocp.time.sleep", return_value=None):
        with pytest.raises(SPSDKConnectionError) as exc:
            interface.write_file(b"abc")
    assert "activation status" in str(exc.value)


def test_sdp_usb_ocp_activation_accepts_awaiting_image_pending_state() -> None:
    """Activation should tolerate persistent awaiting-image + recovery-pending handoff state."""

    class MockOcpDevice:
        """Minimal OCP device for activation handoff compatibility behavior."""

        max_write_transfer_size = 8
        is_opened = True

        def write_command(self, command_id: int, payload: bytes) -> None:
            return None

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                status = bytearray(20)
                status[0] = 0x01
                status[4:8] = (0).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                status[16:20] = (256).to_bytes(4, byteorder="little")
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                return bytes([0x04, 0x00, 0x10, 0x00, 0x22, 0x11, 0x00])
            if command_id == SdpUSBOcpInterface.OCP_CMD_RECOVERY_STATUS:
                return bytes([0x01, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.configure(
        {"activate_after_write": True, "status_poll_count": 2, "status_poll_sleep": 0.0}
    )
    interface.write_file(b"abc")


def test_sdp_usb_ocp_activation_accepts_running_recovery_image_device_state() -> None:
    """Activation should finish when DEVICE_STATUS reports running recovery image."""

    class MockOcpDevice:
        """Minimal OCP device for post-activation device-state completion."""

        max_write_transfer_size = 8
        is_opened = True

        def __init__(self) -> None:
            self._recovery_reads = 0
            self._device_status_reads = 0

        def write_command(self, command_id: int, payload: bytes) -> None:
            return None

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                status = bytearray(20)
                status[0] = 0x01
                status[4:8] = (0).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                status[16:20] = (256).to_bytes(4, byteorder="little")
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_RECOVERY_STATUS:
                self._recovery_reads += 1
                # Not success/in-progress, completion must come from DEVICE_STATUS.
                return bytes([0x00, 0x00])
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                self._device_status_reads += 1
                if self._device_status_reads <= 2:
                    # Post-download check and pre-activation wait.
                    return bytes([0x04, 0x00, 0x10, 0x00, 0x22, 0x11, 0x00])
                # Activation poll completion via DEVICE_STATUS.
                return bytes([0x05, 0x00, 0x10, 0x00, 0x22, 0x11, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.configure(
        {"activate_after_write": True, "status_poll_count": 5, "status_poll_sleep": 0.0}
    )
    interface.write_file(b"abc")


def test_sdp_usb_ocp_ignores_device_status_protocol_error_from_read_fallback() -> None:
    """EP0 fallback-length DEVICE_STATUS protocol error 0x02 should not abort transfer."""

    class MockOcpDevice:
        """Minimal OCP device exposing fallback marker for DEVICE_STATUS reads."""

        max_write_transfer_size = 8
        is_opened = True

        def __init__(self) -> None:
            self.last_read_fallback_command_id: int | None = None

        def write_command(self, command_id: int, payload: bytes) -> None:
            return None

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            self.last_read_fallback_command_id = None
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                status = bytearray(20)
                status[0] = 0x01
                status[4:8] = (0).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                status[16:20] = (256).to_bytes(4, byteorder="little")
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                self.last_read_fallback_command_id = SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS
                return bytes([0x04, 0x02, 0x11, 0x00, 0x00, 0x00, 0x00])
            if command_id == SdpUSBOcpInterface.OCP_CMD_RECOVERY_STATUS:
                return bytes([0x01, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.write_file(b"abc")


def test_sdp_usb_ocp_activation_tolerates_post_activation_pipe_error() -> None:
    """Activation verification should tolerate expected USB disconnect after RECOVERY_CTRL write."""

    class MockOcpDevice:
        """Minimal OCP device that disconnects right after activation command."""

        max_write_transfer_size = 8
        is_opened = True

        def __init__(self) -> None:
            self.activation_written = False

        def write_command(self, command_id: int, payload: bytes) -> None:
            if command_id == SdpUSBOcpInterface.OCP_CMD_RECOVERY_CTRL:
                self.activation_written = True

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                status = bytearray(20)
                status[0] = 0x01
                status[4:8] = (0).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                status[16:20] = (256).to_bytes(4, byteorder="little")
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                return bytes([0x04, 0x00, 0x10, 0x00, 0x22, 0x11, 0x00])
            if command_id == SdpUSBOcpInterface.OCP_CMD_RECOVERY_STATUS:
                if self.activation_written:
                    raise SPSDKConnectionError("[Errno 32] Pipe error")
                return bytes([0x01, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.configure({"activate_after_write": True, "status_poll_sleep": 0.0})
    interface.write_file(b"abc")


def test_sdp_usb_ocp_activation_tolerates_post_activation_errno5_io_error() -> None:
    """Activation verification should tolerate expected USB disconnect surfaced as Errno 5."""

    class MockOcpDevice:
        """Minimal OCP device that reports Errno 5 right after activation command."""

        max_write_transfer_size = 8
        is_opened = True

        def __init__(self) -> None:
            self.activation_written = False

        def write_command(self, command_id: int, payload: bytes) -> None:
            if command_id == SdpUSBOcpInterface.OCP_CMD_RECOVERY_CTRL:
                self.activation_written = True

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            if command_id == SdpUSBOcpInterface.OCP_CMD_INDIRECT_FIFO_STATUS:
                status = bytearray(20)
                status[0] = 0x01
                status[4:8] = (0).to_bytes(4, byteorder="little")
                status[8:12] = (0).to_bytes(4, byteorder="little")
                status[12:16] = (256).to_bytes(4, byteorder="little")
                status[16:20] = (256).to_bytes(4, byteorder="little")
                return bytes(status)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                return bytes([0x04, 0x00, 0x10, 0x00, 0x22, 0x11, 0x00])
            if command_id == SdpUSBOcpInterface.OCP_CMD_RECOVERY_STATUS:
                if self.activation_written:
                    raise SPSDKConnectionError("[Errno 5] Input/Output Error")
                return bytes([0x01, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    interface.configure({"activate_after_write": True, "status_poll_sleep": 0.0})
    interface.write_file(b"abc")


def test_sdp_usb_ocp_ignores_protocol_error_in_wait_and_activation_context() -> None:
    """DEVICE_STATUS protocol_error 0x02 in transient contexts should not abort progress checks."""

    class MockOcpDevice:
        """Minimal OCP device for direct status-validation checks."""

        max_write_transfer_size = 8
        is_opened = True

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    interface = SdpUSBOcpInterface(device=MockOcpDevice())  # type: ignore[arg-type]
    interface._validate_device_status(  # pylint: disable=protected-access
        OcpDeviceStatus(
            state=0x04,
            protocol_error=0x02,
            recovery_reason_code=0x0011,
            heartbeat=0x0000,
            vendor_status=b"",
            raw=b"",
        ),
        context="fifo-ready-wait",
    )
    interface._validate_device_status(  # pylint: disable=protected-access
        OcpDeviceStatus(
            state=0x04,
            protocol_error=0x02,
            recovery_reason_code=0x0011,
            heartbeat=0x0000,
            vendor_status=b"",
            raw=b"",
        ),
        context="activation",
    )
    with pytest.raises(SPSDKConnectionError):
        interface._validate_device_status(  # pylint: disable=protected-access
            OcpDeviceStatus(
                state=0x04,
                protocol_error=0x02,
                recovery_reason_code=0x0011,
                heartbeat=0x0000,
                vendor_status=b"",
                raw=b"",
            ),
            context="post-download",
        )


def test_ocp_usb_scan_tolerates_string_descriptor_read_failures() -> None:
    """OCP scan must not fail when USB string descriptors are inaccessible."""

    class MockInterface:
        """Minimal OCP interface descriptor."""

        bInterfaceClass = OcpUsbDevice.OCP_INTERFACE_CLASS
        bInterfaceSubClass = OcpUsbDevice.OCP_INTERFACE_SUBCLASS
        bInterfaceProtocol = OcpUsbDevice.OCP_INTERFACE_PROTOCOL
        bInterfaceNumber = 1

    class MockConfig(list):
        """Minimal pyusb-like configuration container."""

    class MockUsbDevice:
        """Minimal pyusb-like device with failing string descriptor reads."""

        idVendor = 0x1FC9
        idProduct = 0x002D
        bus = 3
        address = 38

        @property
        def manufacturer(self) -> str:
            raise NotImplementedError("Operation not supported or unimplemented on this platform")

        @property
        def product(self) -> str:
            raise NotImplementedError("Operation not supported or unimplemented on this platform")

        @property
        def serial_number(self) -> str:
            raise NotImplementedError("Operation not supported or unimplemented on this platform")

        def __iter__(self) -> Any:
            return iter([MockConfig([MockInterface()])])

    with patch(
        "spsdk.utils.interfaces.device.usb_ocp_device.usb.core.find",
        MagicMock(return_value=[MockUsbDevice()]),
    ):
        devices = OcpUsbDevice.scan()

    assert len(devices) == 1
    assert devices[0].identity.vid == 0x1FC9
    assert devices[0].identity.pid == 0x002D
    assert devices[0].identity.product == ""


def test_ocp_usb_read_command_uses_advertised_max_read_size() -> None:
    """OCP READ must request advertised max transfer size on first attempt."""

    class MockCtrlDevice:
        """Mock pyusb device for ctrl_transfer tests."""

        def __init__(self) -> None:
            self.requested_lengths: list[int] = []

        def ctrl_transfer(self, **kwargs: Any) -> bytes:
            self.requested_lengths.append(int(kwargs["data_or_wLength"]))
            return bytes([0x03, 0x00, 0x11, 0x22])

    identity = OcpUsbIdentity(
        vid=0x1FC9,
        pid=0x002D,
        bus=1,
        address=1,
        interface_number=0,
        serial_number="",
        manufacturer="",
        product="",
    )
    device = OcpUsbDevice(identity=identity)
    device._device = MockCtrlDevice()  # pylint: disable=protected-access
    device._opened = True  # pylint: disable=protected-access
    device.max_read_transfer_size = 0x4000

    data = device.read_command(SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS, expected_length=2)

    assert data[:2] == bytes([0x03, 0x00])
    assert device._device.requested_lengths == [0x4000]  # pylint: disable=protected-access


def test_ocp_usb_read_command_fallbacks_to_expected_length_on_errno22() -> None:
    """OCP READ must retry with expected minimum length on host limitation errors."""

    class MockCtrlDevice:
        """Mock pyusb device with host/backend read-size limitation."""

        def __init__(self) -> None:
            self.requested_lengths: list[int] = []

        def ctrl_transfer(self, **kwargs: Any) -> bytes:
            length = int(kwargs["data_or_wLength"])
            self.requested_lengths.append(length)
            if length == 0x4000:
                raise RuntimeError("[Errno 22] Invalid argument")
            return bytes([0x03, 0x00])

    identity = OcpUsbIdentity(
        vid=0x1FC9,
        pid=0x002D,
        bus=1,
        address=1,
        interface_number=0,
        serial_number="",
        manufacturer="",
        product="",
    )
    device = OcpUsbDevice(identity=identity)
    device._device = MockCtrlDevice()  # pylint: disable=protected-access
    device._opened = True  # pylint: disable=protected-access
    device.max_read_transfer_size = 0x4000

    data = device.read_command(SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS, expected_length=2)
    assert data == bytes([0x03, 0x00])
    assert device._device.requested_lengths == [0x4000, 2]  # pylint: disable=protected-access


def test_sdp_usb_ocp_prot_cap_reads_minimum_required_length() -> None:
    """PROT_CAP read must require only the mandatory 15-byte payload."""

    class MockOcpDevice:
        """Minimal OCP device capturing expected length for PROT_CAP."""

        max_write_transfer_size = 64
        is_opened = True

        def __init__(self) -> None:
            self.expected_lengths: list[int | None] = []

        def write_command(self, command_id: int, payload: bytes) -> None:
            return None

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            self.expected_lengths.append(expected_length)
            if command_id == SdpUSBOcpInterface.OCP_CMD_PROT_CAP:
                return _make_prot_cap_fifo()
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    cap = interface.get_protocol_capabilities()

    assert cap.magic == b"OCP RECV"
    assert ocp_device.expected_lengths == [15]


def test_sdp_usb_ocp_device_status_reads_minimum_required_length() -> None:
    """DEVICE_STATUS read must request at least the mandatory 7-byte payload."""

    class MockOcpDevice:
        """Minimal OCP device capturing expected length for DEVICE_STATUS."""

        max_write_transfer_size = 64
        is_opened = True

        def __init__(self) -> None:
            self.expected_lengths: list[int | None] = []

        def write_command(self, command_id: int, payload: bytes) -> None:
            return None

        def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
            self.expected_lengths.append(expected_length)
            if command_id == SdpUSBOcpInterface.OCP_CMD_DEVICE_STATUS:
                return bytes([0x04, 0x00, 0x00, 0x00, 0x12, 0x34, 0x00])
            return b""

        def open(self) -> None:
            return None

        def close(self) -> None:
            return None

    ocp_device: Any = MockOcpDevice()
    interface = SdpUSBOcpInterface(device=ocp_device)
    status = interface.get_device_status()

    assert status.state == 0x04
    assert status.protocol_error == 0
    assert ocp_device.expected_lengths == [7]
