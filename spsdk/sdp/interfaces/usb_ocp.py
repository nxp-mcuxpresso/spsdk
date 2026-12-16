#!/usr/bin/env python
#
# Copyright 2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""USB OCP interface implementation for Serial Download Protocol (SDP)."""

from __future__ import annotations

import re
import struct
import time
from dataclasses import dataclass

from typing_extensions import Self

from spsdk import get_logger
from spsdk.exceptions import SPSDKConnectionError, SPSDKUnsupportedOperation
from spsdk.sdp.commands import CmdResponse
from spsdk.sdp.protocol.base import SDPProtocolBase
from spsdk.utils.database import DatabaseManager, UsbId
from spsdk.utils.interfaces.commands import CmdPacketBase
from spsdk.utils.interfaces.device.usb_ocp_device import OcpUsbDevice

logger = get_logger(__name__)


@dataclass
class OcpProtCapabilities:
    """Decoded OCP `PROT_CAP` command response."""

    bitmap: int
    version: int
    cms_count: int
    max_response_time_exponent: int
    heartbeat_period_exponent: int
    magic: bytes
    raw: bytes

    @property
    def supports_indirect_window(self) -> bool:
        """Return True if INDIRECT window commands are supported."""
        return bool(self.bitmap & (1 << 5))

    @property
    def supports_indirect_fifo(self) -> bool:
        """Return True if INDIRECT FIFO commands are supported."""
        return bool(self.bitmap & (1 << 12))

    @classmethod
    def parse(cls, data: bytes) -> "OcpProtCapabilities":
        """Parse OCP protocol capabilities from raw response bytes."""
        payload = data + b"\x00" * max(0, 15 - len(data))
        return cls(
            bitmap=int.from_bytes(payload[10:12], byteorder="little"),
            version=int.from_bytes(payload[8:10], byteorder="little"),
            cms_count=payload[12],
            max_response_time_exponent=payload[13],
            heartbeat_period_exponent=payload[14],
            magic=payload[0:8],
            raw=data,
        )


@dataclass
class OcpDeviceStatus:
    """Decoded OCP `DEVICE_STATUS` command response."""

    state: int
    protocol_error: int
    recovery_reason_code: int
    heartbeat: int
    vendor_status: bytes
    raw: bytes

    @property
    def is_recovery_pending(self) -> bool:
        """Return True if device reports Recovery Pending state."""
        return self.state == 0x04

    @property
    def is_boot_failure(self) -> bool:
        """Return True if device reports Boot Failure state."""
        return self.state == 0x0E

    @property
    def is_fatal_error(self) -> bool:
        """Return True if device reports Fatal Error state."""
        return self.state == 0x0F

    @property
    def is_recovery_completed(self) -> bool:
        """Return True when device reports post-recovery running/healthy state."""
        return self.state in {0x01, 0x05}

    @classmethod
    def parse(cls, data: bytes) -> "OcpDeviceStatus":
        """Parse OCP device status from raw response bytes."""
        if len(data) < 7:
            raise SPSDKConnectionError(
                f"OCP DEVICE_STATUS response too short: expected at least 7 bytes, got {len(data)}."
            )
        vendor_status_length = data[6]
        expected_total_length = 7 + vendor_status_length
        if len(data) < expected_total_length:
            raise SPSDKConnectionError(
                "OCP DEVICE_STATUS response incomplete: "
                f"declared vendor status length={vendor_status_length}, "
                f"got total {len(data)} bytes, expected at least {expected_total_length} bytes."
            )
        return cls(
            state=data[0],
            protocol_error=data[1],
            recovery_reason_code=int.from_bytes(data[2:4], byteorder="little"),
            heartbeat=int.from_bytes(data[4:6], byteorder="little"),
            vendor_status=data[7:expected_total_length],
            raw=data,
        )


@dataclass
class OcpIndirectStatus:
    """Decoded OCP `INDIRECT_STATUS` command response."""

    flags: int
    region_type: int
    size_words: int
    raw: bytes

    @property
    def overflow(self) -> bool:
        """Return True if memory window wrapped around."""
        return bool(self.flags & 0x01)

    @property
    def read_only_error(self) -> bool:
        """Return True if write was attempted to read-only region."""
        return bool(self.flags & 0x02)

    @property
    def ack(self) -> bool:
        """Return True if polling region acknowledges next transfer."""
        return bool(self.flags & 0x04)

    @property
    def polling_error(self) -> bool:
        """Return True if transfer happened while polling region was not ready."""
        return bool(self.flags & 0x08)

    @property
    def write_only_error(self) -> bool:
        """Return True if read was attempted from write-only region."""
        return bool(self.flags & 0x10)

    @property
    def polling_required(self) -> bool:
        """Return True if region requires ACK polling between transfers."""
        return bool(self.region_type & 0x80)

    @property
    def unsupported_region(self) -> bool:
        """Return True if selected region is unsupported."""
        return bool((self.region_type & 0x07) == 0x07)

    @property
    def size_bytes(self) -> int:
        """Return region size in bytes."""
        return self.size_words * 4

    @classmethod
    def parse(cls, data: bytes) -> "OcpIndirectStatus":
        """Parse OCP indirect status from raw response bytes."""
        payload = data + b"\x00" * max(0, 6 - len(data))
        return cls(
            flags=payload[0],
            region_type=payload[1],
            size_words=int.from_bytes(payload[2:6], byteorder="little"),
            raw=data,
        )


@dataclass
class OcpRecoveryStatus:
    """Decoded OCP `RECOVERY_STATUS` command response."""

    state: int
    image_index: int
    vendor_status: int
    raw: bytes

    @property
    def is_success(self) -> bool:
        """Return True when recovery finished successfully."""
        return self.state == 0x3

    @property
    def is_failed(self) -> bool:
        """Return True when recovery entered one of failure states."""
        return self.state in {0xC, 0xD, 0xE, 0xF}

    @property
    def is_in_progress(self) -> bool:
        """Return True when recovery process is still running."""
        return self.state in {0x1, 0x2}

    @classmethod
    def parse(cls, data: bytes) -> "OcpRecoveryStatus":
        """Parse OCP recovery status from raw response bytes."""
        payload = data + b"\x00" * max(0, 2 - len(data))
        return cls(
            state=payload[0] & 0x0F,
            image_index=(payload[0] >> 4) & 0x0F,
            vendor_status=payload[1],
            raw=data,
        )


@dataclass
class OcpIndirectFifoStatus:
    """Decoded OCP `INDIRECT_FIFO_STATUS` command response."""

    flags: int
    write_index_words: int
    read_index_words: int
    fifo_size_words: int
    raw: bytes
    max_data_transfer_size_words: int

    @property
    def is_empty(self) -> bool:
        """Return True if FIFO indicates readiness for next transfer."""
        return bool(self.flags & 0x01)

    @property
    def is_full(self) -> bool:
        """Return True if FIFO cannot currently accept more data."""
        return bool(self.flags & 0x02)

    @property
    def available_data_words(self) -> int:
        """Return currently available FIFO space in 32-bit words."""
        if self.is_full or self.fifo_size_words == 0:
            return 0
        if self.write_index_words >= self.read_index_words:
            used = self.write_index_words - self.read_index_words
        else:
            used = self.fifo_size_words - (self.read_index_words - self.write_index_words)
        return max(self.fifo_size_words - used, 0)

    @property
    def available_data_bytes(self) -> int:
        """Return currently available FIFO space in bytes."""
        return self.available_data_words * 4

    @property
    def max_data_transfer_size_bytes(self) -> int:
        """Return maximum transfer size per FIFO_DATA transaction in bytes."""
        return self.max_data_transfer_size_words * 4

    @classmethod
    def parse(cls, data: bytes) -> "OcpIndirectFifoStatus":
        """Parse OCP indirect FIFO status from raw response bytes."""
        payload = data + b"\x00" * max(0, 20 - len(data))
        return cls(
            flags=payload[0],
            write_index_words=int.from_bytes(payload[4:8], byteorder="little"),
            read_index_words=int.from_bytes(payload[8:12], byteorder="little"),
            fifo_size_words=int.from_bytes(payload[12:16], byteorder="little"),
            raw=data,
            max_data_transfer_size_words=int.from_bytes(payload[16:20], byteorder="little"),
        )


class SdpUSBOcpInterface(SDPProtocolBase):
    """SDP USB OCP interface for NXP MCU communication."""

    device: OcpUsbDevice
    identifier = "usb_ocp"
    transport = "ocp"
    OCP_CMD_PROT_CAP = 0x22
    OCP_CMD_DEVICE_STATUS = 0x24
    OCP_CMD_RECOVERY_CTRL = 0x26
    OCP_CMD_RECOVERY_STATUS = 0x27
    OCP_CMD_INDIRECT_CTRL = 0x29
    OCP_CMD_INDIRECT_STATUS = 0x2A
    OCP_CMD_INDIRECT_DATA = 0x2B
    OCP_CMD_INDIRECT_FIFO_CTRL = 0x2D
    OCP_CMD_INDIRECT_FIFO_STATUS = 0x2E
    OCP_CMD_INDIRECT_FIFO_DATA = 0x2F

    def __init__(self, device: OcpUsbDevice) -> None:
        """Initialize the SdpUSBOcpInterface object."""
        self.cms_index = 0
        self.activate_after_write = False
        self.activate_code = 0x0F
        self.check_protocol_capabilities = True
        self.poll_indirect_status = True
        self.verify_recovery_status = True
        self.status_poll_count = 64
        self.status_poll_sleep = 0.01
        self.status_snapshot_interval = 10
        self._last_protocol_error: int | None = None
        super().__init__(device=device)

    def open(self) -> None:
        """Open the underlying OCP USB device."""
        self.device.open()

    def close(self) -> None:
        """Close the underlying OCP USB device."""
        self.device.close()

    @property
    def is_opened(self) -> bool:
        """Indicates whether the interface is open."""
        return self.device.is_opened

    def write_command(self, packet: CmdPacketBase) -> None:
        """OCP transport does not accept SDP command packets."""
        raise SPSDKUnsupportedOperation(
            "OCP transport does not support SDP command packets. Use SDPS image transfer flow."
        )

    def write_data(self, data: bytes) -> None:
        """Write image data using OCP indirect data transfer."""
        self.write_file(data)

    def read(self, length: int | None = None) -> CmdResponse:
        """Read is not part of OCP SDPS image download flow."""
        raise SPSDKUnsupportedOperation("Read operation is not supported for OCP SDPS transport.")

    def configure(self, config: dict) -> None:
        """Configure OCP transfer behavior."""
        self.cms_index = int(config.get("cms_index", 0))
        self.activate_after_write = bool(config.get("activate_after_write", False))
        self.activate_code = int(config.get("activate_code", self.activate_code))
        self.check_protocol_capabilities = bool(
            config.get("check_protocol_capabilities", self.check_protocol_capabilities)
        )
        self.poll_indirect_status = bool(
            config.get("poll_indirect_status", self.poll_indirect_status)
        )
        self.verify_recovery_status = bool(
            config.get("verify_recovery_status", self.verify_recovery_status)
        )
        self.status_poll_count = int(config.get("status_poll_count", self.status_poll_count))
        self.status_poll_sleep = float(config.get("status_poll_sleep", self.status_poll_sleep))
        self.status_snapshot_interval = int(
            config.get("status_snapshot_interval", self.status_snapshot_interval)
        )
        logger.debug(
            f"Configured OCP interface: cms_index={self.cms_index} "
            f"activate_after_write={self.activate_after_write} "
            f"activate_code=0x{self.activate_code:02X} "
            f"check_cap={self.check_protocol_capabilities} "
            f"poll_status={self.poll_indirect_status} "
            f"verify_recovery={self.verify_recovery_status} "
            f"poll_count={self.status_poll_count} poll_sleep={self.status_poll_sleep:.3f} "
            f"snapshot_interval={self.status_snapshot_interval}"
        )

    def write_file(self, data: bytes) -> None:
        """Transfer SDPS image data using OCP EP0 commands."""
        logger.debug(f"Starting OCP SDPS image transfer, image_size={len(data)}")
        prot_cap = self.get_protocol_capabilities() if self.check_protocol_capabilities else None
        if prot_cap:
            logger.debug(
                f"OCP PROT_CAP: magic={prot_cap.magic!r} version=0x{prot_cap.version:04X} "
                f"bitmap=0x{prot_cap.bitmap:04X} cms_count={prot_cap.cms_count} "
                f"indirect_window={prot_cap.supports_indirect_window} "
                f"indirect_fifo={prot_cap.supports_indirect_fifo}"
            )
        if prot_cap and prot_cap.supports_indirect_fifo:
            self._write_file_fifo(data)
        elif prot_cap and prot_cap.supports_indirect_window:
            self._write_file_indirect_window(data)
        elif not prot_cap:
            self._write_file_fifo(data)
        else:
            raise SPSDKConnectionError(
                "OCP device does not advertise supported data path "
                "(neither INDIRECT window bit5 nor INDIRECT FIFO bit12)."
            )
        device_status = self.get_device_status()
        logger.debug(
            f"Post-download DEVICE_STATUS: state=0x{device_status.state:02X} "
            f"protocol_error=0x{device_status.protocol_error:02X}"
        )
        self._validate_device_status(device_status, context="post-download")
        if self.activate_after_write:
            logger.info("OCP image upload finished; starting recovery image activation.")
            self.activate_recovery_image()

    def _write_file_indirect_window(self, data: bytes) -> None:
        """Transfer data using OCP INDIRECT window interface."""
        self._set_indirect_offset(self.cms_index, 0)
        indirect_status = self.get_indirect_status() if self.poll_indirect_status else None
        if indirect_status:
            logger.debug(
                f"Initial INDIRECT_STATUS: flags=0x{indirect_status.flags:02X} "
                f"region_type=0x{indirect_status.region_type:02X} "
                f"size={indirect_status.size_bytes} bytes"
            )
            self._validate_indirect_status(indirect_status, context="initial")
        chunk_size = max(1, int(self.device.max_write_transfer_size))
        total_chunks = (len(data) + chunk_size - 1) // chunk_size if data else 0
        for chunk_index, offset in enumerate(range(0, len(data), chunk_size), start=1):
            payload = data[offset : offset + chunk_size]
            logger.trace(
                f"OCP INDIRECT_DATA chunk {chunk_index}/{total_chunks}, "
                f"offset={offset} size={len(payload)}"
            )
            self.device.write_command(
                command_id=self.OCP_CMD_INDIRECT_DATA,
                payload=payload,
            )
            if self.poll_indirect_status and indirect_status and indirect_status.polling_required:
                self._wait_for_indirect_ack()
        if self.poll_indirect_status:
            final_status = self.get_indirect_status()
            logger.debug(
                f"Final INDIRECT_STATUS: flags=0x{final_status.flags:02X} "
                f"region_type=0x{final_status.region_type:02X} "
                f"size={final_status.size_bytes} bytes"
            )
            self._validate_indirect_status(final_status, context="final")

    def _write_file_fifo(self, data: bytes) -> None:
        """Transfer data using OCP INDIRECT FIFO interface."""
        image_size_words = max(1, (len(data) + 3) // 4)
        logger.debug(
            f"Initializing INDIRECT_FIFO_CTRL cms={self.cms_index} image_size_words={image_size_words}"
        )
        self._set_indirect_fifo_ctrl(self.cms_index, image_size_words)
        fifo_status = self.get_indirect_fifo_status()
        if fifo_status.is_full and fifo_status.available_data_words == 0:
            logger.warning(
                "OCP INDIRECT_FIFO_STATUS reports full FIFO immediately after initialization; "
                "issuing FIFO index reset and retrying initialization."
            )
            self._set_indirect_fifo_ctrl(self.cms_index, image_size_words, reset_index=True)
            self._set_indirect_fifo_ctrl(self.cms_index, image_size_words)
            fifo_status = self.get_indirect_fifo_status()
        max_chunk_size = self._get_fifo_chunk_size(fifo_status)
        logger.debug(
            f"FIFO transfer limits: usb_write_max={self.device.max_write_transfer_size} "
            f"fifo_max={fifo_status.max_data_transfer_size_bytes} "
            f"fifo_available={fifo_status.available_data_bytes} "
            f"chunk_cap={max_chunk_size}"
        )
        offset = 0
        chunk_index = 0
        while offset < len(data):
            fifo_status = self._wait_for_fifo_ready()
            max_chunk_size = self._get_fifo_chunk_size(fifo_status)
            chunk_size = min(
                fifo_status.available_data_bytes,
                max_chunk_size,
                len(data) - offset,
            )
            if chunk_size <= 0:
                raise SPSDKConnectionError(
                    "OCP INDIRECT_FIFO_STATUS reported no transferable FIFO space."
                )
            chunk_index += 1
            payload = data[offset : offset + chunk_size]
            logger.trace(
                f"OCP INDIRECT_FIFO_DATA chunk {chunk_index}, "
                f"offset={offset} size={len(payload)}"
            )
            self.device.write_command(
                command_id=self.OCP_CMD_INDIRECT_FIFO_DATA,
                payload=payload,
            )
            offset += len(payload)

    def _set_indirect_offset(self, cms_index: int, offset: int) -> None:
        """Set OCP indirect write cursor."""
        payload = struct.pack("<BBI", cms_index, 0x00, offset)
        logger.debug(f"Setting OCP INDIRECT_CTRL: cms={cms_index} offset=0x{offset:08X}")
        self.device.write_command(command_id=self.OCP_CMD_INDIRECT_CTRL, payload=payload)

    def _set_indirect_fifo_ctrl(
        self, cms_index: int, image_size_words: int, reset_index: bool = False
    ) -> None:
        """Initialize OCP indirect FIFO transfer parameters."""
        payload = struct.pack("<BBI", cms_index, 0x01 if reset_index else 0x00, image_size_words)
        self.device.write_command(command_id=self.OCP_CMD_INDIRECT_FIFO_CTRL, payload=payload)

    def activate_recovery_image(self) -> None:
        """Activate uploaded recovery image through OCP RECOVERY_CTRL."""
        self._wait_for_recovery_pending()
        payload = struct.pack("<BBB", self.cms_index, 0x01, self.activate_code & 0xFF)
        logger.debug(
            f"Sending RECOVERY_CTRL activation: cms={self.cms_index} "
            f"selection=0x01 activate=0x{self.activate_code:02X}"
        )
        self.device.write_command(command_id=self.OCP_CMD_RECOVERY_CTRL, payload=payload)
        if not self.verify_recovery_status:
            return
        for poll_index in range(1, self.status_poll_count + 1):
            try:
                status = self.get_recovery_status()
            except SPSDKConnectionError as exc:
                if self._is_expected_post_activation_disconnect(exc):
                    logger.info(
                        "Recovery image activation was sent and USB transport disconnected during "
                        "handoff; target likely switched to the recovery application."
                    )
                    return
                raise
            logger.trace(
                f"RECOVERY_STATUS poll {poll_index}/{self.status_poll_count}: "
                f"state=0x{status.state:X} image_index={status.image_index} "
                f"vendor=0x{status.vendor_status:02X}"
            )
            self._validate_recovery_status(status, context="activation")
            device_status = self.get_device_status()
            self._validate_device_status(device_status, context="activation")
            if status.is_success or device_status.is_recovery_completed:
                return
            if status.state == 0x1 and device_status.is_recovery_pending:
                logger.info(
                    "Recovery image activation accepted; target reports transition in progress "
                    "(AWAITING_IMAGE/RECOVERY_PENDING)."
                )
                return
            if poll_index == self.status_poll_count:
                status_snapshot = self._format_status_snapshot()
                raise SPSDKConnectionError(
                    "Timeout while waiting for recovery image activation status. "
                    f"{status_snapshot}"
                )
            time.sleep(self.status_poll_sleep)

    @staticmethod
    def _is_expected_post_activation_disconnect(exc: SPSDKConnectionError) -> bool:
        """Return True for known transport-disconnect errors after successful activation write."""
        error_text = str(exc).lower()
        errno_match = re.search(r"errno\s+(\d+)", error_text, flags=re.IGNORECASE)
        if errno_match:
            if int(errno_match.group(1)) in {5, 32}:
                return True
        return any(
            token in error_text
            for token in (
                "pipe error",
                "winerror 1167",
                "device not functioning",
            )
        )

    def get_protocol_capabilities(self) -> OcpProtCapabilities:
        """Read and decode OCP protocol capabilities."""
        data = self.device.read_command(self.OCP_CMD_PROT_CAP, expected_length=15)
        logger.trace(f"OCP PROT_CAP raw: {data.hex()}")
        return OcpProtCapabilities.parse(data)

    def get_indirect_status(self) -> OcpIndirectStatus:
        """Read and decode OCP indirect status."""
        data = self.device.read_command(self.OCP_CMD_INDIRECT_STATUS, expected_length=6)
        logger.trace(f"OCP INDIRECT_STATUS raw: {data.hex()}")
        return OcpIndirectStatus.parse(data)

    def get_recovery_status(self) -> OcpRecoveryStatus:
        """Read and decode OCP recovery status."""
        data = self.device.read_command(self.OCP_CMD_RECOVERY_STATUS, expected_length=2)
        logger.trace(f"OCP RECOVERY_STATUS raw: {data.hex()}")
        return OcpRecoveryStatus.parse(data)

    def get_device_status(self) -> OcpDeviceStatus:
        """Read OCP device status payload."""
        data = self.device.read_command(self.OCP_CMD_DEVICE_STATUS, expected_length=7)
        logger.trace(f"OCP DEVICE_STATUS raw: {data.hex()}")
        status = OcpDeviceStatus.parse(data)
        if status.protocol_error != 0:
            fallback_cmd = getattr(self.device, "last_read_fallback_command_id", None)
            if status.protocol_error == 0x02 and fallback_cmd == self.OCP_CMD_DEVICE_STATUS:
                logger.debug(
                    "Ignoring DEVICE_STATUS protocol_error=0x02 caused by EP0 READ "
                    "compatibility fallback length limitation."
                )
                status.protocol_error = 0
            else:
                self._last_protocol_error = status.protocol_error
        return status

    def get_indirect_fifo_status(self) -> OcpIndirectFifoStatus:
        """Read and decode OCP indirect FIFO status."""
        data = self.device.read_command(self.OCP_CMD_INDIRECT_FIFO_STATUS, expected_length=20)
        logger.trace(f"OCP INDIRECT_FIFO_STATUS raw: {data.hex()}")
        return OcpIndirectFifoStatus.parse(data)

    def _validate_indirect_status(self, status: OcpIndirectStatus, context: str) -> None:
        """Validate indirect status and raise errors for fatal conditions."""
        if status.unsupported_region:
            raise SPSDKConnectionError(
                f"OCP INDIRECT_STATUS reports unsupported region ({context})."
            )
        if status.read_only_error:
            raise SPSDKConnectionError(
                f"OCP INDIRECT_STATUS reports write to read-only region ({context})."
            )
        if status.write_only_error:
            raise SPSDKConnectionError(
                f"OCP INDIRECT_STATUS reports read from write-only region ({context})."
            )
        if status.polling_error:
            raise SPSDKConnectionError(
                f"OCP INDIRECT_STATUS reports polling protocol violation ({context})."
            )
        if status.overflow:
            logger.debug(f"OCP INDIRECT_STATUS reports wrap/overflow ({context}).")

    def _validate_recovery_status(self, status: OcpRecoveryStatus, context: str) -> None:
        """Validate recovery status and raise on explicit failure states."""
        if status.is_failed:
            raise SPSDKConnectionError(
                "OCP RECOVERY_STATUS failure "
                f"(context={context}, state=0x{status.state:X}, vendor=0x{status.vendor_status:02X})."
            )

    def _validate_device_status(self, status: OcpDeviceStatus, context: str) -> None:
        """Validate device status for command-level protocol errors."""
        if status.protocol_error != 0:
            is_recoverable_protocol_error = (
                status.protocol_error == 0x02
                and status.is_recovery_pending
                and (context.endswith("-wait") or context == "activation")
            )
            if is_recoverable_protocol_error:
                logger.debug(
                    "Ignoring OCP DEVICE_STATUS protocol error 0x02 during transient handoff context "
                    f"({context}); transfer/recovery remains in-progress."
                )
                return
            raise SPSDKConnectionError(
                "OCP DEVICE_STATUS protocol error "
                f"(context={context}, error=0x{status.protocol_error:02X}, "
                f"state=0x{status.state:02X}, reason=0x{status.recovery_reason_code:04X}, "
                f"heartbeat=0x{status.heartbeat:04X}, "
                f"vendor_status={status.vendor_status.hex() or 'none'})."
            )
        if status.is_boot_failure or status.is_fatal_error:
            raise SPSDKConnectionError(
                "OCP DEVICE_STATUS fatal state "
                f"(context={context}, state=0x{status.state:02X}, "
                f"reason=0x{status.recovery_reason_code:04X}, "
                f"vendor_status={status.vendor_status.hex() or 'none'})."
            )

    def _format_status_snapshot(self) -> str:
        """Build a best-effort status snapshot for timeout diagnostics."""
        details: list[str] = []
        try:
            device_status = self.get_device_status()
            details.append(
                f"DEVICE_STATUS(state=0x{device_status.state:02X}, "
                f"protocol_error=0x{device_status.protocol_error:02X}, "
                f"reason=0x{device_status.recovery_reason_code:04X}, "
                f"heartbeat=0x{device_status.heartbeat:04X}, "
                f"vendor={device_status.vendor_status.hex() or 'none'})"
            )
        except SPSDKConnectionError as exc:
            details.append(f"DEVICE_STATUS(unavailable: {exc})")
        try:
            recovery_status = self.get_recovery_status()
            details.append(
                f"RECOVERY_STATUS(state=0x{recovery_status.state:X}, "
                f"image_index={recovery_status.image_index}, "
                f"vendor=0x{recovery_status.vendor_status:02X})"
            )
        except SPSDKConnectionError as exc:
            details.append(f"RECOVERY_STATUS(unavailable: {exc})")
        if self._last_protocol_error is not None:
            details.append(f"last_protocol_error=0x{self._last_protocol_error:02X}")
        return ", ".join(details)

    def _check_runtime_statuses(self, context: str) -> None:
        """Check DEVICE_STATUS and RECOVERY_STATUS during prolonged waits."""
        device_status = self.get_device_status()
        self._validate_device_status(device_status, context=context)
        recovery_status = self.get_recovery_status()
        self._validate_recovery_status(recovery_status, context=context)

    def _wait_for_indirect_ack(self) -> None:
        """Wait for ACK in INDIRECT_STATUS for polling-enabled memory regions."""
        for poll_index in range(1, self.status_poll_count + 1):
            try:
                status = self.get_indirect_status()
            except SPSDKConnectionError as exc:
                status_snapshot = self._format_status_snapshot()
                raise SPSDKConnectionError(
                    f"OCP INDIRECT_STATUS poll failed: {exc}. {status_snapshot}"
                ) from exc
            logger.trace(
                f"INDIRECT_STATUS poll {poll_index}/{self.status_poll_count}: "
                f"flags=0x{status.flags:02X} type=0x{status.region_type:02X}"
            )
            self._validate_indirect_status(status, context="poll")
            if status.ack:
                return
            if (
                self.status_snapshot_interval > 0
                and poll_index % self.status_snapshot_interval == 0
            ):
                self._check_runtime_statuses(context="indirect-ack-wait")
            if poll_index == self.status_poll_count:
                status_snapshot = self._format_status_snapshot()
                raise SPSDKConnectionError(
                    "Timeout while waiting for OCP INDIRECT_STATUS ACK. " f"{status_snapshot}"
                )
            time.sleep(self.status_poll_sleep)

    def _wait_for_fifo_ready(self) -> OcpIndirectFifoStatus:
        """Wait until FIFO status indicates device can accept next data chunk."""
        for poll_index in range(1, self.status_poll_count + 1):
            try:
                status = self.get_indirect_fifo_status()
            except SPSDKConnectionError as exc:
                status_snapshot = self._format_status_snapshot()
                raise SPSDKConnectionError(
                    f"OCP INDIRECT_FIFO_STATUS poll failed: {exc}. {status_snapshot}"
                ) from exc
            logger.trace(
                f"INDIRECT_FIFO_STATUS poll {poll_index}/{self.status_poll_count}: "
                f"flags=0x{status.flags:02X} empty={status.is_empty} full={status.is_full} "
                f"available_words={status.available_data_words} "
                f"max_transfer_words={status.max_data_transfer_size_words}"
            )
            if status.available_data_words > 0 and not status.is_full:
                return status
            if (
                self.status_snapshot_interval > 0
                and poll_index % self.status_snapshot_interval == 0
            ):
                self._check_runtime_statuses(context="fifo-ready-wait")
            if poll_index == self.status_poll_count:
                status_snapshot = self._format_status_snapshot()
                raise SPSDKConnectionError(
                    "Timeout while waiting for OCP INDIRECT_FIFO_STATUS readiness. "
                    f"{status_snapshot}"
                )
            time.sleep(self.status_poll_sleep)
        raise SPSDKConnectionError("No FIFO polling attempts were performed.")

    def _get_fifo_chunk_size(self, status: OcpIndirectFifoStatus) -> int:
        """Get current FIFO chunk size based on dynamic status and USB descriptor limit."""
        return max(
            1,
            min(
                self.device.max_write_transfer_size,
                status.max_data_transfer_size_bytes or 1024,
            ),
        )

    def _wait_for_recovery_pending(self) -> None:
        """Wait until DEVICE_STATUS reports Recovery Pending before activation."""
        for poll_index in range(1, self.status_poll_count + 1):
            status = self.get_device_status()
            logger.trace(
                f"DEVICE_STATUS poll {poll_index}/{self.status_poll_count}: "
                f"state=0x{status.state:02X} protocol_error=0x{status.protocol_error:02X}"
            )
            self._validate_device_status(status, context="pre-activation")
            if status.is_recovery_pending:
                return
            if poll_index == self.status_poll_count:
                status_snapshot = self._format_status_snapshot()
                raise SPSDKConnectionError(
                    "Timeout waiting for OCP DEVICE_STATUS Recovery Pending (0x04). "
                    f"{status_snapshot}"
                )
            time.sleep(self.status_poll_sleep)

    @classmethod
    def get_devices(cls) -> dict[str, list[UsbId]]:
        """Get all supported OCP USB devices from the database."""
        devices = {}
        for device, quick_info in DatabaseManager().quick_info.devices.devices.items():
            usb_ids = quick_info.info.isp.get_usb_ids("sdp", transport=cls.transport)
            usb_ids.extend(quick_info.info.isp.get_usb_ids("sdps", transport=cls.transport))
            if usb_ids:
                devices[device] = usb_ids
        return devices

    @classmethod
    def scan(
        cls,
        device_id: str | None = None,
        timeout: int | None = None,
    ) -> list[Self]:
        """Scan connected OCP USB devices."""
        all_devices = OcpUsbDevice.scan(
            device_id=device_id, usb_devices_filter=cls.get_devices(), timeout=timeout
        )
        return [cls(device) for device in all_devices]
