#!/usr/bin/env python
#
# Copyright 2017-2018 Martin Olejar
# Copyright 2019-2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""USB auto-resolved interface implementation for Serial Download Protocol (SDP)."""

from typing import cast

from typing_extensions import Self

from spsdk.exceptions import SPSDKUnsupportedOperation
from spsdk.sdp.commands import CmdResponse
from spsdk.sdp.interfaces.usb_hid import SdpUSBHidInterface
from spsdk.sdp.interfaces.usb_ocp import SdpUSBOcpInterface
from spsdk.sdp.protocol.base import SDPProtocolBase
from spsdk.utils.database import UsbId
from spsdk.utils.interfaces.commands import CmdPacketBase


class SdpUSBInterface(SDPProtocolBase):
    """SDP USB interface resolver for HID/OCP transports."""

    identifier = "usb"
    _interface: SDPProtocolBase

    def __init__(self, interface: SDPProtocolBase) -> None:
        """Initialize USB resolver wrapper around resolved backend interface."""
        self._interface = interface
        super().__init__(device=interface.device)

    def open(self) -> None:
        """Open resolved backend interface."""
        self._interface.open()

    def close(self) -> None:
        """Close resolved backend interface."""
        self._interface.close()

    @property
    def is_opened(self) -> bool:
        """Indicates whether resolved backend interface is open."""
        return self._interface.is_opened

    def write_command(self, packet: CmdPacketBase) -> None:
        """Write command via resolved backend."""
        self._interface.write_command(packet)

    def write_data(self, data: bytes) -> None:
        """Write data via resolved backend."""
        self._interface.write_data(data)

    def write_file(self, data: bytes) -> None:
        """Write full file payload via resolved backend when supported."""
        write_file = getattr(self._interface, "write_file", None)
        if callable(write_file):
            write_file(data)
            return
        raise SPSDKUnsupportedOperation(
            "Resolved USB backend does not support file-level transfer entrypoint."
        )

    def read(self, length: int | None = None) -> CmdResponse:
        """Read data from resolved backend."""
        response = self._interface.read(length)
        if isinstance(response, CmdResponse):
            return response
        raise SPSDKUnsupportedOperation(
            "SdpUSBInterface resolver is not intended for SDP command read path."
        )

    @property
    def transport(self) -> str | None:
        """Get resolved backend transport identifier if available."""
        return getattr(self._interface, "transport", None)

    def configure(self, config: dict) -> None:
        """Forward configuration to resolved backend interface."""
        self._interface.configure(config)

    @classmethod
    def get_devices(cls) -> dict[str, list[UsbId]]:
        """Get all supported USB devices from the database."""
        devices: dict[str, list[UsbId]] = {}
        for transport_cls in (SdpUSBHidInterface, SdpUSBOcpInterface):
            for name, transport_ids in transport_cls.get_devices().items():
                devices.setdefault(name, []).extend(transport_ids)
        return devices

    @classmethod
    def scan(
        cls,
        device_id: str | None = None,
        timeout: int | None = None,
    ) -> list[Self]:
        """Scan connected USB devices using all supported SDP transports."""
        interfaces: list[SDPProtocolBase] = []
        interfaces.extend(SdpUSBHidInterface.scan(device_id=device_id, timeout=timeout))
        interfaces.extend(SdpUSBOcpInterface.scan(device_id=device_id, timeout=timeout))
        return [cast(Self, cls(interface=interface)) for interface in interfaces]
