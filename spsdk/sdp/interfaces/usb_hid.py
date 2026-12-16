#!/usr/bin/env python
#
# Copyright 2017-2018 Martin Olejar
# Copyright 2019-2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""USB HID interface implementation for Serial Download Protocol (SDP)."""

from typing_extensions import Self

from spsdk.sdp.protocol.bulk_protocol import SDPBulkProtocol
from spsdk.utils.database import DatabaseManager, UsbId
from spsdk.utils.interfaces.device.usb_device import UsbDevice


class SdpUSBHidInterface(SDPBulkProtocol):
    """SDP USB HID interface for NXP MCU communication."""

    device: UsbDevice
    identifier = "usb_hid"
    transport = "hid"

    def __init__(self, device: UsbDevice) -> None:
        """Initialize the SdpUSBHidInterface object."""
        super().__init__(device=device)

    @classmethod
    def get_devices(cls) -> dict[str, list[UsbId]]:
        """Get all supported HID USB devices from the database."""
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
        """Scan connected HID USB devices."""
        all_devices = UsbDevice.scan(
            device_id=device_id, usb_devices_filter=cls.get_devices(), timeout=timeout
        )
        return [cls(device) for device in all_devices]
