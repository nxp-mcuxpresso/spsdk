#!/usr/bin/env python
#
# Copyright 2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""SPSDK USB OCP EP0 device interface implementation."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from typing_extensions import Self

from spsdk import get_logger
from spsdk.exceptions import SPSDKConnectionError, SPSDKError, SPSDKUnsupportedOperation
from spsdk.utils.database import UsbId
from spsdk.utils.interfaces.device.base import DeviceBase
from spsdk.utils.usbfilter import NXPUSBDeviceFilter

try:
    import usb.core
except ImportError:  # pragma: no cover - optional dependency
    usb = None  # type: ignore[assignment]

logger = get_logger(__name__)


@lru_cache(maxsize=1)
def get_usb_backend() -> Any:
    """Get a PyUSB backend instance when available."""
    try:
        import libusb_package  # type: ignore

        return libusb_package.get_libusb1_backend()
    except Exception:  # pragma: no cover - backend import is environment specific
        return None


def _safe_usb_str_attr(device: Any, attribute: str) -> str:
    """Get USB string attribute without raising on unsupported descriptor reads."""
    try:
        return str(getattr(device, attribute, "") or "")
    except Exception:  # pragma: no cover - backend/hardware behavior is environment specific
        return ""


@dataclass
class OcpUsbIdentity:
    """Identity of a single USB OCP device instance."""

    vid: int
    pid: int
    bus: int
    address: int
    interface_number: int
    serial_number: str
    manufacturer: str
    product: str

    @property
    def path(self) -> str:
        """Get stable textual path for the current process."""
        return f"usb:{self.bus:03d}:{self.address:03d}"


class OcpUsbDevice(DeviceBase):
    """USB OCP device based on EP0 control transfers."""

    OCP_REQUEST_CODE = 0x00
    OCP_WRITE_REQUEST_TYPE = 0x21
    OCP_READ_REQUEST_TYPE = 0xA1
    OCP_INTERFACE_CLASS = 0xEF
    OCP_INTERFACE_SUBCLASS = 0x08
    OCP_INTERFACE_PROTOCOL = 0x01
    OCP_FUNCTIONAL_DESC_TYPE = 0x24
    OCP_FUNCTIONAL_DESC_SUBTYPE = 0x01
    OCP_FUNCTIONAL_DESC_LEN = 0x0A

    def __init__(self, identity: OcpUsbIdentity, timeout: int | None = None) -> None:
        """Initialize OCP USB device wrapper."""
        self.identity = identity
        self._timeout = timeout or 2000
        self._opened = False
        self._device: Any = None
        self.max_write_transfer_size = 64
        self.max_read_transfer_size = 64
        self.last_read_fallback_command_id: int | None = None

    @property
    def timeout(self) -> int:
        """Get timeout value in milliseconds."""
        return self._timeout

    @timeout.setter
    def timeout(self, value: int) -> None:
        """Set timeout value in milliseconds."""
        self._timeout = value

    @property
    def is_opened(self) -> bool:
        """Return True if device is opened."""
        return self._opened

    def open(self) -> None:
        """Open USB OCP device."""
        if usb is None:
            raise SPSDKError("PyUSB is not available, OCP transport cannot be used.")
        if self.is_opened:
            raise SPSDKError("Can't open already opened device")
        logger.debug(f"Opening OCP USB device: {self}")
        try:
            backend = get_usb_backend()
            find_args: dict[str, Any] = {
                "idVendor": self.identity.vid,
                "idProduct": self.identity.pid,
                "bus": self.identity.bus,
                "address": self.identity.address,
            }
            if backend is not None:
                find_args["backend"] = backend
            try:
                self._device = usb.core.find(**find_args)
            except NotImplementedError:
                find_args.pop("bus")
                find_args.pop("address")
                candidates = list(usb.core.find(find_all=True, **find_args) or [])
                if len(candidates) == 1:
                    self._device = candidates[0]
                else:
                    self._device = next(
                        (
                            dev
                            for dev in candidates
                            if int(getattr(dev, "bus", -1)) == self.identity.bus
                            and int(getattr(dev, "address", -1)) == self.identity.address
                        ),
                        None,
                    )
            if self._device is None:
                raise SPSDKConnectionError(f"Unable to find USB device '{self!s}'")
            usb_error = usb.core.USBError
            try:
                self._device.set_configuration()
            except usb_error as exc:
                logger.debug(f"set_configuration skipped for OCP device '{self!s}': {exc}")
            configuration = self._device.get_active_configuration()
            interface = configuration[(self.identity.interface_number, 0)]
            self._load_transfer_limits(interface)
            logger.debug(
                f"Opened OCP device with transfer limits: "
                f"max_write={self.max_write_transfer_size} max_read={self.max_read_transfer_size}"
            )
            self._opened = True
        except Exception as exc:
            raise SPSDKConnectionError(f"Unable to open device '{self!s}'") from exc

    def close(self) -> None:
        """Close USB OCP device."""
        if self.is_opened and self._device is not None:
            logger.debug(f"Closing OCP USB device: {self}")
            self._opened = False
            self._device = None

    def read(self, length: int, timeout: int | None = None) -> bytes:
        """Read is not exposed directly for OCP EP0 transport."""
        raise SPSDKUnsupportedOperation(
            "Raw read operation is not supported on OCP transport. Use control transfer helpers."
        )

    def write(self, data: bytes, timeout: int | None = None) -> None:
        """Write is not exposed directly for OCP EP0 transport."""
        raise SPSDKUnsupportedOperation(
            "Raw write operation is not supported on OCP transport. "
            "Use control transfer helpers."
        )

    def __str__(self) -> str:
        """Get string representation of OCP USB device."""
        return (
            f"{self.identity.product} (0x{self.identity.vid:04X}, 0x{self.identity.pid:04X}) "
            f"path='{self.identity.path}' if={self.identity.interface_number} "
            f"sn='{self.identity.serial_number}'"
        )

    def write_command(self, command_id: int, payload: bytes) -> None:
        """Write one OCP command payload via EP0 control transfer."""
        if not self.is_opened:
            raise SPSDKConnectionError("Device is not opened for writing")
        if len(payload) > self.max_write_transfer_size:
            raise SPSDKConnectionError(
                f"OCP write payload too large: {len(payload)} > {self.max_write_transfer_size}"
            )
        logger.debug(f"OCP EP0 WRITE cmd=0x{command_id & 0xFF:02X} len={len(payload)}")
        logger.trace(f"OCP EP0 WRITE data: [{', '.join(f'{b:02X}' for b in payload)}]")
        try:
            self._device.ctrl_transfer(
                bmRequestType=self.OCP_WRITE_REQUEST_TYPE,
                bRequest=self.OCP_REQUEST_CODE,
                wValue=command_id & 0xFF,
                wIndex=self.identity.interface_number,
                data_or_wLength=payload,
                timeout=self.timeout,
            )
        except Exception as exc:
            raise SPSDKConnectionError(str(exc)) from exc

    def read_command(self, command_id: int, expected_length: int | None = None) -> bytes:
        """Read one OCP command payload via EP0 control transfer."""
        if not self.is_opened:
            raise SPSDKConnectionError("Device is not opened for reading")
        transfer_length = self.max_read_transfer_size
        logger.debug(f"OCP EP0 READ cmd=0x{command_id & 0xFF:02X} requested_len={transfer_length}")
        self.last_read_fallback_command_id = None
        try:
            data = self._device.ctrl_transfer(
                bmRequestType=self.OCP_READ_REQUEST_TYPE,
                bRequest=self.OCP_REQUEST_CODE,
                wValue=command_id & 0xFF,
                wIndex=self.identity.interface_number,
                data_or_wLength=transfer_length,
                timeout=self.timeout,
            )
            raw_data = bytes(data)
            logger.trace(f"OCP EP0 READ data: [{', '.join(f'{b:02X}' for b in raw_data)}]")
            if expected_length is not None and len(raw_data) < expected_length:
                raise SPSDKConnectionError(
                    f"OCP read response too short: expected at least {expected_length} "
                    f"bytes, got {len(raw_data)} bytes."
                )
            return raw_data
        except Exception as exc:
            if (
                expected_length is not None
                and expected_length < transfer_length
                and "Errno 22" in str(exc)
            ):
                logger.debug(
                    "WARNING: OCP EP0 READ compatibility fallback due to host/backend limitation: "
                    f"cmd=0x{command_id & 0xFF:02X} requested_len={transfer_length} "
                    f"retry_len={expected_length} error={exc}"
                )
                try:
                    data = self._device.ctrl_transfer(
                        bmRequestType=self.OCP_READ_REQUEST_TYPE,
                        bRequest=self.OCP_REQUEST_CODE,
                        wValue=command_id & 0xFF,
                        wIndex=self.identity.interface_number,
                        data_or_wLength=expected_length,
                        timeout=self.timeout,
                    )
                    raw_data = bytes(data)
                    self.last_read_fallback_command_id = command_id & 0xFF
                    logger.trace(
                        f"OCP EP0 READ fallback data: [{', '.join(f'{b:02X}' for b in raw_data)}]"
                    )
                    if len(raw_data) < expected_length:
                        raise SPSDKConnectionError(
                            f"OCP read fallback response too short: expected at least {expected_length} "
                            f"bytes, got {len(raw_data)} bytes."
                        ) from exc
                    return raw_data
                except Exception as fallback_exc:
                    raise SPSDKConnectionError(str(fallback_exc)) from fallback_exc
            raise SPSDKConnectionError(str(exc)) from exc

    @classmethod
    def scan(
        cls,
        device_id: str | None = None,
        usb_devices_filter: dict[str, list[UsbId]] | None = None,
        timeout: int | None = None,
    ) -> list[Self]:
        """Scan connected OCP devices by interface descriptor and VID/PID filters."""
        if usb is None:
            return []
        usb_filter = NXPUSBDeviceFilter(usb_id=device_id, nxp_device_names=usb_devices_filter)
        devices: list[Self] = []
        backend = get_usb_backend()
        find_args: dict[str, Any] = {"find_all": True}
        if backend is not None:
            find_args["backend"] = backend
        for dev in usb.core.find(**find_args) or []:
            vid = getattr(dev, "idVendor", None)
            pid = getattr(dev, "idProduct", None)
            if vid is None or pid is None:
                continue
            bus = int(getattr(dev, "bus", 0) or 0)
            address = int(getattr(dev, "address", 0) or 0)
            raw_path = f"{bus:03X}:{address:03X}".encode("utf-8")
            filter_device = {
                "vendor_id": vid,
                "product_id": pid,
                "path": raw_path,
                "serial_number": _safe_usb_str_attr(dev, "serial_number"),
                "manufacturer_string": _safe_usb_str_attr(dev, "manufacturer"),
                "product_string": _safe_usb_str_attr(dev, "product"),
            }
            if not usb_filter.compare(filter_device):
                continue
            interfaces = cls._get_ocp_interfaces(dev)
            for interface_number in interfaces:
                logger.debug(
                    f"Detected OCP USB interface vid=0x{vid:04X} pid=0x{pid:04X} "
                    f"bus={bus} addr={address} if={interface_number}"
                )
                identity = OcpUsbIdentity(
                    vid=vid,
                    pid=pid,
                    bus=bus,
                    address=address,
                    interface_number=interface_number,
                    serial_number=_safe_usb_str_attr(dev, "serial_number"),
                    manufacturer=_safe_usb_str_attr(dev, "manufacturer"),
                    product=_safe_usb_str_attr(dev, "product"),
                )
                devices.append(cls(identity=identity, timeout=timeout))
        return devices

    @classmethod
    def _get_ocp_interfaces(cls, device: Any) -> list[int]:
        """Get interface numbers that match OCP class/subclass/protocol."""
        interface_numbers: list[int] = []
        for configuration in device:
            for interface in configuration:
                if (
                    int(getattr(interface, "bInterfaceClass", -1)) == cls.OCP_INTERFACE_CLASS
                    and int(getattr(interface, "bInterfaceSubClass", -1))
                    == cls.OCP_INTERFACE_SUBCLASS
                    and int(getattr(interface, "bInterfaceProtocol", -1))
                    == cls.OCP_INTERFACE_PROTOCOL
                ):
                    interface_numbers.append(int(interface.bInterfaceNumber))
        return interface_numbers

    def _load_transfer_limits(self, interface: Any) -> None:
        """Load transfer limits from OCP functional descriptor."""
        raw_descriptors = bytes(getattr(interface, "extra_descriptors", b"") or b"")
        index = 0
        while index + 2 <= len(raw_descriptors):
            length = raw_descriptors[index]
            if length < 2 or index + length > len(raw_descriptors):
                break
            descriptor_type = raw_descriptors[index + 1]
            if (
                length == self.OCP_FUNCTIONAL_DESC_LEN
                and descriptor_type == self.OCP_FUNCTIONAL_DESC_TYPE
                and raw_descriptors[index + 2] == self.OCP_FUNCTIONAL_DESC_SUBTYPE
            ):
                self.max_write_transfer_size = int.from_bytes(
                    raw_descriptors[index + 4 : index + 6], byteorder="little"
                )
                self.max_read_transfer_size = int.from_bytes(
                    raw_descriptors[index + 6 : index + 8], byteorder="little"
                )
                logger.debug(
                    f"Parsed OCP functional descriptor: max_write={self.max_write_transfer_size} "
                    f"max_read={self.max_read_transfer_size}"
                )
                break
            index += length
