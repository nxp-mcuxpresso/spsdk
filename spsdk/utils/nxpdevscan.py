#!/usr/bin/env python
#
# Copyright 2020-2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""SPSDK NXP device discovery and scanning utilities.

This module provides functionality for discovering and scanning various NXP devices
across different communication interfaces including USB, UART, SDIO, and LibUSBSIO.
It offers device enumeration, filtering, and identification capabilities for NXP
MCU development and provisioning workflows.
"""

import array
import inspect
import logging
import platform
import struct
from collections.abc import Callable, Sequence
from typing import Any

from libusbsio import LIBUSBSIO_Exception, usbsio
from serial import SerialException
from serial.tools.list_ports import comports
from serial.tools.list_ports_common import ListPortInfo

from spsdk.exceptions import (
    SPSDKConnectionError,
    SPSDKError,
    SPSDKPermissionError,
    SPSDKUnsupportedOperation,
)
from spsdk.mboot.interfaces.sdio import MbootSdioInterface
from spsdk.mboot.interfaces.uart import MbootUARTInterface
from spsdk.mboot.protocol.base import MbootProtocolBase
from spsdk.sdp.interfaces.uart import SdpUARTInterface
from spsdk.sdp.protocol.base import SDPProtocolBase
from spsdk.sdp.sdp import SDP
from spsdk.uboot.spsdk_uuu import SPSDKUUU
from spsdk.uboot.uboot import UbootSerial
from spsdk.utils.devicedescription import (
    PluginDeviceDescription,
    SDIODeviceDescription,
    SIODeviceDescription,
    UartDeviceDescription,
    USBDeviceDescription,
    UUUDeviceDescription,
    convert_usb_path,
    get_usb_device_name,
)
from spsdk.utils.interfaces.device.serial_device import SerialDevice
from spsdk.utils.interfaces.device.usb_ocp_device import OcpUsbDevice, get_usb_backend
from spsdk.utils.interfaces.protocol.protocol_base import ProtocolBase, SpsdkNoDeviceFoundError

NXP_USB_DEVICE_VIDS = [
    0x1FC9,
    0x15A2,
]

NXP_SDIO_DEVICE_PATHS = [
    "/dev/mcu-sdio",
]

logger = logging.getLogger(__name__)

try:
    import usb.core
except ImportError:  # pragma: no cover - optional dependency
    usb = None  # type: ignore[assignment]


def search_nxp_sdio_devices() -> list[SDIODeviceDescription]:
    """Search for all available NXP SDIO devices.

    Scans predefined device paths to discover NXP SDIO devices and creates device descriptions
    for each found device containing vendor ID, product ID, and device path information.

    :return: List of SDIODeviceDescription objects representing discovered NXP SDIO devices.
    """
    nxp_sdio_devices = []

    search_path = NXP_SDIO_DEVICE_PATHS

    for path in search_path:
        sdio_device = MbootSdioInterface.scan(device_path=path)
        if len(sdio_device) > 0:
            sdio_dev = SDIODeviceDescription(
                vid=sdio_device[0].device.vid,
                pid=sdio_device[0].device.pid,
                path=sdio_device[0].device.path,
            )
            nxp_sdio_devices.append(sdio_dev)
            continue

    return nxp_sdio_devices


def search_nxp_usb_devices(extend_vid_list: list | None = None) -> list[USBDeviceDescription]:
    """Search all NXP USB devices based on their Vendor ID.

    The method enumerates all USB devices and filters them by NXP vendor IDs to identify
    NXP devices connected to the system.

    :param extend_vid_list: Additional vendor IDs to extend the default NXP VID list.
    :return: List of USBDeviceDescription objects corresponding to found NXP devices.
    """
    libusbsio_logger = logging.getLogger("libusbsio")
    sio = usbsio(loglevel=libusbsio_logger.getEffectiveLevel())
    all_usb_devices = sio.HIDAPI_Enumerate()
    nxp_usb_devices = []
    search_vids = NXP_USB_DEVICE_VIDS

    if extend_vid_list is not None:
        search_vids = list(set(search_vids) | set(extend_vid_list))

    for usb_device in all_usb_devices:
        for nxp_vid in search_vids:
            if nxp_vid == usb_device["vendor_id"]:
                # We found our device, let's create container for it
                vid = usb_device["vendor_id"]
                pid = usb_device["product_id"]
                path = convert_usb_path(usb_device["path"])
                product_string = usb_device["product_string"]
                manufacturer_string = usb_device["manufacturer_string"]
                name = " | ".join(get_usb_device_name(vid, pid, None))
                serial = usb_device["serial_number"]
                usb_dev = USBDeviceDescription(
                    vid,
                    pid,
                    path,
                    product_string,
                    manufacturer_string,
                    name,
                    serial,
                    usb_device["path"],
                    transport="hid",
                )

                nxp_usb_devices.append(usb_dev)
                break

    nxp_usb_devices.extend(_search_nxp_ocp_usb_devices(search_vids))
    nxp_usb_devices = _deduplicate_usb_devices(nxp_usb_devices)
    return nxp_usb_devices


def _search_nxp_ocp_usb_devices(search_vids: list[int]) -> list[USBDeviceDescription]:
    """Search USB devices exposing an OCP recovery interface (class EF/08/01)."""
    if usb is None:
        return []
    devices: list[USBDeviceDescription] = []
    try:
        backend = get_usb_backend()
        find_args: dict[str, Any] = {"find_all": True}
        if backend is not None:
            find_args["backend"] = backend
        usb_devices = usb.core.find(**find_args) or []
    except Exception as exc:  # pragma: no cover - backend availability is environment specific
        logger.debug(f"Unable to enumerate OCP USB devices via pyusb: {exc}")
        return []
    for usb_device in usb_devices:
        vid = getattr(usb_device, "idVendor", None)
        pid = getattr(usb_device, "idProduct", None)
        if vid is None or pid is None or vid not in search_vids:
            continue
        if not _has_ocp_recovery_interface(usb_device):
            continue
        bus = int(getattr(usb_device, "bus", 0) or 0)
        address = int(getattr(usb_device, "address", 0) or 0)
        path = f"usb:{bus:03d}:{address:03d}"
        name = " | ".join(get_usb_device_name(vid, pid, None))
        try:
            product = str(getattr(usb_device, "product", "") or "")
        except Exception:
            product = ""
        try:
            manufacturer = str(getattr(usb_device, "manufacturer", "") or "")
        except Exception:
            manufacturer = ""
        try:
            serial_number = str(getattr(usb_device, "serial_number", "") or "")
        except Exception:
            serial_number = ""
        devices.append(
            USBDeviceDescription(
                vid=vid,
                pid=pid,
                path=path,
                product_string=product,
                manufacturer_string=manufacturer,
                name=name,
                serial=serial_number,
                original_path=path,
                transport="ocp",
            )
        )
    return devices


def _has_ocp_recovery_interface(usb_device: Any) -> bool:
    """Return True if any USB interface advertises OCP recovery class signature."""
    for configuration in usb_device:
        for interface in configuration:
            if (
                int(getattr(interface, "bInterfaceClass", -1)) == OcpUsbDevice.OCP_INTERFACE_CLASS
                and int(getattr(interface, "bInterfaceSubClass", -1))
                == OcpUsbDevice.OCP_INTERFACE_SUBCLASS
                and int(getattr(interface, "bInterfaceProtocol", -1))
                == OcpUsbDevice.OCP_INTERFACE_PROTOCOL
            ):
                return True
    return False


def _deduplicate_usb_devices(devices: list[USBDeviceDescription]) -> list[USBDeviceDescription]:
    """Deduplicate USB device descriptions while preserving order."""
    unique_devices: list[USBDeviceDescription] = []
    seen: set[tuple[int, int, str, str]] = set()
    for dev in devices:
        if not dev.path:
            unique_devices.append(dev)
            continue
        key = (dev.vid, dev.pid, dev.path, dev.transport)
        if key in seen:
            continue
        seen.add(key)
        unique_devices.append(dev)
    return unique_devices


def search_uuu_usb_devices() -> list[UUUDeviceDescription]:
    """Search for all UUU compatible USB devices.

    The method uses SPSDK UUU library to enumerate and identify all connected USB devices
    that are compatible with the UUU (Universal Update Utility) protocol.

    :return: List of UUUDeviceDescription objects representing found UUU devices.
    """
    uuu = SPSDKUUU()
    devices = []

    def usb_device_callback(
        path: bytes, chip: bytes, pro: bytes, vid: int, pid: int, bcd: int, serial_no: bytes, p: Any
    ) -> int:
        """Callback function for USB device enumeration via uuu_for_each_devices.

        Creates UUUDeviceDescription objects from USB device information and appends them
        to the devices list for further processing.

        :param path: USB device path as bytes string.
        :param chip: Chip identifier as bytes string.
        :param pro: Product name as bytes string.
        :param vid: USB vendor ID.
        :param pid: USB product ID.
        :param bcd: Binary-coded decimal device version.
        :param serial_no: Device serial number as bytes string.
        :param p: Additional data pointer (unused).
        :return: Always returns 0 to indicate successful processing.
        """
        description = UUUDeviceDescription(
            path.decode("utf-8"),
            chip.decode("utf-8"),
            pro.decode("utf-8"),
            vid,
            pid,
            bcd,
            serial_no.decode("utf-8"),
        )

        devices.append(description)
        return 0

    uuu.for_each_devices(usb_device_callback)
    return devices


def is_real_tty_device(device: str) -> bool:
    """Check if a /dev/ttyS* device is a real serial device using ioctl.

    Linux-only function that uses TIOCGSERIAL ioctl to determine if a device is a real serial
    port. Non-real serial devices return PORT_UNKNOWN (0) from the ioctl call. Non-ttyS devices
    are considered real by default.

    :param device: The device path to check.
    :raises SPSDKUnsupportedOperation: When called on non-Linux systems.
    :return: True if the device is a real serial device, False otherwise.
    """
    if platform.system() != "Linux":
        raise SPSDKUnsupportedOperation("This function is only supported on Linux.")
    import fcntl  # pylint: disable=import-error

    if not device.startswith("/dev/ttyS"):
        # We are interested only in /dev/ttyS* devices, not /dev/ttyUSB* or /dev/ttyACM*
        return True

    # Define the TIOCGSERIAL ioctl command
    TIOCGSERIAL = 0x541E
    try:
        with open(device, "rb") as fd:
            serial_info = array.array("i", [0] * 32)
            fcntl.ioctl(fd, TIOCGSERIAL, serial_info, True)  # type: ignore[attr-defined]
            return serial_info[0] != 0  # PORT_UNKNOWN is 0
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"TTY serial type detection failed for {device}: {exc}")
        return False


def filter_uart_devices(ports: list[ListPortInfo], real_devices: bool) -> list[ListPortInfo]:
    """Filter UART devices based on platform-specific criteria.

    The method filters serial ports to identify actual UART devices. On macOS, it filters
    for USB serial devices. On Linux with real_devices enabled, it uses ioctl to verify
    real TTY devices.

    :param ports: List of serial port information objects from pyserial.
    :param real_devices: Enable scanning for real devices using ioctl TIOCGSERIAL on Linux.
    :return: Filtered list of UART device port information.
    """
    # on macOS, we need to filter out ports that are not serial ports
    if platform.system() == "Darwin":
        ports = [
            port
            for port in ports
            if port.device.startswith("/dev/cu.usb") or port.device.startswith("/dev/tty.usb")
        ]

    if platform.system() == "Linux" and real_devices:
        # filter out non-serial devices
        ports = [port for port in ports if is_real_tty_device(port.device)]

    return ports


def search_nxp_uart_devices(
    scan: bool = True,
    all_devices: bool = True,
    scan_uboot: bool = True,
    timeout: int = 50,
    real_devices: bool = False,
    baudrate: int | None = None,
) -> list[UartDeviceDescription]:
    """Search for NXP UART devices connected to the system.

    This method scans available UART ports and identifies NXP devices by attempting to
    communicate using mboot, SDP, and U-Boot protocols. It can filter devices based on
    vendor ID and perform real device validation.

    :param scan: Whether to scan for mboot and SDP devices, defaults to True.
    :param all_devices: Whether to return all devices or only NXP devices, defaults to True.
    :param scan_uboot: Whether to scan for U-Boot console devices, defaults to True.
    :param timeout: Timeout for UART scan in milliseconds, defaults to 50.
    :param real_devices: Check if the device is real using ioctl TIOCGSERIAL, defaults to False.
    :param baudrate: UART baud rate to use when scanning for mboot devices. The mboot protocol
        supports automatic baud rate detection, so this is only needed for non-standard rates
        (e.g., 115200 for devices like MCXE31).
    :return: List of UartDeviceDescription objects representing discovered devices.
    """
    retval = []

    if all_devices:
        # Get all available COM ports on target PC
        ports = comports()
    else:
        # Get only NXP devices
        ports = [port for port in comports() if port.vid in NXP_USB_DEVICE_VIDS]

    ports = filter_uart_devices(ports, real_devices)

    if not scan:
        return [
            UartDeviceDescription(
                name=port.device,
                dev_type=("NXP UART device" if port.vid in NXP_USB_DEVICE_VIDS else "UART device"),
            )
            for port in ports
        ]

    # Iterate over every com port we have and check, whether mboot or sdp responds
    for port in ports:
        try:
            if MbootUARTInterface.scan(port=port.device, timeout=timeout, baudrate=baudrate):
                uart_dev = UartDeviceDescription(name=port.device, dev_type="mboot device")
                retval.append(uart_dev)
                continue
        except SpsdkNoDeviceFoundError as e:
            # Port is accessible but device did not respond to mboot PING.
            # Fall through and check for SDP / U-Boot on the same port.
            logger.debug(f"Port {port.device} did not respond to mboot ping: {e}")

        # Seems the port is not mboot, let's try SDP protocol
        # The SDP protocol is on uart interface, so opening just the port is not
        # sufficient, to say, that the interface is SDP compared to mboot, where
        # ping command must be sent.
        # So we create an SDP interface and try to read the status code. If
        # we get a response, we are connected to an SDP device.
        sdp_com = None
        try:
            device = SerialDevice(port=port.device, timeout=timeout)
            sdp_com = SDP(SdpUARTInterface(device))
            if sdp_com.read_status() is not None:
                uart_dev = UartDeviceDescription(name=port.device, dev_type="SDP device")
                retval.append(uart_dev)
                continue
        except (SPSDKConnectionError, SPSDKPermissionError, struct.error) as e:
            sdp_status_message = (
                f"Exception {type(e).__name__} occurred while reading status via SDP. "
                f"Arguments: {e.args}"
            )
            logger.debug(sdp_status_message)
        finally:
            if isinstance(sdp_com, SDP):
                sdp_com.close()
        # Another option is U-Boot console interface
        if not scan_uboot:
            continue
        try:
            logger.debug(f"Checking if port {port.device} is U-boot serial console")
            uboot = UbootSerial(port=port.device, timeout=1, interrupt_autoboot=False)
            if uboot.is_serial_console_open():
                uart_dev = UartDeviceDescription(name=port.device, dev_type="U-Boot console")
                retval.append(uart_dev)
        except (SPSDKConnectionError, SPSDKPermissionError, SerialException) as e:
            logger.debug(
                f"Exception {type(e).__name__} occurred while trying to find U-Boot console. \
Arguments: {e.args}"
            )

    return retval


# This function has been left for potential future uses. At the moment it's
# not clear, how do we identify different devices with SDP protocol, as
# in the company, there are so many different MCU's from NXP and Freescale
# with different MCU identification options, if any...
# def parse_sim_sdid(sim_sdid: int) -> dict:
#     """Converts the content of SIM_SDID register into string.

#     :sim_sdid: the value of SIM_SDID register
#     :retval: {"family_id": int, "subfamily_id": int, "series_id": int, "rev_id": int}
#     """
#     retval = {}
#     retval["family_id"] = (sim_sdid >> 28) & 0xF
#     retval["subfamily_id"] = (sim_sdid >> 24) & 0xF
#     retval["series_id"] = (sim_sdid >> 20) & 0xF
#     retval["rev_id"] = (sim_sdid >> 12) & 0xF
#     return retval


def search_libusbsio_devices() -> list[SIODeviceDescription]:
    """Search for all available LIBUSBSIO devices in the system.

    Scans the system for LIBUSBSIO devices and creates device descriptions for each found device.
    The method initializes the LIBUSBSIO library and iterates through all available ports to
    gather device information.

    :return: List of SIODeviceDescription objects representing found LIBUSBSIO devices.
    :raises SPSDKError: When LIBUSBSIO library fails or device information cannot be retrieved.
    """
    retval = []
    try:
        libusbsio_logger = logging.getLogger("libusbsio")
        sio = usbsio(loglevel=libusbsio_logger.getEffectiveLevel())
        for i in range(sio.GetNumPorts()):
            info = sio.GetDeviceInfo(i)
            if not info:
                raise SPSDKError("Cannot retrieve the Device Information.")
            retval.append(SIODeviceDescription(info))
    except (LIBUSBSIO_Exception, SPSDKError) as exc:
        raise SPSDKError(f"LIBUSBSIO search devices fails: [{exc!s}]") from exc

    return retval


def _scan_plugin_interface(
    protocol: str, iface_cls: type[ProtocolBase]
) -> list[PluginDeviceDescription]:
    """Scan devices using a single plugin interface class.

    The interface ``scan`` method is called without arguments. Interfaces whose ``scan``
    method requires mandatory parameters are skipped.

    :param protocol: Protocol name of the interface (e.g. "mboot", "sdp").
    :param iface_cls: Plugin interface class to scan with.
    :raises SPSDKError: When the scan method is missing or can't be called without parameters.
    :return: List of device descriptions found by the interface.
    """
    scan = getattr(iface_cls, "scan", None)
    if not callable(scan):
        raise SPSDKError("The interface does not implement the 'scan' method")
    required = [
        param.name
        for param in inspect.signature(scan).parameters.values()
        if param.default is inspect.Parameter.empty
        and param.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    ]
    if required:
        raise SPSDKError(f"The 'scan' method requires parameters: {', '.join(required)}")
    return [
        PluginDeviceDescription(
            protocol=protocol, identifier=iface_cls.identifier, device=str(iface.device)
        )
        for iface in scan()
    ]


def search_plugin_devices() -> list[PluginDeviceDescription]:
    """Search for devices using all registered device interface plugins.

    All interface classes provided by ``spsdk.device.interface`` plugins are used to scan
    for connected devices. Failure of a single plugin is logged and the search continues
    with the remaining plugins.

    :return: List of PluginDeviceDescription objects representing found devices.
    """
    retval: list[PluginDeviceDescription] = []
    protocols: list[tuple[str, Callable[[], Sequence[type[ProtocolBase]]]]] = [
        ("mboot", MbootProtocolBase.get_plugin_interface_classes),
        ("sdp", SDPProtocolBase.get_plugin_interface_classes),
    ]
    for protocol, get_interface_classes in protocols:
        try:
            iface_classes = get_interface_classes()
        except Exception as exc:  # pylint: disable=broad-except
            logger.warning(f"Loading of {protocol} interface plugins failed: {exc}")
            continue
        for iface_cls in iface_classes:
            identifier = getattr(iface_cls, "identifier", iface_cls.__name__)
            try:
                retval.extend(_scan_plugin_interface(protocol, iface_cls))
            except Exception as exc:  # pylint: disable=broad-except
                logger.warning(
                    f"Scanning with {protocol} interface plugin '{identifier}' failed: {exc}"
                )
    return retval
