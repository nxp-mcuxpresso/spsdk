#!/usr/bin/env python
#
# Copyright 2019-2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""SPSDK SDP communication interfaces.

This module provides interface implementations for Serial Download Protocol (SDP)
communication, including UART and USB interface options for connecting to NXP MCUs.
"""

from spsdk.sdp.interfaces.uart import SdpUARTInterface
from spsdk.sdp.interfaces.usb import SdpUSBInterface
from spsdk.sdp.interfaces.usb_hid import SdpUSBHidInterface
from spsdk.sdp.interfaces.usb_ocp import SdpUSBOcpInterface

SDPDeviceTypes = SdpUARTInterface | SdpUSBHidInterface | SdpUSBOcpInterface | SdpUSBInterface
