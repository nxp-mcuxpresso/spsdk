#!/usr/bin/env python
#
# Copyright 2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""LPC protocol status handling with integer-backed enums."""

from unittest.mock import Mock

import pytest

from spsdk.lpcprog.error_codes import StatusCode
from spsdk.lpcprog.interface import LPCProgInterface
from spsdk.lpcprog.protocol import LPCProgProtocol


@pytest.mark.parametrize("status", [None, *StatusCode])
def test_return_status(status: StatusCode | None) -> None:
    """Distinguish a missing status from the false-valued success status."""
    protocol = LPCProgProtocol(Mock(spec=LPCProgInterface), print_func=Mock())
    assert protocol.return_status(status) is (status is StatusCode.SUCCESS)


def test_success_status_output() -> None:
    """Preserve printed and latest status information for numeric zero."""
    print_func = Mock()
    protocol = LPCProgProtocol(Mock(spec=LPCProgInterface), print_func=print_func)
    protocol.print_status(StatusCode.SUCCESS)
    print_func.assert_called_once_with("\nStatus: Success")
    assert protocol.get_latest_status() == "\nStatus: Success"

    protocol.latest_status = None
    print_func.reset_mock()
    protocol.print_status(None)
    print_func.assert_not_called()
    assert protocol.get_latest_status() == "No status"
