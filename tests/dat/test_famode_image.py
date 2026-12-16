#!/usr/bin/env python
#
# Copyright 2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""Tests for the Fault Analysis Mode image."""

import os
import struct
from concurrent.futures import ThreadPoolExecutor

import pytest

from spsdk.dat.famode_image import FaModeImage
from spsdk.utils.config import Config
from spsdk.utils.database import DatabaseManager
from spsdk.utils.family import get_db
from spsdk.utils.misc import load_binary

FAMILY = "k32w148"


def _load_config(data_dir: str, auth_type: str) -> Config:
    """Load the FA mode image configuration with the requested authentication type.

    :param data_dir: Path to test data directory containing configuration files.
    :param auth_type: Image authentication type of the FA mode image.
    :return: Configuration of the FA mode image.
    """
    config = Config.create_from_file(os.path.join(data_dir, "famode-image", "famode_image.yaml"))
    config["family"] = FAMILY
    config["outputImageAuthenticationType"] = auth_type
    return config


def _srk_set(path: str) -> int:
    """Get the SRK set stored in the generated FA mode data file.

    :param path: Path to the generated FA mode data file.
    :return: SRK set (1 for OEM, 2 for NXP).
    """
    return struct.unpack(FaModeImage.FAMODE_DATA_FORMAT, load_binary(path))[1]


def test_famode_data_file_is_private_to_each_call(data_dir: str) -> None:
    """Test that every call uses its own FA mode data file, which is removed afterwards.

    A single shared file made parallel exports overwrite the data of each other.

    :param data_dir: Path to test data directory containing configuration files.
    """
    oem_config = _load_config(data_dir, "signed")
    nxp_config = _load_config(data_dir, "signed-nxp")

    # pylint: disable=protected-access
    with FaModeImage._modified_input_config(oem_config) as oem_cfg:
        oem_file = oem_cfg["inputImageFile"]
        with FaModeImage._modified_input_config(nxp_config) as nxp_cfg:
            nxp_file = nxp_cfg["inputImageFile"]
            assert oem_file != nxp_file
            assert _srk_set(oem_file) == 1
            assert _srk_set(nxp_file) == 2
        assert not os.path.exists(nxp_file)
        assert "inputImageFile" not in nxp_config
        assert _srk_set(oem_file) == 1
    assert not os.path.exists(oem_file)
    assert "inputImageFile" not in oem_config


def test_famode_data_file_is_removed_on_error(data_dir: str) -> None:
    """Test that the FA mode data file is removed even if the image processing fails.

    :param data_dir: Path to test data directory containing configuration files.
    """
    config = _load_config(data_dir, "signed")

    with pytest.raises(RuntimeError):
        # pylint: disable=protected-access
        with FaModeImage._modified_input_config(config) as cfg:
            data_file = cfg["inputImageFile"]
            assert os.path.exists(data_file)
            raise RuntimeError("Processing failed")
    assert not os.path.exists(data_file)
    assert "inputImageFile" not in config


def test_famode_parallel_load_from_config(data_dir: str) -> None:
    """Test that FA mode images of different authentication types can be loaded in parallel.

    :param data_dir: Path to test data directory containing configuration files.
    """

    def load(auth_type: str) -> None:
        """Load the FA mode image and check that its data block belongs to the requested type."""
        image = FaModeImage.load_from_config(_load_config(data_dir, auth_type))
        assert isinstance(image.mbi.app, bytes)
        socc, srk_set, fill = struct.unpack(FaModeImage.FAMODE_DATA_FORMAT, image.mbi.app)
        assert socc == get_db(image.family).get_int(DatabaseManager.DAT, "socc")
        assert srk_set == (2 if "nxp" in auth_type else 1)
        assert fill == bytes(56)

    auth_types = ["signed", "signed-nxp"] * 100
    with ThreadPoolExecutor(max_workers=8) as executor:
        # list() re-raises the exception of the failed load
        list(executor.map(load, auth_types))
