#!/usr/bin/env python
#
# Copyright 2022-2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""Test suite for SPSDK nxpimage bootable image functionality.

This module contains comprehensive tests for the bootable image (bimg) component
of the nxpimage application, covering CLI operations, image parsing, merging,
verification, and memory type detection functionality.
"""

import filecmp
import logging
import os
import shutil
from typing import Any

import pytest
import yaml

from spsdk.apps import nxpimage
from spsdk.exceptions import SPSDKError, SPSDKValueError
from spsdk.image.ahab.ahab_data import AhabTargetMemory
from spsdk.image.ahab.ahab_image import AHABImage
from spsdk.image.bootable_image.bimg import BootableImage
from spsdk.image.bootable_image.segments import BootableImageSegment
from spsdk.image.mbi.mbi import MasterBootImage
from spsdk.image.mem_type import MemoryType
from spsdk.utils.config import Config
from spsdk.utils.family import FamilyRevision
from spsdk.utils.misc import (
    load_binary,
    load_configuration,
    load_text,
    use_working_directory,
    write_file,
)
from spsdk.utils.verifier import Verifier, VerifierRecord, VerifierResult
from tests.cli_runner import CliRunner

FULL_LIST_TO_TEST = [
    ("mimxrt595s", "flexspi_nor", "xip_crc", ["fcb", "keyblob", "keystore", "mbi"]),
    ("mimxrt595s", "flexspi_nor", "xip_plain", ["fcb", "mbi"]),
    ("mimxrt685s", "flexspi_nor", "xip", ["fcb", "keyblob", "keystore", "mbi"]),
    ("mimxrt685s", "flexspi_nor", "load_to_ram", ["mbi"]),
    ("lpc55s36", "flexspi_nor", None, ["fcb", "mbi"]),
    ("lpc55s36", "internal", None, ["mbi"]),
    ("mimxrt1010", "flexspi_nor", None, ["fcb", "keyblob", "hab_container"]),
    ("mimxrt1015", "flexspi_nor", None, ["fcb", "hab_container"]),
    (
        "mimxrt1024",
        "flexspi_nor",
        None,
        ["fcb", "bee_header_0", "bee_header_1", "hab_container"],
    ),
    (
        "mimxrt1040",
        "flexspi_nor",
        None,
        ["fcb", "bee_header_0", "bee_header_1", "hab_container"],
    ),
    (
        "mimxrt1050",
        "flexspi_nor",
        "fcb_bee_hab",
        ["fcb", "bee_header_0", "bee_header_1", "hab_container"],
    ),
    (
        "mimxrt1050",
        "flexspi_nor",
        "fcb_hab",
        ["fcb", "hab_container"],
    ),
    (
        "mimxrt1064",
        "flexspi_nor",
        None,
        ["fcb", "bee_header_0", "bee_header_1", "hab_container"],
    ),
    ("mimxrt1166", "flexspi_nor", None, ["keyblob", "fcb", "keystore", "hab_container"]),
    ("mimxrt1176", "flexspi_nor", "0x00_pattern", ["keyblob", "fcb", "keystore", "hab_container"]),
    (
        "mimxrt1176",
        "flexspi_nor",
        "0xff_pattern",
        ["fcb", "hab_container"],
    ),
    ("mimxrt1176", "semc_nand", None, ["hab_container"]),
    ("mimxrt1176", "flexspi_nand", None, ["hab_container"]),
    ("mimxrt1189", "flexspi_nor", "no_xmcd", ["fcb", "ahab_container"]),
    ("mimxrt1189", "flexspi_nor", "with_xmcd", ["fcb", "ahab_container", "xmcd"]),
    ("mimxrt1189", "flexspi_nor", "ahab_empty_hash", ["fcb", "ahab_container"]),
    ("mimxrt1166", "semc_nand", None, ["hab_container"]),
    ("mimxrt1166", "flexspi_nand", None, ["hab_container"]),
    ("mcxn947", "flexspi_nor", "full", ["fcb", "mbi"]),
    ("mcxn947", "flexspi_nor", "starting_fcb_1", ["fcb", "mbi"]),
    ("rw612", "flexspi_nor", None, ["fcb", "mbi"]),
    ("mimxrt798s", "xspi_nor", None, ["fcb", "mbi"]),
    ("mimxrt798s", "recovery_spi_mbi", None, ["mbi"]),
    ("mimxrt798s", "recovery_spi_sb31", None, ["sb31"]),
]


@pytest.mark.parametrize(
    "mem_type,family,configuration,config_file",
    [
        ("flexspi_nor", "mimxrt595s", "xip_crc", "config.yaml"),
        ("flexspi_nor", "mimxrt595s", "xip_plain", "config.yaml"),
        ("flexspi_nor", "mimxrt685s", "xip", "config.yaml"),
        ("flexspi_nor", "mimxrt685s", "load_to_ram", "config.yaml"),
        ("flexspi_nor", "lpc55s36", None, "config.yaml"),
        ("flexspi_nor", "lpc55s36", None, "config_yaml.yaml"),
        ("internal", "lpc55s36", None, "config.yaml"),
        ("internal", "lpc55s36", None, "config_yaml.yaml"),
        ("flexspi_nor", "mimxrt1010", None, "config.yaml"),
        ("flexspi_nor", "mimxrt1015", None, "config.yaml"),
        ("flexspi_nor", "mimxrt1024", None, "config.yaml"),
        ("flexspi_nor", "mimxrt1040", None, "config.yaml"),
        ("flexspi_nor", "mimxrt1050", "fcb_bee_hab", "config.yaml"),
        ("flexspi_nor", "mimxrt1064", None, "config.yaml"),
        ("flexspi_nor", "mimxrt1166", None, "config.yaml"),
        ("flexspi_nor", "mimxrt1176", "0x00_pattern", "config.yaml"),
        ("flexspi_nor", "mimxrt1189", "no_xmcd", "config.yaml"),
        ("flexspi_nor", "mimxrt1189", "no_xmcd", "config_yaml.yaml"),
        ("flexspi_nor", "mimxrt1189", "with_xmcd", "config.yaml"),
        ("flexspi_nor", "mimxrt1189", "with_xmcd", "config_yaml.yaml"),
        ("semc_nand", "mimxrt1166", None, "config.yaml"),
        ("semc_nand", "mimxrt1176", None, "config.yaml"),
        ("flexspi_nor", "mimxrt1176", "as_yaml", "config.yaml"),
        ("flexspi_nand", "mimxrt1166", None, "config.yaml"),
        ("flexspi_nand", "mimxrt1176", None, "config.yaml"),
        ("flexspi_nand", "mimxrt1176", None, "config_yaml.yaml"),
        ("recovery_spi_mbi", "mimxrt798s", None, "config.yaml"),
        ("recovery_spi_sb31", "mimxrt798s", None, "config.yaml"),
    ],
)
def test_nxpimage_bimg_merge(
    cli_runner: CliRunner,
    tmpdir: Any,
    data_dir: str,
    mem_type: str,
    family: str,
    configuration: str | None,
    config_file: str,
) -> None:
    """Test bootable image merge functionality using CLI.

    This test verifies that the nxpimage CLI can successfully export a bootable image
    using a configuration file and that the output matches the expected merged image.
    The test handles different memory types, chip families, and optional configurations.

    :param cli_runner: Click CLI test runner for invoking commands.
    :param tmpdir: Temporary directory for test output files.
    :param data_dir: Base directory containing test data files.
    :param mem_type: Memory type for the bootable image (e.g., 'flexspi_nor').
    :param family: Target chip family name.
    :param configuration: Optional configuration subdirectory name.
    :param config_file: Name of the configuration file to use.
    :raises AssertionError: If output file is not created or doesn't match expected content.
    """
    with use_working_directory(data_dir):
        config_dir = os.path.join(data_dir, "bootable_image", family, mem_type)
        if configuration:
            config_dir = os.path.join(config_dir, configuration)
        config_file_path = os.path.join(config_dir, config_file)
        out_file = os.path.join(tmpdir, f"bimg_{family}_merged.bin")
        cmd = ["bootable-image", "export", "-c", config_file_path, "-o", out_file]
        cli_runner.invoke(nxpimage.main, cmd)
        assert os.path.isfile(out_file)
        assert filecmp.cmp(
            os.path.join(config_dir, "merged_image.bin"),
            out_file,
            shallow=False,
        )


@pytest.mark.parametrize("family,mem_type,configuration,blocks", FULL_LIST_TO_TEST)
def test_nxpimage_bimg_parse_cli(
    cli_runner: CliRunner,
    tmpdir: Any,
    data_dir: str,
    family: str,
    mem_type: str,
    configuration: str | None,
    blocks: list[str],
) -> None:
    """Test CLI parsing functionality for bootable image commands.

    This test verifies that the nxpimage bootable-image parse command correctly
    processes input binary files and generates the expected configuration and
    segment files. It compares the generated configuration against a reference
    and validates that extracted segments match the original files.

    :param cli_runner: Click CLI test runner for invoking commands.
    :param tmpdir: Temporary directory for test output files.
    :param data_dir: Base directory containing test data files.
    :param family: Target MCU family name for bootable image processing.
    :param mem_type: Memory type specification for the bootable image.
    :param configuration: Optional configuration variant name.
    :param blocks: List of block names to validate in the parsed output.
    """
    with use_working_directory(data_dir):
        config_dir = os.path.join(data_dir, "bootable_image", family, mem_type)
        if configuration:
            config_dir = os.path.join(config_dir, configuration)
        input_binary = os.path.join(config_dir, "merged_image.bin")
        cmd = [
            "bootable-image",
            "parse",
            "-m",
            mem_type,
            "-f",
            family,
            "-b",
            input_binary,
            "-o",
            str(tmpdir),
        ]
        cli_runner.invoke(nxpimage.main, cmd)

        bimg_config = os.path.join(tmpdir, f"bootable_image_{family}_{mem_type}.yaml")
        assert os.path.isfile(bimg_config)
        generated = load_configuration(bimg_config)
        reference = load_configuration(os.path.join(config_dir, "config.yaml"))
        assert sorted(generated.keys()) == sorted(reference.keys())
        if "image_version" in reference:
            assert reference["image_version"] == generated["image_version"]

        for block in blocks:
            assert filecmp.cmp(
                os.path.join(tmpdir, f"segment_{block}.bin"),
                os.path.join(config_dir, f"{block}.bin"),
                shallow=False,
            )
        if "fcb" in blocks:
            assert os.path.isfile(os.path.join(tmpdir, "segment_fcb.yaml"))


@pytest.mark.parametrize(
    "family,configs",
    [
        ("mimxrt595s", [("flexspi_nor", "xip_crc")]),
        ("mimxrt685s", [("flexspi_nor", "xip")]),
        ("lpc55s36", ["flexspi_nor", "internal"]),
        ("mimxrt1010", ["flexspi_nor"]),
        ("mimxrt1015", ["flexspi_nor"]),
        ("mimxrt1024", ["flexspi_nor"]),
        ("mimxrt1040", ["flexspi_nor"]),
        ("mimxrt1050", [("flexspi_nor", "fcb_bee_hab")]),
        ("mimxrt1064", ["flexspi_nor"]),
        ("mimxrt1166", ["flexspi_nor", "semc_nand", "flexspi_nand"]),
        ("mimxrt1176", [("flexspi_nor", "0x00_pattern"), "semc_nand", "flexspi_nand"]),
        ("mimxrt1189", [("flexspi_nor", "no_xmcd")]),
        ("mcxn947", [("flexspi_nor", "full")]),
    ],
)
def test_nxpimage_bimg_template_cli(
    cli_runner: CliRunner,
    tmpdir: Any,
    data_dir: str,
    family: str,
    configs: list[str | tuple[str, str]],
) -> None:
    """Test CLI command for generating bootable image templates.

    This test verifies that the nxpimage CLI can successfully generate bootable image
    configuration templates for a given family and memory types. It checks that the
    generated templates exist and have the same structure as reference configurations.

    :param cli_runner: Click CLI test runner for invoking commands.
    :param tmpdir: Temporary directory for output files.
    :param data_dir: Base directory containing test data files.
    :param family: Target MCU family name for template generation.
    :param configs: List of memory type configurations, either as strings or tuples of (mem_type, config_dir).
    """
    cmd = f"bootable-image get-templates -f {family} --output {tmpdir}"
    cli_runner.invoke(nxpimage.main, cmd.split())
    for config in configs:
        mem_type = config[0] if isinstance(config, tuple) else config
        config_dir = config[1] if isinstance(config, tuple) else None
        template_name = os.path.join(tmpdir, f"bootimg_{family}_{mem_type}.yaml")
        assert os.path.isfile(template_name)
        generated = load_configuration(template_name)
        reference_dir = os.path.join(data_dir, "bootable_image", family, mem_type)
        if config_dir:
            reference_dir = os.path.join(reference_dir, config_dir)
        reference = load_configuration(os.path.join(reference_dir, "config.yaml"))
        generated.pop("post_export")
        generated.pop("output_format")
        generated.pop("output")
        assert sorted(generated.keys()) == sorted(reference.keys())


@pytest.mark.parametrize(
    "family,input_path,expected_mem_type",
    [
        ("mimxrt595s", "mimxrt595s/flexspi_nor/xip_crc/merged_image.bin", "flexspi_nor"),
        ("lpc55s36", "lpc55s36/internal/merged_image.bin", "internal"),
        ("lpc55s36", "mimxrt595s/flexspi_nor/xip_crc/merged_image.bin", None),
        ("mimxrt1024", "mimxrt595s/flexspi_nor/xip_crc/merged_image.bin", None),
        ("mimxrt1189", "mimxrt595s/flexspi_nor/xip_crc/merged_image.bin", None),
        ("mimxrt1166", "mimxrt1166/flexspi_nor/merged_image.bin", "flexspi_nor"),
        ("mimxrt1166", "mimxrt1166/flexspi_nand/merged_image.bin", "flexspi_nand"),
        ("mimxrt1166", "mimxrt1166/semc_nand/merged_image.bin", "flexspi_nand"),
        ("mcxn947", "mcxn947/flexspi_nor/full/merged_image.bin", "flexspi_nor"),
        (
            "mimxrt798s",
            "mimxrt798s/recovery_spi_sb31/merged_image.bin",
            "recovery_spi_sb31",
        ),
    ],
)
def test_nxpimage_bimg_parse_autodetect_mem_type(
    data_dir: str, family: str, input_path: str, expected_mem_type: str | None
) -> None:
    """Test bootable image parsing with automatic memory type detection.

    This test verifies that the BootableImage.parse method can correctly auto-detect
    the memory type from a binary file for a given family. When a valid memory type
    is expected, it checks that parsing succeeds and returns the correct memory type
    with zero init offset. When no valid memory type is expected, it verifies that
    parsing raises an SPSDKError.

    :param data_dir: Base directory containing test data files
    :param family: Target MCU family name for parsing
    :param input_path: Relative path to the bootable image binary file within data_dir
    :param expected_mem_type: Expected memory type to be detected, or None if parsing should fail
    :raises SPSDKError: When expected_mem_type is None and parsing fails as expected
    """
    input_binary_path = os.path.join(data_dir, "bootable_image", input_path)
    input_binary = load_binary(input_binary_path)
    family_rev = FamilyRevision(family)
    if expected_mem_type:
        bimg = BootableImage.parse(input_binary, family_rev)
        assert bimg.init_offset == 0
        assert bimg.mem_type == expected_mem_type
    else:
        with pytest.raises(SPSDKError):
            BootableImage.parse(input_binary, family_rev)


@pytest.mark.parametrize(
    "family,input_path,expected_mem_type",
    [
        ("mimxrt595s", "mimxrt595s/flexspi_nor/xip_crc/merged_image.bin", "flexspi_nor"),
        ("lpc55s36", "lpc55s36/internal/merged_image.bin", "internal"),
        ("mimxrt1166", "mimxrt1166/flexspi_nor/merged_image.bin", "flexspi_nor"),
        ("mimxrt1166", "mimxrt1166/flexspi_nand/merged_image.bin", "flexspi_nand"),
        ("mimxrt1166", "mimxrt1166/semc_nand/merged_image.bin", "flexspi_nand"),
        ("mcxn947", "mcxn947/flexspi_nor/full/merged_image.bin", "flexspi_nor"),
    ],
)
def test_nxpimage_bimg_parse_autodetect_mem_type_cli(
    cli_runner: CliRunner,
    tmpdir: str,
    data_dir: str,
    family: str,
    input_path: str,
    expected_mem_type: str,
) -> None:
    """Test CLI auto-detection of memory type during bootable image parsing.

    This test verifies that the nxpimage CLI can automatically detect the correct
    memory type when parsing a bootable image and generates the appropriate
    configuration file with the expected memory type in its filename.

    :param cli_runner: CLI test runner for invoking commands.
    :param tmpdir: Temporary directory path for output files.
    :param data_dir: Directory containing test data files.
    :param family: Target MCU family name.
    :param input_path: Relative path to input bootable image file.
    :param expected_mem_type: Expected memory type to be auto-detected.
    """
    input_binary_path = os.path.join(data_dir, "bootable_image", input_path)

    with use_working_directory(data_dir):
        cmd = [
            "bootable-image",
            "parse",
            "-f",
            family,
            "-b",
            input_binary_path,
            "-o",
            str(tmpdir),
        ]
        cli_runner.invoke(nxpimage.main, cmd)

        bimg_config = os.path.join(tmpdir, f"bootable_image_{family}_{expected_mem_type}.yaml")
        assert os.path.isfile(bimg_config)
        load_configuration(bimg_config)


@pytest.mark.parametrize(
    "family,mem_type,configuration,blocks",
    [
        ("mcxn947", "flexspi_nor", "full", ["fcb", "mbi"]),
        ("mcxn947", "flexspi_nor", "starting_fcb", ["fcb", "mbi"]),
        ("mcxn947", "flexspi_nor", "starting_mbi", ["mbi"]),
    ],
)
def test_nxpimage_bimg_parse_incomplete_cli(
    cli_runner: CliRunner,
    tmpdir: str,
    data_dir: str,
    family: str,
    mem_type: str,
    configuration: str,
    blocks: list[str],
) -> None:
    """Test nxpimage bootable image parse command with incomplete CLI parameters.

    This test verifies that the bootable image parse command can successfully parse
    a binary file and generate the correct configuration and segment files, even
    when using minimal CLI parameters. It compares the generated output against
    reference files to ensure correctness.

    :param cli_runner: Click CLI test runner for invoking commands.
    :param tmpdir: Temporary directory path for output files.
    :param data_dir: Base directory containing test data files.
    :param family: Target MCU family name for bootable image.
    :param mem_type: Memory type specification for the bootable image.
    :param configuration: Configuration variant name for the test case.
    :param blocks: List of block names to verify in the parsed output.
    """
    with use_working_directory(data_dir):
        config_dir = os.path.join(data_dir, "bootable_image", family, mem_type, configuration)
        input_binary = os.path.join(config_dir, "merged_image.bin")
        cmd = [
            "bootable-image",
            "parse",
            "-m",
            mem_type,
            "-f",
            family,
            "-b",
            input_binary,
            "-o",
            str(tmpdir),
        ]
        cli_runner.invoke(nxpimage.main, cmd)

        bimg_config = os.path.join(tmpdir, f"bootable_image_{family}_{mem_type}.yaml")
        assert os.path.isfile(bimg_config)
        generated = load_configuration(bimg_config)
        reference = load_configuration(os.path.join(config_dir, "config.yaml"))
        assert sorted(generated.keys()) == sorted(reference.keys())
        assert generated["init_offset"] == reference["init_offset"]

        for block in blocks:
            assert filecmp.cmp(
                os.path.join(tmpdir, f"segment_{block}.bin"),
                os.path.join(config_dir, f"{block}.bin"),
                shallow=False,
            )


def test_find_the_exact_layout_match_first(caplog: Any, data_dir: str) -> None:
    """Test that exact layout match is found first when multiple memory types are possible.

    This test verifies that when parsing a bootable image that could match multiple
    memory types, the system correctly selects the most appropriate one (internal memory)
    and logs a warning about the multiple possibilities.

    :param caplog: Pytest fixture for capturing log messages during test execution.
    :param data_dir: Path to the test data directory containing bootable image files.
    :raises AssertionError: If the parsed image doesn't have expected memory type or warning message.
    """
    caplog.set_level(logging.WARNING)
    bimg_bin = os.path.join(data_dir, "bootable_image", "lpc55s36", "internal", "merged_image.bin")
    bimg = BootableImage.parse(load_binary(bimg_bin), FamilyRevision("lpc55s36"))
    assert bimg.mem_type == "internal"
    # One warning regarding multiple mem types is shown
    # spi_recovery_mbi and internal should fit
    assert next(
        msg
        for msg in caplog.messages
        if msg
        == 'Multiple possible memory types detected: "Internal memory", "Recovery SPI with MBI". '
        'The "Internal memory" memory type will be used. '
        "Specify the memory type explicitly if this is not intended."
    )


def test_get_segment(data_dir: str) -> None:
    """Test bootable image segment retrieval functionality.

    This test verifies that the BootableImage.get_segment() method correctly
    identifies and returns segments at their expected offsets within a bootable
    image binary file. It tests FCB, IMAGE_VERSION, and MBI segments.

    :param data_dir: Directory path containing test data files including the bootable image binary.
    """
    bimg_bin = os.path.join(
        data_dir, "bootable_image", "mimxrt595s", "flexspi_nor", "xip_plain", "merged_image.bin"
    )
    bimg = BootableImage.parse(load_binary(bimg_bin), FamilyRevision("rt5xx"))
    segments = {
        BootableImageSegment.FCB: 1024,
        BootableImageSegment.IMAGE_VERSION: 1536,
        BootableImageSegment.MBI: 4096,
    }
    for segment, offset in segments.items():
        assert bimg.get_segment(segment).full_image_offset == offset


def test_image_info(data_dir: str) -> None:
    """Test bootable image information extraction functionality.

    This test verifies that the BootableImage.parse() method correctly extracts
    and provides image information for a MIMXRT595S bootable image, including
    validation of image metadata, offsets, patterns, and sub-image structure.

    :param data_dir: Path to the test data directory containing bootable image files.
    :raises AssertionError: If any of the image information validation checks fail.
    """
    family = "mimxrt595s"
    bimg_bin = os.path.join(
        data_dir, "bootable_image", family, "flexspi_nor", "xip_plain", "merged_image.bin"
    )
    bimg = BootableImage.parse(load_binary(bimg_bin), FamilyRevision(family))
    info = bimg.image_info()
    assert f"Bootable Image for {family}" in info.name
    assert f"Bootable Image for {family}" in info.image_name
    assert info.offset == 0
    assert info.pattern
    assert info.pattern.pattern == bimg.image_pattern
    sub_images = {"fcb": 1024, "image_version": 1536, "mbi": 4096}
    assert len(info.sub_images) == len(sub_images)
    for sub_image in info.sub_images:
        assert sub_image.offset == sub_images[sub_image.name]


@pytest.mark.parametrize(
    "family,mem_type,configuration,init_offset,segments_count",
    [
        ("mcxn947", "flexspi_nor", "full", 0x0, 3),
        ("mcxn947", "flexspi_nor", "starting_fcb", 0x400, 3),
        ("mcxn947", "flexspi_nor", "starting_mbi", 0x1000, 1),
    ],
)
def test_nxpimage_bimg_parse_image_adjustment(
    data_dir: str,
    family: str,
    mem_type: str,
    configuration: str,
    init_offset: int,
    segments_count: int,
) -> None:
    """Test parsing of bootable image with segment adjustment validation.

    This test verifies that a bootable image can be correctly parsed from a binary file
    and validates that the parsed image has the expected initialization offset and
    number of segments.

    :param data_dir: Base directory path containing test data files.
    :param family: Target MCU family name for the bootable image.
    :param mem_type: Memory type label (e.g., 'flexspi_nor', 'semc_nand').
    :param configuration: Configuration variant name for the test case.
    :param init_offset: Expected initialization offset value in the parsed image.
    :param segments_count: Expected number of segments in the parsed bootable image.
    """
    input_binary_path = os.path.join(
        data_dir, "bootable_image", family, mem_type, configuration, "merged_image.bin"
    )
    input_binary = load_binary(input_binary_path)
    bimg = BootableImage.parse(
        input_binary, FamilyRevision(family), MemoryType.from_label(mem_type)
    )
    assert bimg.init_offset == init_offset
    assert len(bimg.segments) == segments_count


def test_nxpimage_bimg_default_init_offset() -> None:
    """Test that default initialization offset is zero for all supported configurations.

    Verifies that BootableImage instances created with default parameters have an
    initialization offset of 0 for all combinations of supported families and
    memory types.
    """
    for family in BootableImage.get_supported_families():
        for mem_type in BootableImage.get_supported_memory_types(family):
            assert BootableImage(family=family, mem_type=mem_type).init_offset == 0


@pytest.mark.parametrize(
    "family_str,mem_type,init_offset,actual_offset",
    [
        ("mcxn9xx", "flexspi_nor", 0x0, 0x0),
        ("mcxn9xx", "flexspi_nor", 0x3FF, 0x400),
        ("mcxn9xx", "flexspi_nor", 0x400, 0x400),
        ("mcxn9xx", "flexspi_nor", 0x401, 0x600),
        ("mcxn9xx", "flexspi_nor", 0x1000, 0x1000),
        ("mcxn9xx", "flexspi_nor", 0x1001, None),
        ("mcxn9xx", "flexspi_nor", -1, None),
        ("mcxn9xx", "flexspi_nor", BootableImageSegment.FCB, 0x400),
        ("mcxn9xx", "flexspi_nor", BootableImageSegment.IMAGE_VERSION_AP, 0x600),
        ("mcxn9xx", "flexspi_nor", BootableImageSegment.UNKNOWN, None),
        # Regression test for SPSDK-6189: emmc mem_type has a dynamic segment
        # (secondary_image_container_set with full_image_offset=-1). Setting init_offset to
        # 0x8_000 (the primary_image_container_set position) must not be corrupted by the
        # dynamic segment's -1 offset being included in the min() calculation.
        ("mimx9352", "emmc", 0x8_000, 0x8_000),
    ],
)
def test_nxpimage_bimg_init_offset_setter(
    family_str: str,
    mem_type: str,
    init_offset: int | BootableImageSegment,
    actual_offset: int | None,
) -> None:
    """Test BootableImage initialization and init_offset setter functionality.

    This test verifies that the BootableImage class correctly handles init_offset
    parameter during initialization and through the setter property. It tests both
    valid scenarios where the offset is accepted and invalid scenarios where
    SPSDKError should be raised.

    :param family_str: String representation of the target family.
    :param mem_type: Memory type label for the bootable image.
    :param init_offset: Initial offset value, either as integer or BootableImageSegment.
    :param actual_offset: Expected offset value after setting, None if error expected.
    :raises SPSDKError: When init_offset is invalid for the given family/memory type combination.
    """
    family = FamilyRevision(family_str)
    memory_type = MemoryType.from_label(mem_type)
    if actual_offset is not None:
        bimg = BootableImage(family=family, mem_type=memory_type, init_offset=init_offset)
        assert bimg.init_offset == actual_offset
        if not isinstance(init_offset, BootableImageSegment):
            bimg = BootableImage(family=family, mem_type=memory_type)
            bimg.init_offset = init_offset
            assert bimg.init_offset == actual_offset
    else:
        with pytest.raises(SPSDKError):
            BootableImage(family=family, mem_type=memory_type, init_offset=init_offset)
        if not isinstance(init_offset, BootableImageSegment):
            with pytest.raises(SPSDKError):
                bimg = BootableImage(family=family, mem_type=memory_type)
                bimg.init_offset = init_offset


def test_nxpimage_bimg_segments_index_is_updated(data_dir: str) -> None:
    """Test that bootable image segment indices are correctly updated when init_offset changes.

    This test verifies that when the init_offset of a bootable image is modified,
    the segment indices are properly recalculated and segments that fall below
    the new init_offset are automatically removed from the segments list.

    :param data_dir: Path to the test data directory containing bootable image configuration files.
    """
    config_dir = os.path.join(data_dir, "bootable_image", "mcxn947", "flexspi_nor", "starting_fcb")
    bimg = BootableImage.load_from_config(
        Config.create_from_file(os.path.join(config_dir, "config.yaml"))
    )
    segments = {
        BootableImageSegment.FCB: 0x0,
        BootableImageSegment.IMAGE_VERSION_AP: 0x200,
        BootableImageSegment.MBI: 0xC00,
    }
    assert len(bimg.segments) == len(segments)
    assert bimg.init_offset == 0x400
    for segment in bimg.segments:
        assert bimg.get_segment_offset(segment) == segments[segment.NAME]
    bimg.init_offset = 0x0
    segments = {
        BootableImageSegment.FCB: 0x400,
        BootableImageSegment.IMAGE_VERSION_AP: 0x600,
        BootableImageSegment.MBI: 0x1000,
    }
    assert len(bimg.segments) == len(segments)
    assert bimg.init_offset == 0x0
    for segment in bimg.segments:
        assert bimg.get_segment_offset(segment) == segments[segment.NAME]
    bimg.init_offset = 0x600
    segments = {
        BootableImageSegment.IMAGE_VERSION_AP: 0x0,
        BootableImageSegment.MBI: 0xA00,
    }
    assert len(bimg.segments) == len(segments)
    assert bimg.init_offset == 0x600
    for segment in bimg.segments:
        assert bimg.get_segment_offset(segment) == segments[segment.NAME]
    bimg.set_init_offset(BootableImageSegment.MBI)
    segments = {
        BootableImageSegment.MBI: 0x0,
    }
    assert len(bimg.segments) == len(segments)
    assert bimg.init_offset == 0x1000
    for segment in bimg.segments:
        assert bimg.get_segment_offset(segment) == segments[segment.NAME]


ELF_MAGIC = b"\x7fELF"


def test_nxpimage_bimg_export_elf(cli_runner: CliRunner, tmpdir: Any, data_dir: str) -> None:
    """Test Bootable Image export produces a valid ELF when output_format is 'elf'.

    Copies an existing xip_plain config to tmpdir, injects ``output_format: elf``,
    and verifies that the output starts with the ELF magic bytes.

    :param cli_runner: CLI test runner.
    :param tmpdir: Temporary directory for output.
    :param data_dir: Base test data directory.
    """
    src_dir = os.path.join(data_dir, "bootable_image", "mimxrt595s", "flexspi_nor", "xip_plain")
    work_dir = os.path.join(str(tmpdir), "bimg_elf")
    shutil.copytree(src_dir, work_dir)

    config_path = os.path.join(work_dir, "config.yaml")
    with open(config_path, "a", encoding="utf-8") as f:
        f.write("\noutput_format: elf\n")

    out_file = os.path.join(str(tmpdir), "bimg_out.elf")
    cmd = [
        "bootable-image",
        "export",
        "-c",
        config_path,
        "-o",
        out_file,
    ]
    with use_working_directory(work_dir):
        cli_runner.invoke(nxpimage.main, cmd)

    assert os.path.isfile(out_file)
    with open(out_file, "rb") as f:
        assert f.read(4) == ELF_MAGIC


def test_nxpimage_bimg_export_elf_patch_fallback(
    cli_runner: CliRunner, tmpdir: Any, data_dir: str
) -> None:
    """Test Bootable Image ELF_PATCH falls back to plain ELF when mbi is a BIN.

    Uses a config where ``mbi: mbi.bin`` (binary, not ELF). The ``_find_bimg_source_elf``
    helper returns None (BIN is not ELF) so ``_save_elf`` falls back to minimal ELF.

    :param cli_runner: CLI test runner.
    :param tmpdir: Temporary directory for output.
    :param data_dir: Base test data directory.
    """
    src_dir = os.path.join(data_dir, "bootable_image", "mimxrt595s", "flexspi_nor", "xip_plain")
    work_dir = os.path.join(str(tmpdir), "bimg_elf_patch_fallback")
    shutil.copytree(src_dir, work_dir)

    config_path = os.path.join(work_dir, "config.yaml")
    with open(config_path, "a", encoding="utf-8") as f:
        f.write("\noutput_format: elf_patch\n")

    out_file = os.path.join(str(tmpdir), "bimg_patch.elf")
    cmd = [
        "bootable-image",
        "export",
        "-c",
        config_path,
        "-o",
        out_file,
    ]
    with use_working_directory(work_dir):
        cli_runner.invoke(nxpimage.main, cmd)

    assert os.path.isfile(out_file)
    with open(out_file, "rb") as f:
        assert f.read(4) == ELF_MAGIC


def test_find_bimg_source_elf_returns_none_for_bin(data_dir: str) -> None:
    """Test _find_bimg_source_elf returns None when mbi points to a BIN (not ELF).

    :param data_dir: Base test data directory.
    """
    from spsdk.apps.nxpimage_apps.nxpimage_bimg import _find_bimg_source_elf
    from spsdk.utils.config import Config

    config_dir = os.path.join(data_dir, "bootable_image", "mimxrt595s", "flexspi_nor", "xip_plain")
    with use_working_directory(config_dir):
        config = Config.create_from_file(os.path.join(config_dir, "config.yaml"))
        result = _find_bimg_source_elf(config)
    # mbi.bin is a prebuilt binary, not an ELF → helper returns None
    assert result is None


@pytest.mark.parametrize(
    "family,mem_type,configuration",
    [
        ("mcxn947", "flexspi_nor", "full"),
        ("mcxn947", "flexspi_nor", "starting_fcb"),
        ("mcxn947", "flexspi_nor", "starting_mbi"),
    ],
)
def test_nxpimage_bimg_parse_export(
    data_dir: str, family: str, mem_type: str, configuration: str
) -> None:
    """Test parsing and exporting of bootable image binary data.

    This test verifies that a bootable image can be parsed from binary data
    and then exported back to binary format with the same length as the
    original input data.

    :param data_dir: Base directory path containing test data files
    :param family: Target MCU family identifier
    :param mem_type: Memory type label for the bootable image
    :param configuration: Configuration variant name for the test case
    :raises AssertionError: When exported binary length differs from input
    """
    input_binary_path = os.path.join(
        data_dir, "bootable_image", family, mem_type, configuration, "merged_image.bin"
    )
    input_binary = load_binary(input_binary_path)
    bimg = BootableImage.parse(
        input_binary, FamilyRevision(family), MemoryType.from_label(mem_type)
    )
    assert len(bimg.export()) == len(input_binary)


def test_bimg_get_supported_memory_types_all() -> None:
    """Test that get_supported_memory_types returns all valid memory types.

    Verifies that the BootableImage.get_supported_memory_types() method returns
    a list containing only valid MemoryType enum values and that all returned
    values are unique (no duplicates).

    :raises AssertionError: If any returned memory type is not a valid MemoryType
        enum value or if duplicate values are found in the list.
    """
    mem_types = BootableImage.get_supported_memory_types()
    for mem_type in mem_types:
        assert mem_type in MemoryType
    # contains only unique values
    assert len(set(mem_types)) == len(mem_types)


@pytest.mark.parametrize(
    "family,mem_types",
    [
        (
            "mcxn9xx",
            [
                MemoryType.FLEXSPI_NOR,
                MemoryType.RECOVERY_SPI_SB31,
                MemoryType.RECOVERY_SPI_MBI,
                MemoryType.INTERNAL,
            ],
        ),
        *[
            (
                family,
                [
                    MemoryType.XSPI_NOR,
                    MemoryType.SD,
                    MemoryType.EMMC,
                    MemoryType.RECOVERY_SPI_MBI,
                    MemoryType.RECOVERY_SPI_SB31,
                ],
            )
            for family in ["mimxrt798s", "mimxrt758s", "mimxrt735s"]
        ],
        (
            "mimx93w52",
            [
                MemoryType.SERIAL_DOWNLOADER,
                MemoryType.EMMC,
                MemoryType.EMMC_BOOT,
                MemoryType.SD,
                MemoryType.RECOVERY_SPI,
            ],
        ),
    ],
)
def test_bimg_get_supported_memory_types_family(family: str, mem_types: list[MemoryType]) -> None:
    """Test that BootableImage returns correct supported memory types for a given family.

    Verifies that the get_supported_memory_types method of BootableImage class
    returns the expected list of memory types for the specified chip family.

    :param family: Name of the chip family to test.
    :param mem_types: Expected list of supported memory types for the family.
    """
    ret_mem_types = BootableImage.get_supported_memory_types(FamilyRevision(family))
    assert ret_mem_types == mem_types


@pytest.mark.parametrize("family,mem_type,configuration,blocks", FULL_LIST_TO_TEST)
def test_nxpimage_bimg_verify(
    cli_runner: CliRunner,
    tmpdir: str,
    data_dir: str,
    family: str,
    mem_type: str,
    configuration: str | None,
    blocks: list[str],
) -> None:
    """Test nxpimage bootable-image verify command functionality.

    This test verifies that the bootable-image verify command works correctly
    for different family and memory type combinations. It tests both successful
    verification and expected failure cases (e.g., flexspi_nor with serial_downloader).

    :param cli_runner: CLI test runner for invoking commands.
    :param tmpdir: Temporary directory path for test files.
    :param data_dir: Directory containing test data files.
    :param family: Target MCU family name.
    :param mem_type: Memory type for bootable image.
    :param configuration: Optional configuration variant.
    :param blocks: List of block identifiers for the test.
    """
    with use_working_directory(data_dir):
        config_dir = os.path.join(data_dir, "bootable_image", family, mem_type)
        if configuration:
            config_dir = os.path.join(config_dir, configuration)
        input_binary = os.path.join(config_dir, "merged_image.bin")
        cmd = f"bootable-image verify -f {family} -m {mem_type} -b {input_binary} -p"
        cli_runner.invoke(nxpimage.main, cmd.split(), expected_code=0)
        if mem_type == "flexspi_nor":
            cmd = f"bootable-image verify -f {family} -m serial_downloader -b {input_binary} -p"
            cli_runner.invoke(nxpimage.main, cmd.split(), expected_code=1)


@pytest.mark.parametrize(
    "mem_type,family,configuration,config_file",
    [
        ("serial_downloader", "mimx9352", None, "config.yaml"),
    ],
)
def test_nxpimage_bimg_merge_post_export(
    cli_runner: CliRunner,
    tmpdir: str,
    data_dir: str,
    mem_type: str,
    family: str,
    configuration: str | None,
    config_file: str,
) -> None:
    """Test bootable image export with post-export merge functionality.

    This test verifies that the nxpimage CLI can successfully export a bootable image
    with post-export processing enabled, and that the post-export output directory
    is created with the expected number of files.

    :param cli_runner: CLI test runner for invoking nxpimage commands.
    :param tmpdir: Temporary directory path for test output files.
    :param data_dir: Base directory containing test data files.
    :param mem_type: Memory type for the bootable image configuration.
    :param family: Target MCU family for the bootable image.
    :param configuration: Optional configuration variant for the test.
    :param config_file: Configuration file name to use for the export.
    """
    with use_working_directory(data_dir):
        config_dir = os.path.join(data_dir, "bootable_image", family, mem_type)
        if configuration:
            config_dir = os.path.join(config_dir, configuration)
        config_file_path = os.path.join(config_dir, config_file)
        out_file = os.path.join(tmpdir, f"bimg_{family}_merged.bin")
        cmd = [
            "bootable-image",
            "export",
            "-c",
            config_file_path,
            "-o",
            out_file,
            "-oc",
            f"post_export={os.path.join(tmpdir, 'output')}",
        ]
        cli_runner.invoke(nxpimage.main, cmd)
        assert os.path.isfile(out_file)

        # assert that the output directory is created and is not empty
        assert os.path.exists(os.path.join(tmpdir, "output"))
        assert len(os.listdir(os.path.join(tmpdir, "output"))) == 4


def test_nxpimage_bimg_post_export_relative_path(
    cli_runner: CliRunner, tmpdir: str, data_dir: str
) -> None:
    """Test that a relative post_export path is resolved against the config directory.

    Regression test for SPSDK-6940: a relative ``post_export`` path must be resolved
    relative to the configuration file location, not the current working directory.

    :param cli_runner: CLI test runner for invoking nxpimage commands.
    :param tmpdir: Temporary directory path for test files.
    :param data_dir: Base directory containing test data files.
    """
    # The configuration file lives in tmpdir and references its inputs via absolute paths.
    # The relative post_export path must resolve next to the config file (tmpdir), not CWD.
    ahab_cfg = os.path.join(data_dir, "ahab", "ctcm_cm33_signed_sb_mx93.yaml").replace("\\", "/")
    config_content = (
        "family: mimx9352\n"
        "revision: a0\n"
        "memory_type: serial_downloader\n"
        "init_offset: 0\n"
        "post_export: post_export_out\n"
        f"primary_image_container_set: {ahab_cfg}\n"
        f"secondary_image_container_set: {ahab_cfg}\n"
    )
    config_file_path = os.path.join(tmpdir, "bootable_image.yaml")
    with open(config_file_path, "w", encoding="utf-8") as f:
        f.write(config_content)

    out_file = os.path.join(tmpdir, "bimg_mimx9352_merged.bin")
    cmd = [
        "bootable-image",
        "export",
        "-c",
        config_file_path,
        "-o",
        out_file,
    ]
    # Run from data_dir so that a CWD-based resolution would land in the wrong place.
    with use_working_directory(data_dir):
        cli_runner.invoke(nxpimage.main, cmd)

    assert os.path.isfile(out_file)
    # post_export must be resolved relative to the config directory (tmpdir), not CWD.
    expected_dir = os.path.join(tmpdir, "post_export_out")
    assert os.path.isdir(expected_dir)
    assert os.listdir(expected_dir)
    # And it must NOT have been created relative to the current working directory.
    assert not os.path.exists(os.path.join(data_dir, "post_export_out"))


def test_nxpimage_bimg_merge_custom_offset(
    cli_runner: CliRunner, tmpdir: str, data_dir: str
) -> None:
    """Test bootable image merge functionality with custom offset configuration.

    This test verifies that the nxpimage CLI can successfully export a bootable image
    using a custom offset configuration file, and that the resulting binary contains
    valid AHAB images at the expected offsets.

    :param cli_runner: Click CLI test runner for invoking commands.
    :param tmpdir: Temporary directory path for output files.
    :param data_dir: Test data directory containing configuration files.
    :raises AssertionError: If output file is not created or AHAB images cannot be parsed.
    """
    with use_working_directory(data_dir):
        config_dir = os.path.join(data_dir, "bootable_image", "mimx9352", "serial_downloader")
        config_file_path = os.path.join(config_dir, "config_custom_offset.yaml")
        out_file = os.path.join(tmpdir, "bimg_mimx9352_merged.bin")
        cmd = [
            "bootable-image",
            "export",
            "-c",
            config_file_path,
            "-o",
            out_file,
            "-oc",
            f"post_export={os.path.join(tmpdir, 'output')}",
        ]
        cli_runner.invoke(nxpimage.main, cmd)
        assert os.path.isfile(out_file)
        bimg_bin = load_binary(out_file)
        ahab_1 = AHABImage.parse(
            bimg_bin,
            family=FamilyRevision("mimx9352"),
            target_memory=AhabTargetMemory.TARGET_MEMORY_SERIAL_DOWNLOADER.label,
        )
        assert ahab_1
        ahab_2 = AHABImage.parse(
            bimg_bin[0xA000:],
            family=FamilyRevision("mimx9352"),
            target_memory=AhabTargetMemory.TARGET_MEMORY_SERIAL_DOWNLOADER.label,
        )
        assert ahab_2


def test_nxpimage_bimg_parse_custom_offset(
    cli_runner: CliRunner, tmpdir: str, data_dir: str
) -> None:
    """Test parsing bootable image with custom offset configuration.

    This test verifies that the nxpimage CLI can correctly parse a bootable image
    binary file that contains a secondary image container set with a custom offset,
    and that the parsed configuration maintains the correct offset value.

    :param cli_runner: Click CLI test runner for invoking commands.
    :param tmpdir: Temporary directory path for output files.
    :param data_dir: Base directory containing test data files.
    """
    with use_working_directory(data_dir):
        config_dir = os.path.join(data_dir, "bootable_image", "mimx9352", "serial_downloader")
        input_binary = os.path.join(config_dir, "merged_image_custom_offset.bin")
        cmd = [
            "bootable-image",
            "parse",
            "-m",
            "serial_downloader",
            "-f",
            "mimx9352",
            "-b",
            input_binary,
            "-o",
            str(tmpdir),
        ]
        cli_runner.invoke(nxpimage.main, cmd)
        bimg_config = os.path.join(tmpdir, "bootable_image_mimx9352_serial_downloader.yaml")
        assert os.path.isfile(bimg_config)
        config = load_configuration(bimg_config)
        assert config.get("secondary_image_container_set")
        os.path.isfile(os.path.join(config_dir, config["secondary_image_container_set"]["path"]))
        assert config["secondary_image_container_set"]["offset"] == 40960


def test_verifier_add_record_range_hex_string() -> None:
    """Test the Verifier.add_record_range method with hexadecimal string values.

    Validates that the method correctly handles various hexadecimal string formats
    including lowercase and uppercase prefixes, range validation with min/max values,
    and proper error handling for invalid hexadecimal strings.

    :raises SPSDKError: When invalid hexadecimal strings are provided.
    """
    verifier = Verifier("Test Verifier")

    # Test valid hex string
    verifier.add_record_range("Valid hex", "0x1000")
    assert len(verifier.records) == 1
    assert isinstance(verifier.records[0], VerifierRecord)
    assert verifier.records[0].result == VerifierResult.SUCCEEDED
    assert verifier.records[0].value == "0x1000"

    # Test valid hex string uppercase
    verifier.add_record_range("Valid hex uppercase", "0X2000")
    assert len(verifier.records) == 2
    assert isinstance(verifier.records[1], VerifierRecord)
    assert verifier.records[1].result == VerifierResult.SUCCEEDED
    assert verifier.records[1].value == "0X2000"

    # Test hex string out of range (too high)
    verifier.add_record_range("Hex too high", "0xFFFFFFFF", max_val=1000)
    assert len(verifier.records) == 3
    assert isinstance(verifier.records[2], VerifierRecord)
    assert verifier.records[2].result == VerifierResult.ERROR
    assert "Higher than allowed" in str(verifier.records[2].value)

    # Test hex string out of range (too low)
    verifier.add_record_range("Hex too low", "0x10", min_val=100)
    assert len(verifier.records) == 4
    assert isinstance(verifier.records[3], VerifierRecord)
    assert verifier.records[3].result == VerifierResult.ERROR
    assert "Lower than allowed" in str(verifier.records[3].value)

    # Test invalid hex string - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Invalid hex", "0xGGGG")

    # Test non-hex string - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Non-hex string", "not_hex")


def test_verifier_add_record_range_hex_integration() -> None:
    """Test add_record_range hex functionality in context similar to bootable image.

    This integration test verifies that the Verifier can properly handle hexadecimal
    offset values when adding record ranges, simulating real bootable image scenarios
    where segment offsets are commonly expressed in hexadecimal format.

    :raises AssertionError: If any of the verification assertions fail during testing.
    """
    verifier = Verifier("Bootable Image Test")

    # Simulate segment offset verification with hex
    segment_offset = 0x1000
    hex_offset = f"0x{segment_offset:08X}"

    verifier.add_record_range("Offset in image", hex_offset)

    assert len(verifier.records) == 1
    assert isinstance(verifier.records[0], VerifierRecord)
    assert verifier.records[0].result == VerifierResult.SUCCEEDED
    assert verifier.records[0].value == hex_offset
    assert verifier.records[0].name == "Offset in image"


def test_verifier_add_record_range_hex_negative_scenarios() -> None:
    """Test add_record_range method with various invalid hex string scenarios.

    This test verifies that the Verifier.add_record_range method properly handles
    and rejects malformed hex strings, including empty strings, invalid characters,
    special characters, negative values, and decimal points. It also tests that
    extremely long hex values are handled gracefully by creating an ERROR record.

    :raises SPSDKError: When invalid hex string formats are provided to add_record_range.
    """
    verifier = Verifier("Negative Test Verifier")

    # Test empty hex string - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Empty hex", "0x")

    # Test hex string with only prefix - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Only prefix", "0X")

    # Test hex string with spaces - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Hex with spaces", "0x 1000")

    # Test hex string with invalid characters mixed in - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Mixed invalid chars", "0x12G34")

    # Test hex string with special characters - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Special chars", "0x12@34")

    # Test very long hex string (exceeds 32-bit range, should be ERROR)
    verifier.add_record_range("Very long hex", "0x" + "F" * 20)
    assert len(verifier.records) == 1
    assert isinstance(verifier.records[0], VerifierRecord)
    assert verifier.records[0].result == VerifierResult.ERROR
    assert "Higher than allowed" in str(verifier.records[0].value)

    # Test negative hex - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Negative hex", "-0x1000")

    # Test hex with decimal point - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Hex with decimal", "0x10.5")


def test_verifier_add_record_range_edge_cases() -> None:
    """Test edge cases for hex string handling in Verifier.add_record_range method.

    This test validates the behavior of the Verifier's add_record_range method when
    handling various edge cases including None values, empty strings, whitespace-only
    strings, case sensitivity in hex prefixes, and boundary value conditions.

    :raises SPSDKError: When empty string or whitespace-only string is provided as hex value.
    """
    verifier = Verifier("Edge Case Verifier")

    # Test None value (should work as before)
    verifier.add_record_range("None value", None)
    assert len(verifier.records) == 1
    assert isinstance(verifier.records[0], VerifierRecord)
    assert verifier.records[0].result == VerifierResult.ERROR
    assert verifier.records[0].value == "Doesn't exists"

    # Test empty string - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Empty string", "")

    # Test string with only whitespace - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Whitespace only", "   ")

    # Test case sensitivity issues (should work)
    verifier.add_record_range("Mixed case prefix", "0X1a2B")
    assert isinstance(verifier.records[1], VerifierRecord)
    assert len(verifier.records) == 2
    assert verifier.records[1].result == VerifierResult.SUCCEEDED

    # Test hex string that converts to zero
    verifier.add_record_range("Zero hex", "0x0", min_val=1)
    assert len(verifier.records) == 3
    assert isinstance(verifier.records[2], VerifierRecord)
    assert verifier.records[2].result == VerifierResult.ERROR
    assert "Lower than allowed" in str(verifier.records[2].value)


def test_verifier_add_record_range_boundary_conditions() -> None:
    """Test boundary conditions for Verifier.add_record_range method with hexadecimal string values.

    This test validates that the Verifier correctly handles edge cases including:
    - Maximum 32-bit values (0xFFFFFFFF)
    - Values exceeding 32-bit limits (0x100000000)
    - Minimum boundary values (0x0)
    - Values below specified minimum thresholds
    The test ensures proper error detection and success validation for boundary conditions
    in hexadecimal string parsing and range validation within the SPSDK verification system.
    """
    verifier = Verifier("Boundary Test Verifier")

    # Test maximum 32-bit value as hex
    max_32bit = "0xFFFFFFFF"
    verifier.add_record_range("Max 32-bit", max_32bit)
    assert len(verifier.records) == 1
    assert isinstance(verifier.records[0], VerifierRecord)
    assert verifier.records[0].result == VerifierResult.SUCCEEDED

    # Test value just over 32-bit limit
    over_32bit = "0x100000000"  # 2^32
    verifier.add_record_range("Over 32-bit", over_32bit)
    assert len(verifier.records) == 2
    assert isinstance(verifier.records[1], VerifierRecord)
    assert verifier.records[1].result == VerifierResult.ERROR
    assert "Higher than allowed" in str(verifier.records[1].value)

    # Test minimum boundary
    verifier.add_record_range("At min boundary", "0x0", min_val=0)
    assert len(verifier.records) == 3
    assert isinstance(verifier.records[2], VerifierRecord)
    assert verifier.records[2].result == VerifierResult.SUCCEEDED

    # Test just below minimum
    verifier.add_record_range("Below min", "0x9", min_val=10)
    assert len(verifier.records) == 4
    assert isinstance(verifier.records[3], VerifierRecord)
    assert verifier.records[3].result == VerifierResult.ERROR
    assert "Lower than allowed" in str(verifier.records[3].value)


def test_verifier_add_record_range_malformed_input() -> None:
    """Test various malformed input scenarios for Verifier.add_record_range method.

    This test validates that the add_record_range method properly handles and rejects
    various forms of malformed hexadecimal input strings by raising SPSDKError exceptions.
    The test covers scenarios including multiple prefixes, trailing/leading characters,
    unicode characters, and newline characters in hex strings.

    :raises SPSDKError: Expected exception for all malformed input test cases.
    """
    verifier = Verifier("Malformed Input Verifier")

    # Test multiple 0x prefixes - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Double prefix", "0x0x1000")

    # Test hex with trailing characters - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Trailing chars", "0x1000xyz")

    # Test hex with leading characters - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Leading chars", "abc0x1000")

    # Test unicode characters - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Unicode chars", "0x10🔥00")

    # Test newline in hex string - should raise SPSDKError
    with pytest.raises(SPSDKError):
        verifier.add_record_range("Newline in hex", "0x10\n00")


@pytest.mark.parametrize(
    "family,expected_standard_templates,expected_extra_templates,expected_boards",
    [
        (
            "mimx9352",
            ["emmc_boot", "flexspi_nor", "serial_downloader", "emmc", "sd", "recovery_spi"],
            ["imx_boot_flash_singleboot"],
            ["imx93-11x11-lpddr4x-evk"],
        ),
        (
            "mimx93w52",
            ["emmc_boot", "serial_downloader", "emmc", "sd", "recovery_spi"],
            ["imx_boot_flash_singleboot"],
            ["imx93w-14x12-lpddr4x-evk", "imx93w-14x12-lpddr4x-frdm"],
        ),
        (
            "mimx9596",
            ["emmc_boot", "flexspi_nor", "serial_downloader", "emmc", "sd", "recovery_spi"],
            ["imx_boot_flash_all"],
            ["imx95-15x15-lpddr4x-evk", "imx95-19x19-lpddr5-evk", "imx95-19x19-verdin"],
        ),
        (
            "mimx943",
            ["emmc_boot", "flexspi_nor", "serial_downloader", "emmc", "sd", "recovery_spi"],
            ["imx_boot_flash_all"],
            [
                "imx943-15x15-lpddr4-evk",
                "imx943-19x19-lpddr4-evk",
                "imx943-19x19-lpddr5-evk",
            ],
        ),
    ],
)
def test_nxpimage_bimg_get_all_templates(
    cli_runner: CliRunner,
    tmpdir: str,
    family: str,
    expected_standard_templates: list[str],
    expected_extra_templates: list[str],
    expected_boards: list[str],
) -> None:
    """Test bootable-image get-templates command generates all templates.

    This test verifies that the get-templates command without --template option
    generates both standard memory type templates and all extra templates with
    board-specific sub folders.

    :param cli_runner: CLI test runner for invoking commands.
    :param tmpdir: Temporary directory for output files.
    :param family: Target MCU family name.
    :param expected_standard_templates: List of expected standard template memory types.
    :param expected_extra_templates: List of expected extra template names.
    :param expected_boards: List of expected board names.
    """
    cmd = f"bootable-image get-templates -f {family} --output {tmpdir}"
    result = cli_runner.invoke(nxpimage.main, cmd.split())

    assert result.exit_code == 0, f"Command failed: {result.output}"

    # 1. Verify standard templates are generated in root directory
    for mem_type in expected_standard_templates:
        template_file = os.path.join(tmpdir, f"bootimg_{family}_{mem_type}.yaml")
        assert os.path.isfile(template_file), f"Standard template not found: {template_file}"

        # Verify the template is valid YAML
        config = load_configuration(template_file)
        assert config["family"] == family
        assert config["memory_type"] == mem_type

    # 2. Verify extra templates are generated in sub folders
    for template_name in expected_extra_templates:
        template_dir = os.path.join(tmpdir, template_name)
        assert os.path.isdir(template_dir), f"Template directory not found: {template_dir}"

        # 3. Verify board-specific sub folders exist
        for board in expected_boards:
            board_dir = os.path.join(template_dir, board)
            assert os.path.isdir(board_dir), f"Board directory not found: {board_dir}"

            # 4. Verify bootable_image.yaml exists
            bootable_image_file = os.path.join(board_dir, "bootable_image.yaml")
            assert os.path.isfile(
                bootable_image_file
            ), f"bootable_image.yaml not found in {board_dir}"

            # Verify the bootable image config is valid
            config = load_configuration(bootable_image_file)
            assert config["family"] == family

            # 5. Verify inputs directory exists
            inputs_dir = os.path.join(board_dir, "inputs")
            assert os.path.isdir(inputs_dir), f"inputs directory not found in {board_dir}"

            # 6. Verify container config files exist (at least one)
            yaml_files = [
                f
                for f in os.listdir(board_dir)
                if f.endswith(".yaml") and f != "bootable_image.yaml"
            ]
            assert len(yaml_files) > 0, f"No container config files found in {board_dir}"

            # Verify at least one container config is valid
            for yaml_file in yaml_files:
                config_file = os.path.join(board_dir, yaml_file)
                config = load_configuration(config_file)
                assert config["family"] == family
                assert "containers" in config


@pytest.mark.parametrize(
    "family,template,board",
    [
        ("mimx9352", "imx_boot_flash_singleboot", "imx93-11x11-lpddr4x-evk"),
        ("mimx93w52", "imx_boot_flash_singleboot", "imx93w-14x12-lpddr4x-evk"),
        ("mimx93w52", "imx_boot_flash_singleboot", "imx93w-14x12-lpddr4x-frdm"),
        ("mimx9596", "imx_boot_flash_all", "imx95-15x15-lpddr4x-evk"),
        ("mimx9596", "imx_boot_flash_all", "imx95-19x19-lpddr5-evk"),
        ("mimx9596", "imx_boot_flash_all", "imx95-19x19-verdin"),
        ("mimx943", "imx_boot_flash_all", "imx943-15x15-lpddr4-evk"),
        ("mimx943", "imx_boot_flash_all", "imx943-19x19-lpddr4-evk"),
        ("mimx943", "imx_boot_flash_all", "imx943-19x19-lpddr5-evk"),
    ],
)
def test_nxpimage_bimg_get_specific_template_with_board(
    cli_runner: CliRunner,
    tmpdir: str,
    family: str,
    template: str,
    board: str,
) -> None:
    """Test bootable-image get-templates with specific template and board.

    This test verifies that the get-templates command with --template and --board
    options generates the correct template structure for a specific board.

    :param cli_runner: CLI test runner for invoking commands.
    :param tmpdir: Temporary directory for output files.
    :param family: Target MCU family name.
    :param template: Template name to generate.
    :param board: Board name for board-specific filenames.
    """
    cmd = f"bootable-image get-templates -f {family} --output {tmpdir} -t {template} -b {board}"
    result = cli_runner.invoke(nxpimage.main, cmd.split())

    assert result.exit_code == 0, f"Command failed: {result.output}"

    # Verify bootable_image.yaml exists
    bootable_image_file = os.path.join(tmpdir, "bootable_image.yaml")
    assert os.path.isfile(bootable_image_file), "bootable_image.yaml not found"

    # Verify the config is valid
    config = load_configuration(bootable_image_file)
    assert config["family"] == family

    # Verify inputs directory exists
    inputs_dir = os.path.join(tmpdir, "inputs")
    assert os.path.isdir(inputs_dir), "inputs directory not found"

    # Verify container config files exist
    yaml_files = [
        f for f in os.listdir(tmpdir) if f.endswith(".yaml") and f != "bootable_image.yaml"
    ]
    assert len(yaml_files) > 0, "No container config files found"

    # Verify container configs are valid
    for yaml_file in yaml_files:
        config_file = os.path.join(tmpdir, yaml_file)
        config = load_configuration(config_file)
        assert config["family"] == family
        assert "containers" in config


@pytest.mark.parametrize(
    "family,board,expected_templates",
    [
        ("mimx9352", "imx93-11x11-lpddr4x-evk", ["imx_boot_flash_singleboot"]),
        ("mimx9596", "imx95-19x19-lpddr5-evk", ["imx_boot_flash_all"]),
        ("mimx943", "imx943-19x19-lpddr5-evk", ["imx_boot_flash_all"]),
    ],
)
def test_nxpimage_bimg_get_all_templates_specific_board(
    cli_runner: CliRunner,
    tmpdir: str,
    family: str,
    board: str,
    expected_templates: list[str],
) -> None:
    """Test bootable-image get-templates generates all templates for specific board.

    This test verifies that when --board is specified without --template,
    all extra templates are generated but only for the specified board.

    :param cli_runner: CLI test runner for invoking commands.
    :param tmpdir: Temporary directory for output files.
    :param family: Target MCU family name.
    :param board: Board name to generate templates for.
    :param expected_templates: List of expected template names.
    """
    cmd = f"bootable-image get-templates -f {family} --output {tmpdir} -b {board}"
    result = cli_runner.invoke(nxpimage.main, cmd.split())

    assert result.exit_code == 0, f"Command failed: {result.output}"

    # Verify each expected template exists with only the specified board
    for template_name in expected_templates:
        template_dir = os.path.join(tmpdir, template_name)
        assert os.path.isdir(template_dir), f"Template directory not found: {template_dir}"

        # Verify only the specified board directory exists
        board_dir = os.path.join(template_dir, board)
        assert os.path.isdir(board_dir), f"Board directory not found: {board_dir}"

        # Verify no other board directories exist
        subdirs = [
            d for d in os.listdir(template_dir) if os.path.isdir(os.path.join(template_dir, d))
        ]
        assert subdirs == [board], f"Expected only {board}, found: {subdirs}"

        # Verify bootable_image.yaml exists
        bootable_image_file = os.path.join(board_dir, "bootable_image.yaml")
        assert os.path.isfile(bootable_image_file), f"bootable_image.yaml not found in {board_dir}"


@pytest.mark.parametrize(
    "family",
    ["mimx9352", "mimx943", "mimx9596"],
)
def test_nxpimage_bimg_get_templates_directory_structure(
    cli_runner: CliRunner,
    tmpdir: str,
    family: str,
) -> None:
    """Test that get-templates creates correct directory structure.

    This test verifies the complete directory structure created by the
    get-templates command without any options.

    :param cli_runner: CLI test runner for invoking commands.
    :param tmpdir: Temporary directory for output files.
    :param family: Target MCU family name.
    """
    cmd = f"bootable-image get-templates -f {family} --output {tmpdir}"
    result = cli_runner.invoke(nxpimage.main, cmd.split())

    assert result.exit_code == 0, f"Command failed: {result.output}"

    # Verify standard templates in root
    root_files = [f for f in os.listdir(tmpdir) if os.path.isfile(os.path.join(tmpdir, f))]
    standard_templates = [f for f in root_files if f.startswith("bootimg_")]
    assert len(standard_templates) > 0, "No standard templates found in root directory"

    # Verify extra template directories
    template_dirs = [d for d in os.listdir(tmpdir) if os.path.isdir(os.path.join(tmpdir, d))]
    assert len(template_dirs) > 0, "No extra template directories found"

    # Verify each template directory has board subdirectories
    for template_dir in template_dirs:
        template_path = os.path.join(tmpdir, template_dir)
        board_dirs = [
            d for d in os.listdir(template_path) if os.path.isdir(os.path.join(template_path, d))
        ]
        assert len(board_dirs) > 0, f"No board directories found in {template_dir}"

        # Verify each board directory has required files
        for board_dir in board_dirs:
            board_path = os.path.join(template_path, board_dir)

            # Check for bootable_image.yaml
            assert os.path.isfile(
                os.path.join(board_path, "bootable_image.yaml")
            ), f"bootable_image.yaml not found in {board_path}"

            # Check for inputs directory
            assert os.path.isdir(
                os.path.join(board_path, "inputs")
            ), f"inputs directory not found in {board_path}"

            # Check for at least one container config
            yaml_files = [
                f
                for f in os.listdir(board_path)
                if f.endswith(".yaml") and f != "bootable_image.yaml"
            ]
            assert len(yaml_files) > 0, f"No container configs found in {board_path}"


@pytest.mark.parametrize(
    "family,board,expected_filenames",
    [
        (
            "mimx9596",
            "imx95-19x19-lpddr5-evk",
            [
                "lpddr5_imem_qb_v202409.bin",
                "lpddr5_dmem_qb_v202409.bin",
                "lpddr5_imem_v202409.bin",
                "lpddr5_dmem_v202409.bin",
                "oei-m33-ddr.bin",
                "m33_image-mx95evk.bin",
                "imx95-19x19-evk_m7_TCM_power_mode_switch.bin",
                "u-boot-spl.bin",
                "bl31-imx95.bin",
                "u-boot.bin",
                "tee.bin",
            ],
        ),
        (
            "mimx943",
            "imx943-19x19-lpddr5-evk",
            [
                "lpddr5_imem_qb_v202409.bin",
                "lpddr5_dmem_qb_v202409.bin",
                "lpddr5_imem_v202409.bin",
                "lpddr5_dmem_v202409.bin",
                "oei-m33-ddr.bin",
                "qb_data.bin",
                "m33_image-mx94evk.bin",
                "imx943evk_cm33_core1_TCM_power_mode_switch.bin",
                "imx943evk_cm7_core0_TCM_power_mode_switch.bin",
                "imx943evk_cm7_core1_TCM_power_mode_switch.bin",
                "u-boot-spl.bin",
                "bl31-imx94.bin",
                "u-boot.bin",
                "tee.bin",
            ],
        ),
    ],
)
def test_nxpimage_bimg_get_templates_verify_board_filenames(
    cli_runner: CliRunner,
    tmpdir: str,
    family: str,
    board: str,
    expected_filenames: list[str],
) -> None:
    """Test that board-specific filenames are correctly applied in templates.

    This test verifies that when generating templates for a specific board,
    the generated configuration files use board-specific filenames from the database.

    :param cli_runner: CLI test runner for invoking commands.
    :param tmpdir: Temporary directory for output files.
    :param family: Target MCU family name.
    :param board: Board name for filename overrides.
    :param expected_filenames: Filenames expected in generated container configurations.
    """
    template = "imx_boot_flash_all"

    cmd = f"bootable-image get-templates -f {family} --output {tmpdir} -t {template} -b {board}"
    result = cli_runner.invoke(nxpimage.main, cmd.split())

    assert result.exit_code == 0, f"Command failed: {result.output}"

    # Load the generated container configs and verify board-specific filenames
    yaml_files = [
        f for f in os.listdir(tmpdir) if f.endswith(".yaml") and f != "bootable_image.yaml"
    ]

    # Check that board-specific filenames are present in configs
    found_filenames = []
    for yaml_file in yaml_files:
        config_file = os.path.join(tmpdir, yaml_file)
        config = load_configuration(config_file)

        # Check containers for board-specific filenames
        if "containers" in config:
            for container in config["containers"]:
                if "container" in container and "images" in container["container"]:
                    for image in container["container"]["images"]:
                        for value in image.values():
                            if isinstance(value, str):
                                # Normalize path separators and check if it contains inputs directory
                                normalized_value = value.replace("\\", "/")
                                if normalized_value.startswith("inputs/"):
                                    # Extract just the filename part
                                    filename = os.path.basename(normalized_value)
                                    found_filenames.append(filename)

    # Verify at least some expected filenames are found
    assert len(found_filenames) > 0, "No board-specific filenames found in generated configs"

    # Verify that found filenames match expected ones
    for filename in found_filenames:
        assert filename in expected_filenames, f"Unexpected filename: {filename}"


def test_nxpimage_bimg_mx943_ahab_template_images() -> None:
    """Test that the mx943 AHAB template exposes A1-specific boot images."""
    template = AHABImage.get_config_template(FamilyRevision("mimx943", "a1"))

    assert "v2x_dummy:" in template
    assert "fcb_copy:" in template


@pytest.mark.parametrize("family", ["mimx94245", "mimx94145"])
def test_nxpimage_bimg_mx943_part_aliases(family: str) -> None:
    """Test i.MX94 orderable part aliases inherit the mx943 bootloader template.

    :param family: Orderable i.MX94 part alias.
    """
    assert BootableImage.get_supported_templates(FamilyRevision(family)) == ["imx_boot_flash_all"]


def test_nxpimage_bimg_mimx93w52_boards() -> None:
    """Test i.MX93W52 inherits the i.MX93 template but replaces the i.MX93 boards with its own."""
    family = FamilyRevision("mimx93w52")
    assert BootableImage.get_supported_templates(family) == ["imx_boot_flash_singleboot"]
    assert BootableImage.get_supported_boards(family) == [
        "imx93w-14x12-lpddr4x-evk",
        "imx93w-14x12-lpddr4x-frdm",
    ]


def test_nxpimage_bimg_mimx93w52_no_flexspi_nor() -> None:
    """Test i.MX93W52 rejects FlexSPI NOR boot inherited from i.MX93."""
    with pytest.raises(SPSDKValueError):
        BootableImage(FamilyRevision("mimx93w52"), MemoryType.FLEXSPI_NOR)


@pytest.mark.parametrize("board", ["imx93w-14x12-lpddr4x-evk", "imx93w-14x12-lpddr4x-frdm"])
def test_nxpimage_bimg_mimx93w52_board_alt_filenames(
    cli_runner: CliRunner, tmpdir: str, board: str
) -> None:
    """Test i.MX93W52 board templates offer the SD and ECC SPL and U-Boot file names.

    :param cli_runner: CLI test runner for invoking commands.
    :param tmpdir: Temporary directory for output files.
    :param board: Board name for board-specific filenames.
    """
    cmd = (
        f"bootable-image get-templates -f mimx93w52 --output {tmpdir}"
        f" -t imx_boot_flash_singleboot -b {board}"
    )
    cli_runner.invoke(nxpimage.main, cmd.split())

    for file_name, prefix in [
        ("spl.yaml", f"u-boot-spl.bin-{board}-"),
        ("uboot.yaml", f"u-boot-{board}.bin-"),
    ]:
        # Comments are line-wrapped, so compare without whitespace and comment markers
        content = "".join(load_text(os.path.join(tmpdir, file_name)).replace("#", "").split())
        for variant in ["sd", "ecc"]:
            assert f"{prefix}{variant}" in content


def test_nxpimage_bimg_mimx93w32_alias() -> None:
    """Test i.MX93W32 inherits the i.MX93W52 boards and memory types without FlexSPI NOR."""
    w52, w32 = FamilyRevision("mimx93w52"), FamilyRevision("mimx93w32")
    assert BootableImage.get_supported_boards(w32) == BootableImage.get_supported_boards(w52)
    mem_types = BootableImage.get_supported_memory_types(w32)
    assert mem_types == BootableImage.get_supported_memory_types(w52)
    assert MemoryType.FLEXSPI_NOR not in mem_types


def test_nxpimage_bimg_imx943_a1_dummy_entries(data_dir: str) -> None:
    """Test i.MX943 A1 DDR and V2X dummy entries and their ordering.

    :param data_dir: Base directory containing bootable-image test data.
    """
    config_dir = os.path.join(data_dir, "bootable_image", "mimx943", "serial_downloader")
    with use_working_directory(config_dir):
        ahab = AHABImage.load_from_config(Config.create_from_file("spl.yaml"))
        ahab.update_fields()

    image_array = ahab.ahab_containers[1].image_array
    assert len(image_array) == 8

    ddr_dummy = next(image for image in image_array if image.flags_image_type_name == "oei_ddr")
    oei_ddr = next(image for image in image_array if image.flags_image_type_name == "oei")
    v2x_dummy_index = next(
        index
        for index, image in enumerate(image_array)
        if image.flags_image_type_name == "v2x_dummy"
    )
    spl_index = next(
        index for index, image in enumerate(image_array) if image.flags_core_id_name == "cortex-a55"
    )
    v2x_dummy = image_array[v2x_dummy_index]

    assert ddr_dummy.image_size == 0
    assert ddr_dummy.gap_after_image == 0x10000
    assert ddr_dummy.iae_header_position == 0
    assert oei_ddr.iae_header_position == 1
    assert v2x_dummy.load_address == 0x8B000000
    assert v2x_dummy.entry_point == 0x8B000000
    assert v2x_dummy.image_size == 0
    assert v2x_dummy_index < spl_index


def test_nxpimage_bimg_imx943_a1_qb_data_uses_dummy_gap(tmpdir: str, data_dir: str) -> None:
    """Test i.MX943 QuickBoot data pre-fills the DDR dummy reserved gap.

    :param tmpdir: Temporary directory for the QuickBoot data file.
    :param data_dir: Base directory containing bootable-image test data.
    """
    config_dir = os.path.join(data_dir, "bootable_image", "mimx943", "serial_downloader")
    qb_data = bytes(range(32))
    qb_data_file = os.path.join(tmpdir, "qb_data.bin")
    write_file(qb_data, qb_data_file, mode="wb")

    with use_working_directory(config_dir):
        config = Config.create_from_file("spl.yaml")
        config["containers"][1]["container"]["images"][0]["qb_data"] = qb_data_file
        ahab = AHABImage.load_from_config(config)
        ahab.update_fields()
        exported = ahab.export()

    ddr_dummy = next(
        image
        for image in ahab.ahab_containers[1].image_array
        if image.flags_image_type_name == "oei_ddr"
    )
    gap_start = ddr_dummy.image_offset + ddr_dummy.image_size

    assert ddr_dummy.image_size == 0
    assert ddr_dummy.gap_after_image == 0x10000
    assert os.path.normpath(ddr_dummy.gap_after_image_file or "") == os.path.normpath(qb_data_file)
    assert exported[gap_start : gap_start + len(qb_data)] == qb_data
    assert exported[gap_start + len(qb_data) : gap_start + 0x10000] == bytes(0x10000 - len(qb_data))


def test_nxpimage_bimg_imx943_a1_qb_data_rejects_oversize(tmpdir: str, data_dir: str) -> None:
    """Test i.MX943 rejects QuickBoot data larger than the reserved dummy gap.

    :param tmpdir: Temporary directory for the QuickBoot data file.
    :param data_dir: Base directory containing bootable-image test data.
    """
    config_dir = os.path.join(data_dir, "bootable_image", "mimx943", "serial_downloader")
    qb_data_file = os.path.join(tmpdir, "qb_data_oversize.bin")
    write_file(bytes(0x10001), qb_data_file, mode="wb")

    with use_working_directory(config_dir):
        config = Config.create_from_file("spl.yaml")
        config["containers"][1]["container"]["images"][0]["qb_data"] = qb_data_file
        with pytest.raises(SPSDKValueError, match="reserved area"):
            AHABImage.load_from_config(config)


@pytest.mark.parametrize(
    "family,mem_type,config_file",
    [
        ("mimx9596", "serial_downloader", "bootable_image.yaml"),
        ("mimx943", "serial_downloader", "bootable_image.yaml"),
    ],
)
def test_nxpimage_bimg_imx_bootloader_export(
    cli_runner: CliRunner,
    tmpdir: str,
    data_dir: str,
    family: str,
    mem_type: str,
    config_file: str,
) -> None:
    """Test nxpimage bootable-image export for imx-bootloader (mx95 and mx943).

    Verifies that the bootable-image export command succeeds for MPU families
    that use the imx-bootloader format (primary SPL + secondary U-Boot AHAB
    containers). Mock firmware binaries replace proprietary DDR FW and ELE
    container so the test runs fully offline.

    :param cli_runner: CLI test runner for invoking nxpimage commands.
    :param tmpdir: Temporary directory path for test output files.
    :param data_dir: Base directory containing test data files.
    :param family: Target MCU family identifier.
    :param mem_type: Memory type for the bootable image.
    :param config_file: Bootable image config file name.
    """
    config_dir = os.path.join(data_dir, "bootable_image", family, mem_type)
    config_file_path = os.path.join(config_dir, config_file)
    out_file = os.path.join(tmpdir, f"bimg_{family}_{mem_type}.bin")
    with use_working_directory(config_dir):
        cmd = [
            "bootable-image",
            "export",
            "-c",
            config_file_path,
            "-o",
            out_file,
        ]
        cli_runner.invoke(nxpimage.main, cmd, expected_code=0)
    assert os.path.isfile(out_file), f"Output file not created: {out_file}"
    assert os.path.getsize(out_file) > 0, "Output file is empty"


def test_nxpimage_bimg_imx95_bootloader_export_with_binary_spl_and_uboot(
    cli_runner: CliRunner, tmpdir: str, data_dir: str
) -> None:
    """Test imx95 bootable-image export accepts binary SPL and U-Boot containers.

    The bootable-image config uses ``spl``/``uboot`` aliases, while the internal segment keys are
    ``primary_image_container_set``/``secondary_image_container_set``. This regression test covers
    the binary-input path where both aliases are used with prebuilt AHAB binaries.

    :param cli_runner: CLI test runner for invoking nxpimage commands.
    :param tmpdir: Temporary directory path for generated binaries and output image.
    :param data_dir: Base directory containing test data files.
    """
    config_dir = os.path.join(data_dir, "bootable_image", "mimx9596", "serial_downloader")
    out_file = os.path.join(tmpdir, "bimg_mimx9596_serial_downloader_bin_segments.bin")
    binary_cfg_path = os.path.join(tmpdir, "bootable_image_bin_segments.yaml")

    with use_working_directory(config_dir):
        for segment_name in ("spl", "uboot"):
            ahab_config = Config.create_from_file(os.path.join(config_dir, f"{segment_name}.yaml"))
            ahab = AHABImage.load_from_config(ahab_config)
            ahab.update_fields()
            write_file(ahab.export(), os.path.join(tmpdir, f"{segment_name}.bin"), mode="wb")

        bootable_config = load_configuration(os.path.join(config_dir, "bootable_image.yaml"))
        bootable_config["spl"] = os.path.join(tmpdir, "spl.bin")
        bootable_config["uboot"] = os.path.join(tmpdir, "uboot.bin")
        write_file(yaml.safe_dump(bootable_config), binary_cfg_path)

        cmd = [
            "bootable-image",
            "export",
            "-c",
            binary_cfg_path,
            "-o",
            out_file,
        ]
        cli_runner.invoke(nxpimage.main, cmd, expected_code=0)

    assert os.path.isfile(out_file), f"Output file not created: {out_file}"
    assert os.path.getsize(out_file) > 0, "Output file is empty"


def test_nxpimage_bimg_imx95_spl_gap_after_image_file_prefills_gap(
    tmpdir: str, data_dir: str
) -> None:
    """Test AHAB SPL export can prefill gap_after_image from a file."""
    config_dir = os.path.join(data_dir, "bootable_image", "mimx9596", "serial_downloader")
    gap_payload = bytes(range(32))
    gap_file = os.path.join(tmpdir, "gap-payload.bin")
    write_file(gap_payload, gap_file, mode="wb")

    with use_working_directory(config_dir):
        ahab_config = Config.create_from_file(os.path.join(config_dir, "spl.yaml"))
        images = ahab_config["containers"][1]["container"]["images"]
        images[0].pop("lpddr_imem_qb", None)
        images[0].pop("lpddr_dmem_qb", None)
        images[0]["gap_after_image"] = 0x80
        images[0]["gap_after_image_file"] = gap_file

        ahab = AHABImage.load_from_config(ahab_config)
        ahab.update_fields()
        exported = ahab.export()

    spl_container = ahab.ahab_containers[1]
    assert len(spl_container.image_array) == 5

    oei_ddr = spl_container.image_array[0]
    system_manager = spl_container.image_array[1]
    gap_start = oei_ddr.image_offset + oei_ddr.image_size

    assert exported[gap_start : gap_start + len(gap_payload)] == gap_payload
    assert exported[gap_start + len(gap_payload) : gap_start + 0x80] == b"\x00" * (0x80 - 32)
    assert system_manager.image_offset >= gap_start + 0x80


def test_nxpimage_bimg_imx95_spl_gap_after_image_file_rejects_oversize(
    tmpdir: str, data_dir: str
) -> None:
    """Test AHAB SPL export rejects a gap payload larger than gap_after_image."""
    config_dir = os.path.join(data_dir, "bootable_image", "mimx9596", "serial_downloader")
    gap_file = os.path.join(tmpdir, "gap-payload-oversize.bin")
    write_file(bytes(range(32)), gap_file, mode="wb")

    with use_working_directory(config_dir):
        ahab_config = Config.create_from_file(os.path.join(config_dir, "spl.yaml"))
        images = ahab_config["containers"][1]["container"]["images"]
        images[0].pop("lpddr_imem_qb", None)
        images[0].pop("lpddr_dmem_qb", None)
        images[0]["gap_after_image"] = 0x10
        images[0]["gap_after_image_file"] = gap_file

        with pytest.raises(SPSDKValueError, match="gap_after_image"):
            AHABImage.load_from_config(ahab_config)


@pytest.mark.parametrize(
    "family,mem_type,config_file",
    [
        ("mimx9596", "serial_downloader", "bootable_image.yaml"),
        ("mimx943", "serial_downloader", "bootable_image.yaml"),
    ],
)
def test_nxpimage_bimg_imx_bootloader_export_parse_roundtrip(
    cli_runner: CliRunner,
    tmpdir: str,
    data_dir: str,
    family: str,
    mem_type: str,
    config_file: str,
) -> None:
    """Test export + parse round-trip for imx-bootloader bootable images.

    Exports a bootable image from YAML config for mx95/mx943 and then
    parses the resulting binary, verifying that the parse succeeds and
    produces a valid bootable image configuration. This confirms both
    the export and the structural integrity of the generated image.

    :param cli_runner: CLI test runner for invoking nxpimage commands.
    :param tmpdir: Temporary directory path for test output files.
    :param data_dir: Base directory containing test data files.
    :param family: Target MCU family identifier.
    :param mem_type: Memory type for the bootable image.
    :param config_file: Bootable image config file name.
    """
    config_dir = os.path.join(data_dir, "bootable_image", family, mem_type)
    config_file_path = os.path.join(config_dir, config_file)
    out_file = os.path.join(tmpdir, f"bimg_{family}_{mem_type}.bin")
    parse_out_dir = os.path.join(tmpdir, "parsed")
    os.makedirs(parse_out_dir)

    # Export
    with use_working_directory(config_dir):
        export_cmd = [
            "bootable-image",
            "export",
            "-c",
            config_file_path,
            "-o",
            out_file,
        ]
        cli_runner.invoke(nxpimage.main, export_cmd, expected_code=0)
    assert os.path.isfile(out_file)

    # Parse back
    parse_cmd = [
        "bootable-image",
        "parse",
        "-f",
        family,
        "-m",
        mem_type,
        "-b",
        out_file,
        "-o",
        parse_out_dir,
    ]
    cli_runner.invoke(nxpimage.main, parse_cmd, expected_code=0)

    parsed_config = os.path.join(parse_out_dir, f"bootable_image_{family}_{mem_type}.yaml")
    assert os.path.isfile(parsed_config), f"Parsed config not found: {parsed_config}"
    config = load_configuration(parsed_config)
    assert config.get("family") == family
    assert config.get("memory_type") == mem_type


@pytest.mark.parametrize(
    "family,template,board",
    [
        ("mimx9352", "imx_boot_flash_singleboot", "imx93-11x11-lpddr4x-evk"),
        ("mimx9596", "imx_boot_flash_all", "imx95-15x15-lpddr4x-evk"),
    ],
)
def test_nxpimage_bimg_get_templates_sign(
    cli_runner: CliRunner,
    tmpdir: str,
    family: str,
    template: str,
    board: str,
) -> None:
    """Test bootable-image get-templates --sign generates signing-ready AHAB configs.

    Verifies that the --sign option:
    1. Adds signing fields (srk_set=oem, signer, srk_table/srk_array) to AHAB YAML configs.
    2. Creates a keys/ subdirectory containing a README.md.
    3. Key paths inside the YAML point into the keys/ subdirectory.

    :param cli_runner: CLI test runner for invoking commands.
    :param tmpdir: Temporary directory for output files.
    :param family: Target MCU family name.
    :param template: Template name to generate.
    :param board: Board name for board-specific filenames.
    """
    cmd = (
        f"bootable-image get-templates -f {family} --output {tmpdir}"
        f" -t {template} -b {board} --sign"
    )
    result = cli_runner.invoke(nxpimage.main, cmd.split())
    assert result.exit_code == 0, f"Command failed: {result.output}"

    # keys/ directory must be created
    keys_dir = os.path.join(tmpdir, "keys")
    assert os.path.isdir(keys_dir), "keys/ directory not created"
    assert os.path.isfile(os.path.join(keys_dir, "README.md")), "keys/README.md not created"

    # Verify signing fields in each AHAB config YAML
    yaml_files = [
        f for f in os.listdir(tmpdir) if f.endswith(".yaml") and f != "bootable_image.yaml"
    ]
    assert len(yaml_files) > 0, "No AHAB container YAML files generated"

    for yaml_file in yaml_files:
        config = load_configuration(os.path.join(tmpdir, yaml_file))
        for container_entry in config.get("containers", []):
            if "container" not in container_entry:
                continue
            container = container_entry["container"]
            # srk_set must be oem (not none)
            assert (
                container.get("srk_set") == "oem"
            ), f"Expected srk_set=oem in {yaml_file}, got {container.get('srk_set')}"
            # signer field present and points to keys/
            signer = container.get("signer", "")
            assert (
                "keys/signing_key.pem" in signer
            ), f"Expected signer with keys/signing_key.pem in {yaml_file}, got {signer}"
            # srk_table with srk_array pointing into keys/
            srk_table = container.get("srk_table", {})
            srk_array = srk_table.get("srk_array", [])
            assert len(srk_array) == 4, f"Expected 4 SRK keys in {yaml_file}"
            for i, srk_path in enumerate(srk_array):
                assert (
                    f"keys/srk_{i}.pem" in srk_path
                ), f"Expected keys/srk_{i}.pem in srk_array[{i}] of {yaml_file}, got {srk_path}"


@pytest.mark.parametrize(
    "family,template,board",
    [
        ("mimx9352", "imx_boot_flash_singleboot", "imx93-11x11-lpddr4x-evk"),
    ],
)
def test_nxpimage_bimg_get_templates_unsigned_no_keys_dir(
    cli_runner: CliRunner,
    tmpdir: str,
    family: str,
    template: str,
    board: str,
) -> None:
    """Test that get-templates without --sign does NOT create keys/ and uses srk_set=none.

    :param cli_runner: CLI test runner for invoking commands.
    :param tmpdir: Temporary directory for output files.
    :param family: Target MCU family name.
    :param template: Template name to generate.
    :param board: Board name for board-specific filenames.
    """
    cmd = f"bootable-image get-templates -f {family} --output {tmpdir}" f" -t {template} -b {board}"
    result = cli_runner.invoke(nxpimage.main, cmd.split())
    assert result.exit_code == 0, f"Command failed: {result.output}"

    # keys/ directory must NOT be created
    keys_dir = os.path.join(tmpdir, "keys")
    assert not os.path.exists(keys_dir), "keys/ directory should not exist for unsigned templates"

    # srk_set must be none in each AHAB config
    yaml_files = [
        f for f in os.listdir(tmpdir) if f.endswith(".yaml") and f != "bootable_image.yaml"
    ]
    assert len(yaml_files) > 0, "No AHAB container YAML files generated"

    for yaml_file in yaml_files:
        config = load_configuration(os.path.join(tmpdir, yaml_file))
        for container_entry in config.get("containers", []):
            if "container" not in container_entry:
                continue
            container = container_entry["container"]
            assert (
                container.get("srk_set") == "none"
            ), f"Expected srk_set=none in {yaml_file}, got {container.get('srk_set')}"


@pytest.mark.parametrize(
    "bimg_family,bimg_revision,sub_family,sub_revision,expect_error",
    [
        # Matching family and matching (real) revision — no error
        ("mimx9352", "a1", "mx93", "a1", False),
        # Matching family via alias, latest vs explicit real revision — no error
        ("mimx9352", "latest", "mx93", "a1", False),
        # Matching family name, mismatching revision — error expected
        ("mimx9352", "a1", "mx93", "a0", True),
        # Completely different family — error expected
        ("mx8ulp", "latest", "mimx9352", "latest", True),
    ],
)
def test_nxpimage_bimg_cross_validate_family(
    bimg_family: str,
    bimg_revision: str,
    sub_family: str,
    sub_revision: str,
    expect_error: bool,
) -> None:
    """Test cross-validation of family/revision between bootable-image and AHAB sub-config.

    Verifies that an error is raised when the family/revision in the AHAB sub-config does
    not match the family in the bootable-image configuration, and that no error is raised
    when they match.

    :param bimg_family: Family name used in the bootable-image config.
    :param bimg_revision: Revision used in the bootable-image config.
    :param sub_family: Family name used in the AHAB sub-config.
    :param sub_revision: Revision used in the AHAB sub-config.
    :param expect_error: Whether an SPSDKValueError is expected.
    """
    from spsdk.exceptions import SPSDKValueError
    from spsdk.image.bootable_image.segments import SegmentPrimaryAhab

    segment = SegmentPrimaryAhab(
        offset=0,
        family=FamilyRevision(bimg_family, bimg_revision),
        mem_type=MemoryType.SERIAL_DOWNLOADER,
    )

    bimg_config = Config({"family": bimg_family, "revision": bimg_revision})
    sub_config = Config({"family": sub_family, "revision": sub_revision})

    if expect_error:
        with pytest.raises(SPSDKValueError, match="mismatch"):
            segment._cross_validate_family(bimg_config, sub_config, "primary_image_container_set")
    else:
        # Should not raise
        segment._cross_validate_family(bimg_config, sub_config, "primary_image_container_set")


ELF_MAGIC = b"\x7fELF"


def test_nxpimage_bimg_export_elf_patch_with_elf_input(
    cli_runner: CliRunner, tmpdir: Any, data_dir: str
) -> None:
    """Test Bootable Image ELF_PATCH with an actual ELF via the 'application' key.

    Adds ``application: keil.elf`` to the xip_plain config so that
    ``_find_bimg_source_elf`` resolves the source ELF via the top-level
    ``application`` key (highest-priority strategy).  With a valid ELF source
    the exporter must take the real ELF_PATCH code path and the output must be
    at least as large as keil.elf itself.

    :param cli_runner: CLI test runner.
    :param tmpdir: Temporary directory for output.
    :param data_dir: Base test data directory.
    """
    keil_elf = os.path.join(data_dir, "utils", "binary", "convert", "keil.elf")
    src_dir = os.path.join(data_dir, "bootable_image", "mimxrt595s", "flexspi_nor", "xip_plain")
    work_dir = os.path.join(str(tmpdir), "bimg_elf_patch_elf_input")
    shutil.copytree(src_dir, work_dir)

    config_path = os.path.join(work_dir, "config.yaml")
    with open(config_path, "a", encoding="utf-8") as f:
        f.write(f"\napplication: {keil_elf.replace(chr(92), '/')}\n")
        f.write("\noutput_format: elf_patch\n")

    out_file = os.path.join(str(tmpdir), "bimg_elf_patch.elf")
    with use_working_directory(work_dir):
        cli_runner.invoke(
            nxpimage.main,
            ["bootable-image", "export", "-c", config_path, "-o", out_file],
        )

    assert os.path.isfile(out_file)
    with open(out_file, "rb") as f:
        assert f.read(4) == ELF_MAGIC
    # Real patch preserves the source ELF and appends container data → output ≥ source size
    assert os.path.getsize(out_file) >= os.path.getsize(keil_elf)


@pytest.mark.parametrize("family", ["mimxrt2660", "mimxrt2661", "mimxrt2662", "mimxrt2663"])
def test_mimxrt266x_xspi_nand_layout(family: str) -> None:
    """Test that RT266x families expose the XSPI NAND bootable image layout.

    The xspi_nand memory type was only wired into the memcfg feature during the
    RT2660 integration, so bootable image support for it was unreachable.

    :param family: Target MCU family name from the RT266x group.
    """
    family_rev = FamilyRevision(family)
    assert MemoryType.XSPI_NAND in BootableImage.get_supported_memory_types(family_rev)

    bimg = BootableImage(family=family_rev, mem_type=MemoryType.XSPI_NAND)
    offsets = {seg.NAME: seg.full_image_offset for seg in bimg._segments}
    assert offsets == {
        BootableImageSegment.XMCD: 0x0,
        BootableImageSegment.AHAB_CONTAINER: 0x400,
    }


def _mimxrt798s_image_with_oversized_ivt_length(data_dir: str) -> bytes:
    """Build a MIMXRT798S XSPI NOR image whose IVT declares more data than available.

    The returned image is a valid bootable image (FCB at 0x0, MBI at 0x4000) where the
    IVT total length field declares the whole flash area reserved by the linker. Such
    images are produced whenever the trailing padding is not materialized, for example
    when the input is an ELF/AXF file.

    :param data_dir: Base test data directory.
    :return: Bootable image binary with an over-declared IVT total length.
    """
    merged = bytearray(
        load_binary(
            os.path.join(data_dir, "bootable_image", "mimxrt798s", "xspi_nor", "merged_image.bin")
        )
    )
    # IVT total length field of the MBI segment placed at offset 0x4000
    merged[0x4020:0x4024] = (0x180000).to_bytes(4, "little")
    return bytes(merged)


def test_nxpimage_bimg_parse_keeps_boot_header_with_oversized_ivt_length(data_dir: str) -> None:
    """Test that FCB is reported even when the MBI IVT declares more data than available.

    The declared IVT total length is only the area reserved by the linker, so it may be
    larger than the data really present in the image. Such a discrepancy must not make
    the parser fall back to an interpretation that starts at the MBI offset, because that
    would silently hide the FCB segment inside the MBI segment.

    :param data_dir: Base test data directory.
    """
    bimg = BootableImage.parse(
        _mimxrt798s_image_with_oversized_ivt_length(data_dir),
        family=FamilyRevision("mimxrt798s"),
    )
    assert bimg.mem_type == MemoryType.XSPI_NOR
    assert [seg.NAME.label for seg in bimg.segments] == ["fcb", "mbi"]
    assert bimg.get_segment(BootableImageSegment.FCB).full_image_offset == 0x0
    assert bimg.get_segment(BootableImageSegment.MBI).full_image_offset == 0x4000


def test_nxpimage_bimg_oversized_ivt_length_is_only_warning(data_dir: str) -> None:
    """Test that an over-declared IVT total length is reported as a warning, not an error.

    The missing bytes are the trailing padding, not image content, so the image is still
    usable and the verifier must not reject it.

    :param data_dir: Base test data directory.
    """
    bimg = BootableImage.parse(
        _mimxrt798s_image_with_oversized_ivt_length(data_dir),
        family=FamilyRevision("mimxrt798s"),
    )
    verifier = bimg.verify()
    assert not verifier.has_errors
    assert verifier.has_warnings
    assert "is greater than the available data length" in verifier.draw(colorize=False)


@pytest.mark.parametrize(
    "mbi_class,is_error",
    [
        ("plain_xip", False),
        ("crc_xip", False),
        ("signed_xip", False),
        ("plain_ram", True),
        ("crc_ram", True),
        ("signed_ram", True),
    ],
)
def test_mbi_oversized_ivt_length_severity_depends_on_image_target(
    mbi_class: str, is_error: bool
) -> None:
    """Test that a missing trailing padding is an error only for load-to-RAM images.

    For XIP images the declared length is just the area reserved by the linker and the
    device never executes the missing padding, so a warning is enough. For load-to-RAM
    images the length drives how many bytes the boot ROM copies into RAM, so missing data
    means the ROM reads past the end of the image and that must be reported as an error.

    :param mbi_class: Name of the MBI class to instantiate.
    :param is_error: True when the discrepancy has to be reported as an error.
    """
    mbi_cls = MasterBootImage.create_mbi_class(mbi_class, FamilyRevision("mimxrt798s"))
    mbi = mbi_cls(family=FamilyRevision("mimxrt798s"))
    # total_len is a computed property, override it to emulate the stripped padding
    mbi_cls.total_len = property(lambda _self: 0x6A7C)  # type: ignore[assignment]

    verifier = Verifier("test")
    mbi._verify_parsed_ivt_total_length(  # type: ignore[attr-defined]
        verifier, parsed_image_type=0x4, parsed_total_length=0x180000
    )

    assert verifier.has_errors == is_error
    assert verifier.has_warnings != is_error
    assert "is greater than the available data length" in verifier.draw(colorize=False)


def test_nxpimage_bimg_parse_skips_init_offset_hiding_identified_segment(data_dir: str) -> None:
    """Test that init offsets placed behind an identified segment are not used.

    The FCB segment is recognized by its magic tag, so it cannot match by chance. Once it
    is identified at its layout offset, no interpretation starting behind it may be used.

    :param data_dir: Base test data directory.
    """
    family = FamilyRevision("mimxrt798s")
    data = _mimxrt798s_image_with_oversized_ivt_length(data_dir)

    # The FCB is unambiguously identified at the very beginning of the image
    assert BootableImage._get_identified_offsets(data, family, MemoryType.XSPI_NOR) == [0x0]

    # Therefore the MBI based interpretation (init offset 0x4000) must be dropped
    instances = BootableImage._parse_incomplete_images(
        data, family, [MemoryType.XSPI_NOR], no_errors=False, dek_map=None, parse_errors=None
    )
    for instance in instances:
        assert instance.init_offset == 0x0


def test_nxpimage_bimg_identified_offsets_ignores_data_without_fcb(data_dir: str) -> None:
    """Test that no offsets are identified when the FCB magic tag is not present.

    Only a successfully parsed segment with a unique identifier may restrict the init
    offsets, so an image without a valid FCB must keep all fallback options available.

    :param data_dir: Base test data directory.
    """
    family = FamilyRevision("mimxrt798s")
    data = bytearray(_mimxrt798s_image_with_oversized_ivt_length(data_dir))
    # Break the FCB magic tag
    data[0:4] = b"\x00\x00\x00\x00"

    assert BootableImage._get_identified_offsets(bytes(data), family, MemoryType.XSPI_NOR) == []


@pytest.mark.parametrize("family", ["mimx9596", "mimx943"])
def test_nxpimage_bimg_parse_absent_secondary_ahab(
    cli_runner: CliRunner, tmpdir: str, data_dir: str, family: str
) -> None:
    """Test parse -> config -> export round trip of image without secondary AHAB container.

    The FlexSPI NOR bootable image contains only FCB and the primary image container set.
    Parsing must succeed and keep the empty value for the absent optional secondary segment,
    and the generated configuration must be valid to export the same image again.

    :param cli_runner: Click CLI test runner for invoking commands.
    :param tmpdir: Temporary directory path for output files.
    :param data_dir: Test data directory containing configuration files.
    :param family: Target MPU family name.
    """
    work_dir = os.path.join(tmpdir, "work")
    shutil.copytree(os.path.join(data_dir, "bootable_image", family, "serial_downloader"), work_dir)
    with use_working_directory(work_dir):
        cli_runner.invoke(
            nxpimage.main, ["bootable-image", "fcb", "get-templates", "-f", family, "-o", "fcb"]
        )
        bimg_config = Config(
            {
                "family": family,
                "memory_type": "flexspi_nor",
                "fcb": f"fcb/fcb_{family}_flexspi_nor.yaml",
                "primary_image_container_set": "spl.yaml",
                "output": "input.bin",
            }
        )
        write_file(yaml.safe_dump(dict(bimg_config)), "bimg.yaml")
        cli_runner.invoke(nxpimage.main, ["bootable-image", "export", "-c", "bimg.yaml"])
        input_binary = load_binary("input.bin")

        cli_runner.invoke(
            nxpimage.main,
            ["bootable-image", "parse", "-f", family, "-m", "flexspi_nor", "-b", "input.bin"]
            + ["-o", "parsed"],
        )
        parsed_config_path = os.path.join("parsed", f"bootable_image_{family}_flexspi_nor.yaml")
        parsed_config = load_configuration(parsed_config_path)
        assert parsed_config["secondary_image_container_set"] == ""
        assert parsed_config["keyblob"] == ""

        cli_runner.invoke(
            nxpimage.main,
            ["bootable-image", "export", "-c", parsed_config_path]
            + ["-oc", "primary_image_container_set=segment_spl.bin"]
            + ["-oc", f"output={os.path.join(work_dir, 'output.bin')}"],
        )
        assert load_binary("output.bin") == input_binary
