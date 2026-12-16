#!/usr/bin/env python
#
# Copyright 2022-2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""Test suite for AHAB functionality in nxpimage application.

This module contains comprehensive tests for the Application Hold-off Authentication Block (AHAB)
functionality within the nxpimage application. It validates AHAB container operations,
cryptographic features, and CLI interface behavior across different NXP MCU families.
The tests cover container export and parsing, image signing and encryption with various algorithms
including SM2, certificate management, signed message handling, keyblob operations, template
generation, and re-signing workflows for AHAB-related operations in the SPSDK ecosystem.
"""

import filecmp
import logging
import os
import shutil
import tempfile
from typing import Optional

import pytest
import yaml

from spsdk.apps import nxpimage
from spsdk.crypto.dilithium import IS_DILITHIUM_SUPPORTED
from spsdk.crypto.hash import EnumHashAlgorithm
from spsdk.crypto.keys import (
    IS_LMS_SUPPORTED,
    IS_OSCCA_SUPPORTED,
    PrivateKeyMLDSA,
    PublicKeyMLDSA,
    SPSDKEncoding,
)
from spsdk.image.ahab.ahab_blob import AhabBlob, AhabBlobOffline
from spsdk.image.ahab.ahab_certificate import AhabCertificate
from spsdk.image.ahab.ahab_container import AHABContainerV1forV2, AHABContainerV2
from spsdk.image.ahab.ahab_data import AHABSignHashAlgorithm, FlagsSrkSet
from spsdk.image.ahab.ahab_image import AHABImage
from spsdk.image.ahab.ahab_srk import SRKRecordV2, SRKTableArray
from spsdk.image.ahab.signed_msg import MessageCommands, SignedMessage
from spsdk.image.ahab.utils import ahab_sign_image
from spsdk.image.bootable_image.bimg import BootableImage
from spsdk.image.bootable_image.segments import SegmentAhab
from spsdk.image.mem_type import MemoryType
from spsdk.utils.config import Config
from spsdk.utils.family import FamilyRevision
from spsdk.utils.misc import (
    load_binary,
    load_hex_string,
    load_text,
    reverse_bytes_in_longs,
    use_working_directory,
    value_to_bytes,
    value_to_int,
    write_file,
)
from tests.cli_runner import CliRunner
from tests.misc import compare_bin_files
from tests.nxpimage.test_nxpimage_cert_block import process_config_file

if IS_LMS_SUPPORTED:
    from spsdk.crypto.keys import PrivateKeyLMS
    from spsdk.crypto.lms import LMSParams


def _write_mldsa_raw_ahab_config(tmpdir: str, data_dir: str, variant: str) -> str:
    """Create an AHAB config using raw ML-DSA private and public keys."""
    key_dir = os.path.abspath(os.path.join(data_dir, "..", "..", "_data", "keys", "mldsa65"))
    rsa_dir = os.path.abspath(os.path.join(data_dir, "..", "..", "_data", "keys", "rsa4096"))
    config_path = os.path.join(
        data_dir, "ahab", "container_sign_config_mx95b0_rsa4096_mldsa65_legacy.yaml"
    )
    config_data = Config.create_from_file(config_path)

    private_suffix = "_native.pem" if variant == "native" else ".pem"
    public_suffix = "_native.pub" if variant == "native" else ".pub"

    private_key = PrivateKeyMLDSA.load(os.path.join(key_dir, f"srk0_mldsa65{private_suffix}"))
    raw_private_path = os.path.join(tmpdir, f"srk0_mldsa65_{variant}.bin")
    write_file(private_key.export(encoding=SPSDKEncoding.NXP), raw_private_path, mode="wb")

    raw_public_paths = []
    for i in range(4):
        public_key = PublicKeyMLDSA.load(os.path.join(key_dir, f"srk{i}_mldsa65{public_suffix}"))
        raw_public_path = os.path.join(tmpdir, f"srk{i}_mldsa65_{variant}.pub.bin")
        write_file(public_key.export(encoding=SPSDKEncoding.NXP), raw_public_path, mode="wb")
        raw_public_paths.append(raw_public_path)

    config_data["signer"] = os.path.join(rsa_dir, "srk0_rsa4096.pem")
    config_data["signer_#2"] = raw_private_path
    config_data["srk_table/srk_array"] = [
        os.path.join(rsa_dir, f"srk{i}_rsa4096.pub") for i in range(4)
    ]
    config_data["srk_table/srk_table_#2/srk_array"] = raw_public_paths

    output_config_path = os.path.join(tmpdir, f"container_sign_config_mx95_{variant}_raw.yaml")
    write_file(yaml.safe_dump(dict(config_data), sort_keys=False), output_config_path)
    return output_config_path


@pytest.mark.parametrize(
    "config_file",
    [
        ("config_ctcm.yaml"),
        ("config_ctcm_gdet.yaml"),
    ],
)
def test_nxpimage_ahab_export(
    cli_runner: CliRunner, tmpdir: str, data_dir: str, config_file: str
) -> None:
    """Test AHAB container export functionality of the nxpimage tool.

    Tests the 'ahab export' command by processing a configuration file and comparing
    the generated binary with a reference binary to verify correct operation.

    :param cli_runner: CLI runner instance for invoking nxpimage commands.
    :param tmpdir: Temporary directory path for test output.
    :param data_dir: Directory containing test data files.
    :param config_file: Name of the AHAB configuration file to test.
    """
    with use_working_directory(data_dir):
        config_file = f"{data_dir}/ahab/{config_file}"
        ref_binary, new_binary, new_config = process_config_file(config_file, tmpdir, "output")
        cmd = f"ahab export -c {new_config}"
        cli_runner.invoke(nxpimage.main, cmd.split())
        assert os.path.isfile(new_binary)
        assert filecmp.cmp(os.path.join(data_dir, "ahab", ref_binary), new_binary, shallow=False)


def test_nxpimage_ahab_export_override_config_types(
    cli_runner: CliRunner, tmpdir: str, data_dir: str
) -> None:
    """Test that override configuration values are converted to the schema defined types.

    The boolean value from the command line must be accepted for a boolean schema item and
    the result must be the same as with the value defined in the configuration file.

    :param cli_runner: CLI runner instance for invoking nxpimage commands.
    :param tmpdir: Temporary directory path for test output.
    :param data_dir: Directory containing test data files.
    """
    with use_working_directory(data_dir):
        config_file = f"{data_dir}/ahab/config_ctcm.yaml"
        ref_binary, new_binary, new_config = process_config_file(config_file, tmpdir, "output")
        image_key = "containers/0/container/images/0"
        cmd = [
            "ahab",
            "export",
            "-c",
            new_config,
            "-oc",
            f"{image_key}/is_encrypted=false",
            "-oc",
            "containers/0/container/sw_version=0x0",
            "-oc",
            f"{image_key}/load_address=0x1FFE0000",
        ]
        cli_runner.invoke(nxpimage.main, cmd)
        assert filecmp.cmp(os.path.join(data_dir, "ahab", ref_binary), new_binary, shallow=False)

        cmd[5] = f"{image_key}/is_encrypted=maybe"
        result = cli_runner.invoke(nxpimage.main, cmd, expected_code=1)
        assert "is_encrypted must be boolean" in str(result.exception)


@pytest.mark.parametrize(
    "config_file,tool_override",
    [
        # Standard configurations with default tool selection
        ("ctcm_cm33_signed_img.yaml", None),
        ("ctcm_cm33_signed.yaml", None),
        ("ctcm_cm33_signed_nx.yaml", None),
        ("ctcm_cm33_signed_sb.yaml", None),
        ("ctcm_cm33_signed_sb_mx93.yaml", None),
        ("ctcm_cm33_signed_nand.yaml", None),
        ("ctcm_cm33_signed_fastboot.yaml", None),
        ("ctcm_cm33_encrypted_img.yaml", None),
        ("ctcm_cm33_signed_rsa4096.yaml", "nxpele"),
        pytest.param(
            "ahab_mx95_pqc.yaml",
            None,
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
        pytest.param(
            "ahab_mx943_pqc.yaml",
            None,
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
        pytest.param(
            "ahab_mx95_pqc_cert.yaml",
            None,
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
    ],
)
def test_nxpimage_ahab_export_signed_encrypted(
    cli_runner: CliRunner,
    tmpdir: str,
    data_dir: str,
    config_file: str,
    tool_override: str | None,
) -> None:
    """Test AHAB export functionality for signed and encrypted configurations.

    Executes the nxpimage CLI with 'ahab export' command to test generation of signed and
    encrypted image binaries. Verifies the output binary matches expected size and checks
    for proper generation of fuse files based on processor family and configuration.
    For PQC configurations, validates both SRK0 and SRK1 hash files are generated.
    For non-PQC configurations, ensures only SRK0 hash files exist.

    :param cli_runner: CLI runner instance for testing nxpimage commands
    :param tmpdir: Temporary directory for test output files
    :param data_dir: Directory containing test data and configuration files
    :param config_file: Name of the AHAB configuration YAML file to test
    :param tool_override: Optional override for the fuse programming tool selection
    """
    with use_working_directory(data_dir):
        config_file_path = f"{data_dir}/ahab/{config_file}"
        ref_binary, new_binary, new_config = process_config_file(config_file_path, tmpdir, "output")

        cmd = f"ahab export -c {new_config}"
        cli_runner.invoke(nxpimage.main, cmd.split())

        assert os.path.isfile(new_binary)
        assert os.path.getsize(ref_binary) == os.path.getsize(new_binary)

        # Check if fuse files were generated in post export step
        output_dir = os.path.dirname(new_binary)

        # Skip checking for encrypted
        if "encrypted" in config_file:
            return

        # Helper function to find files with either oem0 or oem1
        def find_oem_file(base_pattern: str) -> str | None:
            """Find OEM-specific file based on base pattern.

            Searches for OEM-specific files by replacing the {oem} placeholder in the base pattern
            with available OEM options (oem0, oem1) and checking if the resulting file exists.

            :param base_pattern: File path pattern containing {oem} placeholder to be replaced.
            :return: Absolute path to the first existing OEM file found, or None if no file exists.
            """
            oem_options = ["oem0", "oem1"]
            for oem in oem_options:
                file_path = os.path.join(output_dir, base_pattern.replace("{oem}", oem))
                if os.path.isfile(file_path):
                    return file_path
            return None

        # Determine if this MCU uses nxpele or blhost
        config_filename = os.path.basename(config_file)

        # Allow explicit tool override for testing
        if tool_override:
            tool_suffix = tool_override
        else:
            uses_nxpele = "mx9" in config_filename  # i.MX 9x series use nxpele
            tool_suffix = "nxpele" if uses_nxpele else "blhost"

        # Check for base SRK hash file (should exist for all configurations)
        srk0_hash_txt = find_oem_file("ahab_{oem}_srk0_hash.txt")
        assert srk0_hash_txt, "SRK0 hash file not found"

        # Extract OEM identifier from the found file path
        oem_id = os.path.basename(srk0_hash_txt).split("_")[1]

        # Check for the appropriate fuse script file based on tool selection
        srk0_hash_script = os.path.join(output_dir, f"ahab_{oem_id}_srk0_hash_{tool_suffix}.bcf")
        assert os.path.isfile(
            srk0_hash_script
        ), f"SRK0 hash script file not found: {srk0_hash_script}"

        # For PQC configurations, check for second SRK hash files
        is_pqc = "pqc" in config_filename
        if is_pqc:
            srk1_hash_txt = os.path.join(output_dir, f"ahab_{oem_id}_srk1_hash.txt")
            assert os.path.isfile(srk1_hash_txt), "SRK1 hash file not found for PQC configuration"

            srk1_hash_script = os.path.join(
                output_dir, f"ahab_{oem_id}_srk1_hash_{tool_suffix}.bcf"
            )
            assert os.path.isfile(
                srk1_hash_script
            ), f"SRK1 hash script file not found for PQC configuration: {srk1_hash_script}"
        else:
            # For non-PQC configurations, check that second SRK hash doesn't exist
            # Try with both oem0 and oem1 to ensure neither exists
            srk1_hash_txt_exists = False
            for oem in ["oem0", "oem1"]:
                if os.path.isfile(os.path.join(output_dir, f"ahab_{oem}_srk1_hash.txt")):
                    srk1_hash_txt_exists = True
                    break

            assert not srk1_hash_txt_exists, "SRK1 hash file found for non-PQC configuration"


@pytest.mark.parametrize(
    "config_file",
    [
        ("ahab_certificate256.yaml"),
        ("ahab_certificate384.yaml"),
        ("ahab_certificate521.yaml"),
        pytest.param(
            ("ahab_certificate256_pqc.yaml"),
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
        pytest.param(
            ("ahab_certificate384_pqc.yaml"),
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
        pytest.param(
            ("ahab_certificate521_pqc.yaml"),
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
    ],
)
def test_nxpimage_ahab_cert_export(
    cli_runner: CliRunner, tmpdir: str, data_dir: str, config_file: str
) -> None:
    """Test AHAB certificate export functionality.

    Verifies that the 'ahab certificate export' command correctly generates certificate
    binary files from YAML configuration files. Tests include various certificate types:
    - Standard ECC certificates with different key sizes (256, 384, 521 bits)
    - Post-quantum cryptography (PQC) certificates with Dilithium when supported
    - Combined classical/PQC hybrid certificates
    The test ensures that output binaries are created with the expected file size
    matching reference binaries, validating the certificate generation process.

    :param cli_runner: CLI runner instance for executing nxpimage commands.
    :param tmpdir: Temporary directory for storing generated certificate files.
    :param data_dir: Directory containing test data and reference certificates.
    :param config_file: Name of the certificate configuration YAML file.
    """
    with use_working_directory(data_dir):
        ref_binary = os.path.join(data_dir, "ahab", os.path.splitext(config_file)[0] + ".bin")
        new_binary = os.path.join(tmpdir, os.path.splitext(config_file)[0] + ".bin")
        cmd = f"ahab certificate export -c ahab/{config_file} -o {new_binary}"
        cli_runner.invoke(nxpimage.main, cmd.split())
        assert os.path.isfile(new_binary)
        assert os.path.getsize(ref_binary) == os.path.getsize(new_binary)


@pytest.mark.parametrize(
    "config_file",
    [
        ("ahab_certificate256.bin"),
        ("ahab_certificate384.bin"),
        ("ahab_certificate521.bin"),
        pytest.param(
            "ahab_certificate256_pqc.bin",
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
        pytest.param(
            "ahab_certificate384_pqc.bin",
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
        pytest.param(
            "ahab_certificate521_pqc.bin",
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
    ],
)
def test_nxpimage_ahab_cert_parse(
    cli_runner: CliRunner, tmpdir: str, data_dir: str, config_file: str
) -> None:
    """Test AHAB certificate parsing functionality.

    Verifies that the 'ahab certificate parse' command correctly extracts configuration
    information from binary certificate files. Tests with various certificate types
    including different key sizes and algorithms.

    :param cli_runner: CLI runner instance for executing nxpimage commands.
    :param tmpdir: Temporary directory for storing parsed output files.
    :param data_dir: Directory containing test data files.
    :param config_file: Name of the certificate binary file to parse.
    """
    with use_working_directory(tmpdir):
        input_binary = os.path.join(data_dir, "ahab", config_file)
        cmd = f"ahab certificate parse -f mx95 -b {input_binary} -o {tmpdir} -s oem"
        cli_runner.invoke(nxpimage.main, cmd.split())
        assert os.path.isfile("certificate_config.yaml")


@pytest.mark.parametrize("flag_ca", [True, False])
def test_nxpimage_ahab_cert_flag_ca(tmpdir: str, data_dir: str, flag_ca: bool) -> None:
    """Test that the certificate SRK CA flag option is applied and round-tripped.

    Verifies that the ``flag_ca_0`` configuration option sets the CA flag on the
    certificate SRK record and that :meth:`AhabCertificate.get_config` reports the
    same value back.

    :param tmpdir: Temporary directory for exported public key files.
    :param data_dir: Directory containing test data files.
    :param flag_ca: Value of the CA flag to configure and expect.
    """
    with use_working_directory(data_dir):
        config = Config.create_from_file(os.path.join("ahab", "ahab_certificate256.yaml"))
        config["flag_ca_0"] = flag_ca
        certificate = AhabCertificate.load_from_config(config)

    assert isinstance(certificate.public_key_0, SRKRecordV2)
    ca_set = bool(certificate.public_key_0.srk_flags & SRKRecordV2.FLAGS_CA_MASK)
    assert ca_set is flag_ca

    # The generated configuration must expose the same CA flag value
    ret_cfg = certificate.get_config(data_path=str(tmpdir))
    assert ret_cfg["flag_ca_0"] is flag_ca


@pytest.mark.parametrize(
    "config_file",
    [
        ("ahab_certificate256.bin"),
        ("ahab_certificate384.bin"),
        ("ahab_certificate521.bin"),
        pytest.param(
            "ahab_certificate256_pqc.bin",
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
        pytest.param(
            "ahab_certificate384_pqc.bin",
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
        pytest.param(
            "ahab_certificate521_pqc.bin",
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
    ],
)
def test_nxpimage_ahab_cert_verify(
    cli_runner: CliRunner, tmpdir: str, data_dir: str, config_file: str
) -> None:
    """Test AHAB certificate verification functionality.

    Verifies that the 'ahab certificate verify' command correctly validates
    certificate binary files for different key types and configurations.

    :param cli_runner: CLI runner instance for invoking nxpimage commands.
    :param tmpdir: Temporary directory for test outputs.
    :param data_dir: Directory containing test data files.
    :param config_file: Certificate binary file to verify.
    """
    with use_working_directory(tmpdir):
        input_binary = os.path.join(data_dir, "ahab", config_file)
        cmd = f"ahab certificate verify -f mx95 -b {input_binary}"
        cli_runner.invoke(nxpimage.main, cmd.split())


@pytest.mark.skipif(
    not IS_OSCCA_SUPPORTED, reason="Install OSCCA dependency with pip install spsdk[oscca]"
)
@pytest.mark.parametrize(
    "config_file",
    [
        ("ctcm_cm33_signed_img_sm2.yaml"),
    ],
)
def test_nxpimage_ahab_export_signed_encrypted_sm2(
    cli_runner: CliRunner, tmpdir: str, data_dir: str, config_file: str
) -> None:
    """Test AHAB command export with signed and encrypted SM2 option.

    Tests the generation of an AHAB container with SM2 signing and encryption.
    This is a wrapper test that delegates to the main signed/encrypted test function.

    :param cli_runner: Runner for executing CLI commands in tests.
    :param tmpdir: Temporary directory path for test outputs.
    :param data_dir: Directory containing test data files.
    :param config_file: Path to the configuration file to use for the test.
    """
    test_nxpimage_ahab_export_signed_encrypted(cli_runner, tmpdir, data_dir, config_file, None)


def test_nxpimage_ahab_parse_cli(cli_runner: CliRunner, tmpdir: str, data_dir: str) -> None:
    """Test AHAB container parsing CLI functionality.

    Tests the 'ahab parse' command by parsing a binary container file and verifying that
    the extracted image components match the expected original binary files.

    :param cli_runner: Runner for executing CLI commands in tests.
    :param tmpdir: Temporary directory path for storing parsed output files.
    :param data_dir: Directory containing test data files.
    """

    def is_subpart(new_file: str, orig_file: str) -> bool:
        """Check if the content of one file is contained within another file.

        Verifies whether the original file's content appears at the beginning of the new file
        by comparing binary data loaded from both files.

        :param new_file: Path to the file that should contain the original content.
        :param orig_file: Path to the original file whose content should be found in new_file.
        :return: True if orig_file's content is at the beginning of new_file, False otherwise.
        """
        new = load_binary(new_file)
        orig = load_binary(orig_file)
        return new[: len(orig)] == orig

    with use_working_directory(data_dir):
        cmd = f"ahab parse -f mimxrt1189 -b ahab/test_parse_ahab.bin -o {tmpdir}/parsed"
        cli_runner.invoke(nxpimage.main, cmd.split())
        assert os.path.isfile(os.path.join(tmpdir, "parsed", "parsed_config.yaml"))
        assert is_subpart(
            os.path.join(tmpdir, "parsed", "container0_image0_executable_cortex-m33.bin"),
            os.path.join(data_dir, "ahab", "inc13.bin"),
        )
        assert is_subpart(
            os.path.join(tmpdir, "parsed", "container1_image0_executable_cortex-m33.bin"),
            os.path.join(data_dir, "ahab", "inc1024.bin"),
        )
        assert is_subpart(
            os.path.join(tmpdir, "parsed", "container1_image1_executable_cortex-m33.bin"),
            os.path.join(data_dir, "ahab", "inc1026.bin"),
        )
        assert is_subpart(
            os.path.join(tmpdir, "parsed", "container1_image2_executable_cortex-m33.bin"),
            os.path.join(data_dir, "ahab", "inc13.bin"),
        )


@pytest.mark.parametrize(
    "binary,family,target_memory",
    [
        ("cntr_signed_ctcm_cm33.bin", "mimxrt1189", "nor"),
        ("cntr_signed_ctcm_cm33_nx.bin", "mimxrt1189", "nor"),
        ("cntr_signed_ctcm_cm33_sb.bin", "mimxrt1189", "serial_downloader"),
        ("cntr_signed_ctcm_cm33_sb_mx93.bin", "mx93", "serial_downloader"),
        ("cntr_signed_ctcm_cm33_nand.bin", "mimxrt1189", "nand_2k"),
        ("cntr_encrypted_ctcm_cm33.bin", "mimxrt1189", "nor"),
        pytest.param(
            "ahab_mx95_dilithium3.bin",
            "mx95",
            "standard",
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
        pytest.param(
            "ahab_mx95_dilithium3_cert.bin",
            "mx95",
            "standard",
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
    ],
)
def test_nxpimage_ahab_parse(data_dir: str, binary: str, family: str, target_memory: str) -> None:
    """Test AHAB binary parsing functionality.

    Verifies that the AHABImage.parse method correctly processes various AHAB binary files
    for different processor families and target memory configurations. Tests the full
    parse-verify-export cycle to ensure data integrity is maintained.

    :param data_dir: Directory containing test data files.
    :param binary: Name of the AHAB binary file to parse.
    :param family: Processor family for the AHAB binary.
    :param target_memory: Target memory configuration label.
    """
    with use_working_directory(data_dir):
        original_file = load_binary(f"{data_dir}/ahab/{binary}")
        ahab = AHABImage.parse(original_file, FamilyRevision(family), target_memory)
        ahab.verify().validate()
        exported_ahab = ahab.export()
        # if original_file != exported_ahab:
        #     write_file(exported_ahab, f"{data_dir}/ahab/{binary}.created", mode="wb")
        assert original_file == exported_ahab
        assert ahab.chip_config.target_memory.memory_type.label == target_memory


@pytest.mark.parametrize(
    "config_file,new_key,container_id,succeeded",
    [
        ("ctcm_cm33_signed.yaml", "../../_data/keys/ecc256/srk0_ecc256.pem", 1, True),
        ("ctcm_cm33_signed.yaml", "../../_data/keys/ecc256/srk0_ecc256.pem", 0, False),
        ("ctcm_cm33_signed.yaml", "../../_data/keys/ecc256/srk1_ecc256.pem", 1, False),
        ("ctcm_cm33_signed.yaml", "../../_data/keys/ecc384/srk0_ecc384.pem", 1, False),
        ("ctcm_cm33_signed.yaml", "srk0_ecc256.pem", 1, False),
    ],
)
def test_nxpimage_ahab_re_signs(
    cli_runner: CliRunner,
    tmpdir: str,
    data_dir: str,
    config_file: str,
    new_key: str,
    container_id: int,
    succeeded: bool,
) -> None:
    """Test the re-signing functionality of AHAB images.

    Tests the ability to re-sign an existing AHAB image with a different key.
    Verifies that the operation succeeds only with valid key and container combinations.

    :param cli_runner: CLI runner instance to invoke commands.
    :param tmpdir: Temporary directory for test outputs.
    :param data_dir: Directory with test data.
    :param config_file: AHAB configuration file name.
    :param new_key: Path to the new signing key.
    :param container_id: ID of the container to re-sign.
    :param succeeded: Whether the operation is expected to succeed.
    """
    with use_working_directory(data_dir):
        config_file = f"{data_dir}/ahab/{config_file}"
        ref_binary, new_binary, _ = process_config_file(config_file, tmpdir, "output")

        # we have now a reference binary - is not needed to run export
        shutil.copyfile(ref_binary, new_binary)
        cmd = f"ahab re-sign -f mimxrt1189 -b {new_binary} -k {new_key} -i {container_id}"
        if succeeded:
            cli_runner.invoke(nxpimage.main, cmd.split())
            assert os.path.isfile(new_binary)
            assert os.path.getsize(ref_binary) == os.path.getsize(new_binary)
            new_binary_data = load_binary(new_binary)
            ahab = AHABImage.parse(new_binary_data, FamilyRevision("mimxrt1189"))
            ahab.verify().validate()
            assert ahab.export() == new_binary_data
        else:
            cli_runner.invoke(nxpimage.main, cmd.split(), expected_code=1)


@pytest.mark.parametrize(
    "binary,family",
    [
        ("cntr_signed_ctcm_cm33.bin", "mimxrt1189"),
        ("cntr_signed_ctcm_cm33_nx.bin", "mimxrt1189"),
        ("cntr_signed_ctcm_cm33_sb.bin", "mimxrt1189"),
        ("cntr_signed_ctcm_cm33_sb_mx93.bin", "mx93"),
        ("cntr_signed_ctcm_cm33_nand.bin", "mimxrt1189"),
        ("cntr_encrypted_ctcm_cm33.bin", "mimxrt1189"),
    ],
)
def test_nxpimage_ahab_parse_cli2(
    cli_runner: CliRunner, data_dir: str, binary: str, family: str, tmpdir: str
) -> None:
    """Test AHAB image parsing CLI command with different binary types.

    Verifies that the AHAB parse CLI command correctly processes various binary types
    and generates a parsed configuration file.

    :param cli_runner: CLI runner instance to invoke commands.
    :param data_dir: Directory with test data.
    :param binary: Binary file name to parse.
    :param family: Target family/platform for the binary.
    :param tmpdir: Temporary directory for test outputs.
    """
    with use_working_directory(data_dir):
        cmd = f"ahab parse -f {family} -b ahab/{binary} -o {tmpdir}/parsed"
        cli_runner.invoke(nxpimage.main, cmd.split())
        assert os.path.isfile(os.path.join(tmpdir, "parsed", "parsed_config.yaml"))


@pytest.mark.parametrize(
    "binary,family,succeeded",
    [
        ("cntr_signed_ctcm_cm33.bin", "mimxrt1189", True),
        ("cntr_signed_ctcm_cm33_nx.bin", "mimxrt1189", True),
        ("cntr_signed_ctcm_cm33_sb.bin", "mimxrt1189", True),
        ("cntr_signed_ctcm_cm33_sb_mx93.bin", "mx93", True),
        ("cntr_signed_ctcm_cm33_nand.bin", "mimxrt1189", True),
        ("cntr_encrypted_ctcm_cm33.bin", "mimxrt1189", True),
        ("test_parse_ahab.bin", "mimxrt1189", True),
        ("test_parse_ahab_err.bin", "mimxrt1189", False),
        pytest.param(
            "ahab_mx95_dilithium3.bin",
            "mx95",
            True,
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
        pytest.param(
            "ahab_mx95_dilithium3_cert.bin",
            "mx95",
            True,
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
    ],
)
def test_nxpimage_ahab_verify(
    cli_runner: CliRunner, data_dir: str, binary: str, family: str, succeeded: bool
) -> None:
    """Test AHAB image verification functionality.

    Verifies that the AHAB verify command correctly validates different binary images,
    confirming success or failure as expected for each test case.

    :param cli_runner: CLI runner instance to invoke commands.
    :param data_dir: Directory containing test data files.
    :param binary: Binary file name to verify.
    :param family: Target family/platform for the binary.
    :param succeeded: Whether verification is expected to succeed.
    """
    with use_working_directory(data_dir):
        cmd = f"ahab verify -f {family} -b ahab/{binary} -p"
        cli_runner.invoke(nxpimage.main, cmd.split(), expected_code=0 if succeeded else 1)


@pytest.mark.skipif(
    not IS_OSCCA_SUPPORTED, reason="Install OSCCA dependency with pip install spsdk[oscca]"
)
@pytest.mark.parametrize(
    "binary,family,target_memory",
    [
        ("cntr_signed_ctcm_cm33_img_sm2.bin", "mimxrt1189", "nor"),
    ],
)
def test_nxpimage_ahab_parse_sm2(
    data_dir: str, binary: str, family: str, target_memory: str
) -> None:
    """Test AHAB image parsing with SM2 Chinese algorithm support.

    Verifies that AHAB images signed with SM2 algorithm can be correctly parsed.
    This test is skipped if OSCCA support is not installed.

    :param data_dir: Directory containing test data files.
    :param binary: Name of the binary file to parse.
    :param family: Target MCU family/platform for the binary.
    :param target_memory: Target memory type for the image.
    """
    test_nxpimage_ahab_parse(data_dir, binary, family, target_memory)


@pytest.mark.parametrize(
    "config_file",
    ["sm_return_lc.yaml", "sm_key_exchange.yaml", "sm_key_reprovisioning.yaml"],
)
def test_nxpimage_signed_message_export(
    cli_runner: CliRunner, tmpdir: str, data_dir: str, config_file: str
) -> None:
    """Test the export of signed messages.

    Verifies that signed messages can be correctly exported from configuration files
    and validates the output binary size and content.

    :param cli_runner: CLI runner instance to invoke commands.
    :param tmpdir: Temporary directory for test outputs.
    :param data_dir: Directory with test data.
    :param config_file: Configuration file name.
    """
    with use_working_directory(data_dir):
        config_file = f"{data_dir}/ahab/signed_msg/{config_file}"
        ref_binary, new_binary, new_config = process_config_file(config_file, tmpdir, "output")
        cmd = f"signed-msg export -c {new_config}"
        cli_runner.invoke(nxpimage.main, cmd.split())
        assert os.path.isfile(new_binary)
        assert os.path.getsize(ref_binary) == os.path.getsize(new_binary)

        new_bin = load_binary(new_binary)
        ref_bin = load_binary(ref_binary)
        # Check content up to signature
        assert new_bin[:408] == ref_bin[:408]


@pytest.mark.parametrize(
    "config_file,expected_error",
    [
        ("sm_return_lc.yaml", "Missing field(s): uuid"),
        ("sm_key_reprovisioning.yaml", None),
    ],
)
def test_nxpimage_signed_message_export_without_uuid(
    cli_runner: CliRunner,
    tmpdir: str,
    data_dir: str,
    config_file: str,
    expected_error: Optional[str],
) -> None:
    """Test that signed message export requires the UUID only for lifecycle messages.

    Verifies that the schema validation rejects a RETURN_LIFECYCLE_UPDATE_REQ signed message
    configuration without the message UUID (no output binary is generated), while other
    commands are exported successfully without the UUID.

    :param cli_runner: CLI runner instance to invoke commands.
    :param tmpdir: Temporary directory for test outputs.
    :param data_dir: Directory with test data.
    :param config_file: Configuration file name.
    :param expected_error: Expected error message, None if the export must succeed.
    """
    ref_config = f"{data_dir}/ahab/signed_msg/{config_file}"
    config = dict(yaml.safe_load(load_text(ref_config)))
    del config["message"]["uuid"]
    # Make the relative paths absolute, as the modified config is stored in the temp directory
    if "signer" in config:
        config["signer"] = os.path.abspath(os.path.join(data_dir, config["signer"]))
    if "srk_array" in config.get("srk_table", {}):
        config["srk_table"]["srk_array"] = [
            os.path.abspath(os.path.join(data_dir, key)) for key in config["srk_table"]["srk_array"]
        ]
    new_binary = os.path.join(tmpdir, "signed_msg_no_id.bin")
    config["output"] = new_binary
    new_config = os.path.join(tmpdir, f"no_id_{config_file}")
    write_file(yaml.safe_dump(config, sort_keys=False), new_config)

    cmd = f"signed-msg export -c {new_config}"
    if expected_error:
        result = cli_runner.invoke(nxpimage.main, cmd.split(), expected_code=-1)
        assert expected_error in str(result.exception)
        assert not os.path.isfile(new_binary)
    else:
        result = cli_runner.invoke(nxpimage.main, cmd.split(), expected_code=0)
        assert os.path.isfile(new_binary)
        assert "Success" in result.output


@pytest.mark.parametrize(
    "config_file",
    [
        ("key_exchange.yaml"),
    ],
)
def test_nxpimage_signed_message_key_exchange_hkdf(
    cli_runner: CliRunner, tmpdir: str, data_dir: str, config_file: str
) -> None:
    """Test the export of signed messages with key exchange HKDF.

    Verifies that signed messages can be correctly exported from configuration files
    using key exchange HKDF method and validates the output binary size and content.
    The test ensures the generated binary matches the reference binary up to the
    signature portion.

    :param cli_runner: CLI runner instance to invoke commands.
    :param tmpdir: Temporary directory for test outputs.
    :param data_dir: Directory with test data.
    :param config_file: Configuration file name.
    """
    with use_working_directory(data_dir):
        config_file = f"{data_dir}/ahab/signed_msg/{config_file}"
        ref_binary, new_binary, new_config = process_config_file(config_file, tmpdir, "output")
        cmd = f"signed-msg export -c {new_config} -w {tmpdir}/assets"
        result = cli_runner.invoke(nxpimage.main, cmd.split())
        assert os.path.isfile(new_binary)
        assert os.path.getsize(ref_binary) == os.path.getsize(new_binary)

        assert result.exit_code == 0, f"Command failed with output: {result.output}"

        new_bin = load_binary(new_binary)
        ref_bin = load_binary(ref_binary)
        # Check content up to signature
        assert new_bin[:408] == ref_bin[:408]


def test_nxpimage_signed_message_parse_cli(
    cli_runner: CliRunner, tmpdir: str, data_dir: str
) -> None:
    """Test the signed message parsing CLI command.

    Verifies that the signed-msg parse command correctly processes a signed message
    binary and generates a parsed configuration file.

    :param cli_runner: CLI runner instance to invoke commands.
    :param tmpdir: Temporary directory for test outputs.
    :param data_dir: Directory with test data.
    """
    with use_working_directory(data_dir):
        cmd = f"signed-msg parse -f mimxrt1189 -b ahab/signed_msg/signed_msg_oem_field_return.bin -o {tmpdir}"
        cli_runner.invoke(nxpimage.main, cmd.split())
        assert os.path.isfile(os.path.join(tmpdir, "parsed_config.yaml"))


@pytest.mark.parametrize(
    "family",
    AHABImage.get_supported_families(),
)
@pytest.mark.parametrize(
    "message",
    MessageCommands.labels() + [None],
)
def test_nxpimage_signed_msg_template_cli(
    cli_runner: CliRunner, tmpdir: str, family: FamilyRevision, message: str
) -> None:
    """Test the signed message template generation CLI command.

    Verifies that the signed-msg get-template command generates a valid template
    for different families and message types.

    :param cli_runner: CLI runner instance to invoke commands.
    :param tmpdir: Temporary directory for test outputs.
    :param family: Target family/platform for the template.
    :param message: Message type for the template (or None for default).
    """
    cmd = (
        f"signed-msg get-template -f {family.name} {f'-m {message}' if message else ''}"
        f" --output {tmpdir}/signed_msg.yml"
    )
    cli_runner.invoke(nxpimage.main, cmd.split())
    assert os.path.isfile(f"{tmpdir}/signed_msg.yml")


def test_nxpimage_signed_message_parse(data_dir: str) -> None:
    """Test parsing of signed messages.

    Verifies that a signed message binary can be correctly parsed, validated, and
    re-exported to match the original binary file.

    :param data_dir: Directory containing test data files.
    """
    with use_working_directory(data_dir):
        original_file = load_binary(f"{data_dir}/ahab/signed_msg/signed_msg_oem_field_return.bin")
        signed_msg = SignedMessage.parse(original_file, family=FamilyRevision("mimxrt1189"))
        signed_msg.verify().validate()
        exported_signed_msg = signed_msg.export()
        assert original_file == exported_signed_msg


def test_nxpimage_signed_message_key_exchange(data_dir: str) -> None:
    """Test key exchange signed message functionality.

    Verifies that a key exchange signed message can be correctly loaded from config,
    fields updated, and then validated.

    :param data_dir: Directory with test data files.
    """
    with use_working_directory(data_dir):
        config = Config.create_from_file(
            os.path.join(data_dir, "ahab", "signed_msg", "sm_key_exchange.yaml")
        )
        signed_msg = SignedMessage.load_from_config(config)
        signed_msg.update_fields()
        signed_msg.verify().validate()


@pytest.mark.parametrize(
    "file_format",
    [
        "BIN",
        "HEX",
        "S19",
        "SPARSE",
    ],
)
def test_nxpimage_ahab_update_keyblob(
    cli_runner: CliRunner, tmpdir: str, data_dir: str, file_format: str
) -> None:
    """Test AHAB keyblob update functionality with different file formats.

    Verifies that the 'ahab update-keyblob' command correctly updates the encryption keyblob
    in an existing encrypted AHAB container across different file formats (BIN, HEX, S19, SPARSE).
    Checks that the binary size remains unchanged while confirming that the content has been
    properly modified with the new keyblob.

    :param cli_runner: CLI runner instance for executing nxpimage commands
    :param tmpdir: Temporary directory for test output files
    :param data_dir: Directory containing test data files and keyblobs
    :param file_format: File format to test (BIN, HEX, S19, SPARSE)
    """
    from spsdk.apps.nxpimage_apps.nxpimage_utils import binary_convert

    with use_working_directory(data_dir):
        # Define file extension based on format
        format_extensions = {
            "BIN": ".bin",
            "HEX": ".hex",
            "S19": ".s19",
            "SPARSE": ".simg",
        }
        file_ext = format_extensions[file_format]

        # Paths for the test
        ref_bin_path = "ahab/cntr_encrypted_ctcm_cm33.bin"
        converted_file_path = f"{tmpdir}/cntr_encrypted_ctcm_cm33{file_ext}"
        new_bin_path = f"{tmpdir}/cntr_encrypted_ctcm_cm33_modified{file_ext}"

        # Convert the reference binary to the target format
        if file_format != "BIN":
            binary_convert(
                input_file=ref_bin_path,
                keep_padding=True,
                split_image=False,
                output_format=file_format,
                output=converted_file_path,
            )
        else:
            # For BIN format, just copy the file
            shutil.copyfile(ref_bin_path, converted_file_path)

        # Copy the converted file to the working file
        shutil.copyfile(converted_file_path, new_bin_path)

        # Load reference binary data for comparison
        ref_bin = load_binary(ref_bin_path)

        # Execute the keyblob update command
        cmd = f"ahab update-keyblob -f mimxrt1189 -b {new_bin_path} -i 1 -k ahab/keyblobs/container1_dek_keyblob.bin"
        result = cli_runner.invoke(nxpimage.main, cmd.split())
        assert result.exit_code == 0

        # For non-BIN formats, convert back to BIN for comparison
        if file_format != "BIN":
            comparison_bin_path = f"{tmpdir}/comparison.bin"
            binary_convert(
                input_file=new_bin_path,
                keep_padding=True,
                split_image=False,
                output_format="BIN",
                output=comparison_bin_path,
            )
            new_bin = load_binary(comparison_bin_path)
        else:
            new_bin = load_binary(new_bin_path)

        # Verify that the binary size remains the same
        if file_format != "SPARSE":
            assert len(new_bin) == len(ref_bin)
            # Verify that the content has been modified
            assert new_bin != ref_bin
        else:
            assert len(new_bin) >= len(ref_bin)
            # Verify that the content has been modified
            assert new_bin[: len(ref_bin)] != ref_bin


def test_nxpimage_ahab_update_keyblob_bootable(
    cli_runner: CliRunner, tmpdir: str, data_dir: str
) -> None:
    """Test AHAB keyblob update functionality for bootable images.

    Verifies that the 'ahab update-keyblob' command correctly updates encryption keyblobs
    in bootable images with boot headers. Tests with a NAND flash bootable image and confirms
    that the binary size remains the same while the content is properly modified.

    :param cli_runner: CLI runner instance for executing nxpimage commands
    :param tmpdir: Temporary directory for test output files
    :param data_dir: Directory containing test data files
    """
    with use_working_directory(data_dir):
        new_bin_path = f"{tmpdir}/evkmimxrt1180_rgpio_led_output_cm33_int_RAM_bootable_NAND.bin"
        ref_bin_path = "ahab/evkmimxrt1180_rgpio_led_output_cm33_int_RAM_bootable_NAND.bin"
        shutil.copyfile(ref_bin_path, new_bin_path)

        ref_bin = load_binary(ref_bin_path)

        cmd = (
            f"ahab update-keyblob -f mimxrt1189 -m flexspi_nand -b {new_bin_path}"
            " -i 1 -k ahab/keyblobs/dek_keyblob.bin"
        )
        result = cli_runner.invoke(nxpimage.main, cmd.split())
        assert result.exit_code == 0

        new_bin = load_binary(new_bin_path)

        assert len(new_bin) == len(ref_bin)
        assert new_bin != ref_bin


@pytest.mark.parametrize(
    "file_format",
    [
        "BIN",
        "HEX",
        "S19",
        "SPARSE",
    ],
)
def test_nxpimage_ahab_update_keyblob_bootable_formats(
    cli_runner: CliRunner, tmpdir: str, data_dir: str, file_format: str
) -> None:
    """Test AHAB keyblob update functionality for bootable images with different formats.

    Verifies that the 'ahab update-keyblob' command correctly updates encryption keyblobs
    in bootable images across different file formats (BIN, HEX, S19, SPARSE). Tests with
    a NAND flash bootable image and confirms that the binary size remains the same while
    the content is properly modified.

    :param cli_runner: CLI runner instance for executing nxpimage commands
    :param tmpdir: Temporary directory for test output files
    :param data_dir: Directory containing test data files
    :param file_format: File format to test (BIN, HEX, S19, SPARSE)
    """
    from spsdk.apps.nxpimage_apps.nxpimage_utils import binary_convert

    with use_working_directory(data_dir):
        # Define file extension based on format
        format_extensions = {
            "BIN": ".bin",
            "HEX": ".hex",
            "S19": ".s19",
            "SPARSE": ".simg",
        }
        file_ext = format_extensions[file_format]

        # Paths for the test
        ref_bin_path = "ahab/evkmimxrt1180_rgpio_led_output_cm33_int_RAM_bootable_NAND.bin"
        converted_file_path = (
            f"{tmpdir}/evkmimxrt1180_rgpio_led_output_cm33_int_RAM_bootable_NAND{file_ext}"
        )
        new_bin_path = (
            f"{tmpdir}/evkmimxrt1180_rgpio_led_output_cm33_int_RAM_bootable_NAND_modified{file_ext}"
        )

        # Convert the reference binary to the target format
        if file_format != "BIN":
            binary_convert(
                input_file=ref_bin_path,
                keep_padding=True,
                split_image=False,
                output_format=file_format,
                output=converted_file_path,
            )
        else:
            # For BIN format, just copy the file
            shutil.copyfile(ref_bin_path, converted_file_path)

        # Copy the converted file to the working file
        shutil.copyfile(converted_file_path, new_bin_path)

        # Load reference binary data for comparison
        ref_bin = load_binary(ref_bin_path)

        # Execute the keyblob update command
        cmd = (
            f"ahab update-keyblob -f mimxrt1189 -m flexspi_nand -b {new_bin_path}"
            " -i 1 -k ahab/keyblobs/dek_keyblob.bin"
        )
        result = cli_runner.invoke(nxpimage.main, cmd.split())
        assert result.exit_code == 0

        # For non-BIN formats, convert back to BIN for comparison
        if file_format != "BIN":
            comparison_bin_path = f"{tmpdir}/comparison_bootable.bin"
            binary_convert(
                input_file=new_bin_path,
                keep_padding=True,
                split_image=False,
                output_format="BIN",
                output=comparison_bin_path,
            )
            new_bin = load_binary(comparison_bin_path)
        else:
            new_bin = load_binary(new_bin_path)

        # Verify that the binary size remains the same
        if file_format != "SPARSE":
            assert len(new_bin) == len(ref_bin)
            # Verify that the content has been modified
            assert new_bin != ref_bin
        else:
            assert len(new_bin) >= len(ref_bin)
            # Verify that the content has been modified
            assert new_bin[: len(ref_bin)] != ref_bin


@pytest.mark.parametrize(
    "combination",
    [
        (0, 0, "success"),
        (0, 1, "success"),
        (0, 2, "success"),
        (0, 3, "fail"),
        (1, 0, "success"),
        (1, 1, "success"),
        (1, 2, "success"),
        (1, 3, "fail"),
        (2, 0, "fail"),
    ],
)
def test_nxpimage_ahab_update_keyblob_bootable_multiple_containers_with_keyblob(
    cli_runner: CliRunner, tmpdir: str, data_dir: str, combination: tuple[int, int, str]
) -> None:
    image, container, expected_result = combination
    with use_working_directory(data_dir):
        keyblob = "ahab/keyblobs/mimx9596_keyblob.bin"
        ref_bin_path = "ahab/mimx9596_bootable_sd.bin"
        tmp_bin_path = f"{tmpdir}/mimx9596_bootable_sd.bin"
        shutil.copyfile(ref_bin_path, tmp_bin_path)

        cmd = (
            f"ahab update-keyblob -f mimx9596 -m sd -b {tmp_bin_path}"
            f" --image-id {image} --container-id {container} -k {keyblob}"
        )

        expected_code = -1 if expected_result == "fail" else 0

        ret = cli_runner.invoke(nxpimage.main, cmd.split(), expected_code=expected_code)

        if expected_result != "success":
            assert ret.exit_code != 0
            return

        new_binary_data = load_binary(tmp_bin_path)
        bimg = BootableImage.parse(new_binary_data, FamilyRevision("mimx9596"), MemoryType.SD)
        bimg.verify().validate()

        assert len(bimg.segments) == 2, "Expected two segments in the bootable image"
        assert all(isinstance(segment, SegmentAhab) for segment in bimg.segments)

        segment = bimg.segments[image]
        assert isinstance(segment, SegmentAhab), "Segment should be an AHAB segment"

        ahab = segment.ahab
        assert ahab is not None

        assert len(ahab.ahab_containers) == 3
        signature_block = ahab.ahab_containers[container].signature_block
        blob = signature_block.blob  # type: ignore

        keyblob_binary_data = load_binary(keyblob)
        new_blob = AhabBlob.parse(keyblob_binary_data)
        assert new_blob.dek_keyblob == blob.dek_keyblob  # type: ignore
        # This is just sanity check that we changed a correct keyblob
        # That is why we enumerated keyblobs used in the images sequentially
        assert blob.key_identifier == image * 3 + container  # type: ignore


def test_nxpimage_ahab_update_keyblob_invalid(cli_runner: CliRunner, data_dir: str) -> None:
    """Test error handling in AHAB keyblob update functionality.

    Verifies that the 'ahab update-keyblob' command correctly rejects invalid parameters
    by attempting to update a non-existent container ID and checking that the command
    fails with the expected error code.

    :param cli_runner: CLI runner instance for executing nxpimage commands.
    :param data_dir: Directory containing test data files.
    """
    with use_working_directory(data_dir):
        cmd = (
            "ahab update-keyblob -f mimxrt1189 -b ahab/cntr_encrypted_ctcm_cm33.bin"
            " -i 2 -k ahab/keyblobs/container1_dek_keyblob.bin"
        )
        cli_runner.invoke(nxpimage.main, cmd.split(), expected_code=1)


@pytest.mark.parametrize(
    "family",
    [
        "mx8ulp",
        "mx93",
        "mx95",
        "mimxrt1189",
    ],
)
def test_nxpimage_ahab_get_template(cli_runner: CliRunner, tmpdir: str, family: str) -> None:
    """Test AHAB template generation functionality.

    Verifies that the 'ahab get-template' command correctly generates standard AHAB
    configuration templates for different processor families. Ensures the template
    file is created at the specified location with the proper format.

    :param cli_runner: CLI runner instance for executing nxpimage commands.
    :param tmpdir: Temporary directory for storing the generated template.
    :param family: Target processor family for which to generate the template.
    """
    cmd = f"ahab get-template -f {family} -o {tmpdir}/tmp.yaml"
    cli_runner.invoke(nxpimage.main, cmd.split())
    assert os.path.isfile(f"{tmpdir}/tmp.yaml")


@pytest.mark.parametrize(
    "family",
    [
        "mx8ulp",
        "mx93",
        "mx95",
        "mimxrt1189",
    ],
)
def test_nxpimage_ahab_sign_get_template(cli_runner: CliRunner, tmpdir: str, family: str) -> None:
    """Test AHAB signing template generation functionality.

    Verifies that the 'ahab get-template --sign' command correctly generates signing
    configuration templates for different processor families. Tests that the output
    template file is created with the expected format and content.

    :param cli_runner: CLI runner instance for executing nxpimage commands.
    :param tmpdir: Temporary directory for storing the generated template.
    :param family: Target processor family for which to generate the template.
    """
    cmd = f"ahab get-template -f {family} -o {tmpdir}/tmp.yaml --sign"
    cli_runner.invoke(nxpimage.main, cmd.split())
    assert os.path.isfile(f"{tmpdir}/tmp.yaml")


def test_nxpimage_ahab__invalid_encrypt_flag(
    cli_runner: CliRunner, tmpdir: str, data_dir: str
) -> None:
    """Test handling of invalid encryption flag in AHAB configuration.

    Verifies that the nxpimage tool correctly rejects configurations with invalid
    encryption flags by checking that the export command fails with a non-zero exit
    code and that no output binary is generated.

    :param cli_runner: CLI runner instance for executing nxpimage commands.
    :param tmpdir: Temporary directory for test output files.
    :param data_dir: Directory containing test data files.
    """
    with use_working_directory(data_dir):
        config_file = f"{data_dir}/ahab/config_ctcm_invalid_encrypt_flag.yaml"
        _, new_binary, new_config = process_config_file(config_file, tmpdir, "output")
        cmd = f"ahab export -c {new_config}"
        res = cli_runner.invoke(nxpimage.main, cmd.split(), expected_code=1)
        assert res.exit_code == 1
        assert not os.path.isfile(new_binary)


def test_nxpimage_ahab_fuses(cli_runner: CliRunner, tmpdir: str, data_dir: str) -> None:
    """Test AHAB fuse generation functionality.

    Verifies that the nxpimage tool correctly generates fuse configuration files (.bcf)
    with proper SRK hash values when exporting AHAB containers. Tests both blhost format
    for RT series and nxpele format for i.MX9 series processors.

    :param cli_runner: CLI runner instance for executing nxpimage commands
    :param tmpdir: Temporary directory for test output files
    :param data_dir: Directory containing test data files
    """
    with use_working_directory(data_dir):
        config_file = f"{data_dir}/ahab/ctcm_cm33_signed_img.yaml"
        ref_binary, new_binary, new_config = process_config_file(config_file, tmpdir, "output")
        cmd = f"ahab export -c {new_config}"
        cli_runner.invoke(nxpimage.main, cmd.split())
        assert os.path.isfile(new_binary)
        assert os.path.getsize(ref_binary) == os.path.getsize(new_binary)

        bcf_file = os.path.join(
            os.path.dirname(new_binary),
            "ahab_oem1_srk0_hash_blhost.bcf",
        )
        assert os.path.isfile(bcf_file)

        fuses = load_text(bcf_file)
        srk_hash = 0xCB2CC774B2DCEC92C840ECA0646B78F8D3661D3A43ED265A490A13ACA75E190A
        srk_rev = reverse_bytes_in_longs(value_to_bytes(srk_hash))

        fuse_start = 128

        for fuse_ix in range(8):
            value = srk_rev[fuse_ix * 4 : fuse_ix * 4 + 4]
            assert f"efuse-program-once {fuse_start+fuse_ix} 0x{value_to_int(value):X}" in fuses

        # Change family to mx93
        with open(new_config, encoding="ascii") as f:
            config_mx93 = f.read().replace("mimxrt1189", "mx93")

        with open(new_config, "w", encoding="ascii") as f:
            f.write(config_mx93)
        cmd = f"ahab export -c {new_config}"
        cli_runner.invoke(nxpimage.main, cmd.split())
        assert os.path.isfile(new_binary)

        bcf_file = os.path.join(
            os.path.dirname(new_binary),
            "ahab_oem1_srk0_hash_nxpele.bcf",
        )
        assert os.path.isfile(bcf_file)
        fuses = load_text(bcf_file)

        for fuse_ix in range(8):
            value = srk_rev[fuse_ix * 4 : fuse_ix * 4 + 4]
            assert (
                f"write-fuse --index {fuse_start+fuse_ix} --data 0x{value_to_int(value):X}" in fuses
            )


# cSpell:disable
@pytest.mark.parametrize(
    "config_file,family,input_binary,hash_algo,srk_hash0,srk_hash1",
    [
        (
            "container_sign_config.yaml",
            "mx93",
            "test_img_for_sign.bin",
            "sha256",
            b"\xcb,\xc7t\xb2\xdc\xec\x92\xc8@\xec\xa0dkx\xf8\xd3f\x1d:C\xed&ZI\n\x13\xac\xa7^\x19\n",
            b"",
        ),
        (
            "container_sign_config_rsa4096_sha384.yaml",
            "mx93",
            "test_img_for_sign.bin",
            "sha384",
            b"\x8d\xc2\xa8dh\xe2\xcc\x88\x84\x8e\x84\x83\x97\x1fU\x93\xac\x95\xc9=8\xb2\xd0\x86\xc8\x96\xb8O\xc6*\r\xa4",
            b"",
        ),
        (
            "container_sign_config_rsa4096_sha384_legacy.yaml",
            "mx93",
            "test_img_for_sign.bin",
            "sha384",
            b"wD\xd7\x9c\x1e\x0f\xe6\xe3N\xec\xb16\xb1\xbcp+\x14g\x1e\x1fW]\x14\x89m\x7f\xdc\x02\xcf\xeb\xde5",
            b"",
        ),
        (
            "container_sign_encrypted_config.yaml",
            "mx93",
            "test_img_for_sign.bin",
            "default",
            b"",
            b"",
        ),
        pytest.param(
            "container_sign_config_mx95b0_rsa4096.yaml",
            "mx95",
            "ahab_mx95_dilithium3.bin",
            "sha384",
            b"\x02\xa3\x91\xe5\x1e\xbc\x80.\x02\x95o\xa7a\x8b\xf6P\xf6\x1a\xe7Wz\xd9\\\xd9eQ\xd5\xd5>\xb9\xce\x81m\xba\x17J\xd0 \x19\xea\x96\xc4\xce\x0c\x7f\xdc\xfd\xd1\xccs\xbe\x0b\xc7i\x1dD\x16\xd2\xc4n\xef\x8c\x98\xc6",
            b"",
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="PQC support is not installed"
            ),
        ),
        pytest.param(
            "container_sign_config_mx95b0_rsa4096_mldsa65.yaml",
            "mx95",
            "ahab_mx95_dilithium3.bin",
            "sha3_256",
            b"\xbd>P\xf0A\xef\xde\x1d#\xd6N\xc5\x92\x03Kh\xdf\xf9*\x0bLvx\xdc\xde$=~2\x19\xde\xfe\t\x05f\xa1$\x12S\xacj\x05\xb4\x14\x83\xd4\xb37q\x9f\xb9)=\xa2m$\xa6<\xfc\xcf\xf0VM ",
            b"\xbc\x87}\xc4.\xa6\x18C\x99\xcb\xe8+6\xf2\xa7\x9f\xf3\xa5\x05\xbet\x98\x03\xc6\xb845\x1eh8\xf8wC\xf8y\xd2I\x9cR}\xd5\xf1[\x12f\xfbQu\xe6{:\xd6\xe2\x07\x91\xb9\xbe\xddu~d)\xa3\xfa",
        ),
        pytest.param(
            "container_sign_config_mx95b0_rsa4096_mldsa65_legacy.yaml",
            "mx95",
            "ahab_mx95_dilithium3.bin",
            "sha3_256",
            b"u4\xaf\xef\x9f\x86\x04\xd1\r\xf2\xefT\x99\x1c\xac\xe9\x81X, \xb5r\xf23&\x86\xe3w\xd1\xca\xd0\x146<\xcb\xcd\xf5v\xaf\xa2R\xf27\xf6\x15\xd1\n\xb5&\xfc\xc9\x8f\xb1\x86\x1f\xc9[r\xa7>\xc2S\xd5\x03",
            b"\x9d\xa6\xe7p\xd1`\xe6\x16v\xe8\xcb\x9d\xd1H\x90zY\x1e\xa5\\\x9b\x17\xc0\x87V\x1dk\x1e\xb1\x07\xcf-^\xc4hm5\xb2\x97\xfaV\xd7c\x01\xcaLA\xc1^\x08PE\xb8\x1c\xa7\x8bt\xa7m\xda\xfe\x94\xb7\xef",
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="Legacy ML-DSA fixtures require spsdk-pqc"
            ),
        ),
    ],
)
# cSpell:enable
def test_nxpimage_ahab_sign(
    cli_runner: CliRunner,
    tmpdir: str,
    data_dir: str,
    config_file: str,
    input_binary: str,
    family: str,
    hash_algo: str,
    srk_hash0: bytes,
    srk_hash1: bytes,
) -> None:
    """Test AHAB image signing functionality.

    Tests the 'ahab sign' command by signing a binary file with the provided configuration
    and verifying that the signed output is valid. For encrypted configurations, also tests
    the decryption process with a test DEK key. Additionally verifies that the SRK hash
    (SRKH) is correctly computed and fuse script generation.

    :param cli_runner: Runner for executing CLI commands in tests.
    :param tmpdir: Temporary directory for test output files.
    :param data_dir: Directory containing test data files.
    :param config_file: Name of the signing configuration file to use.
    :param input_binary: Name of the binary file to be signed.
    :param family: Target family for the AHAB image (e.g., mx93, mx95).
    :param hash_algo: Hash algorithm, default or hash specified in config.
    :param srk_hash0: Expected SRK hash for first SRK table.
    :param srk_hash1: Expected SRK hash for second SRK table (PQC configurations).
    """
    with use_working_directory(data_dir):
        config_file_path = f"{data_dir}/ahab/{config_file}"
        binary_for_sign = f"{data_dir}/ahab/{input_binary}"
        output_file = f"{tmpdir}/signed.bin"
        fuse_scripts_dir = f"{tmpdir}/fuse_scripts"

        # Test 1: Sign the binary without fuse scripts
        cmd = f"ahab sign -c {config_file_path} -b {binary_for_sign} -o {output_file}"
        cli_runner.invoke(nxpimage.main, cmd.split(), expected_code=0)

        # Verify output file exists
        assert os.path.exists(output_file)

        # Test 2: Sign the binary with fuse scripts generation
        output_file_with_fuses = f"{tmpdir}/signed_with_fuses.bin"
        cmd_with_fuses = f"ahab sign -c {config_file_path} -b {binary_for_sign} -o {output_file_with_fuses} -fs {fuse_scripts_dir}"
        cli_runner.invoke(nxpimage.main, cmd_with_fuses.split(), expected_code=0)

        # Verify output file exists
        assert os.path.exists(output_file_with_fuses)

        # Verify fuse scripts directory was created
        assert os.path.exists(fuse_scripts_dir)
        assert os.path.isdir(fuse_scripts_dir)

        # Parse the signed image to get family info for fuse script verification
        signed_image = load_binary(output_file_with_fuses)
        family_revision = FamilyRevision(family)
        ahab = AHABImage.parse(signed_image, family_revision)

        # Helper function to find files with either oem0 or oem1
        def find_oem_file(base_pattern: str) -> str | None:
            """Find OEM-specific file based on base pattern.

            Searches for OEM-specific files by replacing the {oem} placeholder in the base pattern
            with available OEM options (oem0, oem1) and checking if the resulting file exists.

            :param base_pattern: File path pattern containing {oem} placeholder to be replaced.
            :return: Absolute path to the first existing OEM file found, or None if no file exists.
            """
            oem_options = ["oem0", "oem1"]
            for oem in oem_options:
                file_path = os.path.join(fuse_scripts_dir, base_pattern.replace("{oem}", oem))
                if os.path.isfile(file_path):
                    return file_path
            return None

        # Determine tool suffix based on family
        uses_nxpele = family.startswith("mx9")  # i.MX 9x series use nxpele
        tool_suffix = "nxpele" if uses_nxpele else "blhost"

        # Check for base SRK hash file (should exist for all configurations)
        srk0_hash_txt = find_oem_file("ahab_{oem}_srk0_hash.txt")
        assert srk0_hash_txt, f"SRK0 hash file not found in {fuse_scripts_dir}"

        # Extract OEM identifier from the found file path
        oem_id = os.path.basename(srk0_hash_txt).split("_")[1]

        # Check for the appropriate fuse script file based on tool selection
        srk0_hash_script = os.path.join(
            fuse_scripts_dir, f"ahab_{oem_id}_srk0_hash_{tool_suffix}.bcf"
        )
        assert os.path.isfile(
            srk0_hash_script
        ), f"SRK0 hash script file not found: {srk0_hash_script}"

        # For PQC configurations, check for second SRK hash files
        is_pqc = "pqc" in config_file or "mldsa" in config_file
        if is_pqc:
            srk1_hash_txt = os.path.join(fuse_scripts_dir, f"ahab_{oem_id}_srk1_hash.txt")
            assert os.path.isfile(
                srk1_hash_txt
            ), f"SRK1 hash file not found for PQC configuration in {fuse_scripts_dir}"

            srk1_hash_script = os.path.join(
                fuse_scripts_dir, f"ahab_{oem_id}_srk1_hash_{tool_suffix}.bcf"
            )
            assert os.path.isfile(
                srk1_hash_script
            ), f"SRK1 hash script file not found for PQC configuration: {srk1_hash_script}"
        else:
            # For non-PQC configurations, check that second SRK hash doesn't exist
            srk1_hash_txt_exists = False
            for oem in ["oem0", "oem1"]:
                if os.path.isfile(os.path.join(fuse_scripts_dir, f"ahab_{oem}_srk1_hash.txt")):
                    srk1_hash_txt_exists = True
                    break

            assert (
                not srk1_hash_txt_exists
            ), f"SRK1 hash file found for non-PQC configuration in {fuse_scripts_dir}"

        # Parse the signed image for further verification
        ahab = AHABImage.parse(signed_image, family_revision)

        # Handle decryption if needed
        dek = "000102030405060708090a0b0c0d0e0f"
        if "encrypted" in config_file:
            for container in ahab.ahab_containers:
                if (
                    container.flag_srk_set != FlagsSrkSet.NXP
                    and container.signature_block
                    and container.signature_block.blob
                ):
                    container.signature_block.blob.dek = load_hex_string(
                        dek, container.signature_block.blob.size // 8
                    )
                    container.decrypt_data()

        # Verify the signed image
        ahab.verify().validate()

        # Verify SRK Hash (SRKH) is correctly computed
        for i, container in enumerate(ahab.ahab_containers):
            if container.signature_block and container.signature_block.srk_assets:
                # Get the computed SRK hash from the container
                computed_srkh = container.get_srk_hash(0)  # Get hash for SRK table 0

                # Verify the hash is not empty/zero
                assert computed_srkh != b"\x00" * len(
                    computed_srkh
                ), f"Container {i}: SRK hash is all zeros"
                assert len(computed_srkh) > 0, f"Container {i}: SRK hash is empty"

                # For SRKTableArray (V2), also check additional SRK tables if present
                if hasattr(container.signature_block.srk_assets, "srk_count"):
                    srk_count = container.signature_block.srk_assets.srk_count
                    for srk_id in range(srk_count):
                        srk_hash = container.get_srk_hash(srk_id)
                        assert srk_hash != b"\x00" * len(
                            srk_hash
                        ), f"Container {i}, SRK {srk_id}: SRK hash is all zeros"
                        assert len(srk_hash) > 0, f"Container {i}, SRK {srk_id}: SRK hash is empty"

                        # Verify hash length matches expected algorithm
                        if hasattr(container.signature_block.srk_assets, "_srk_tables"):
                            # verify the hash matches
                            if container.flag_srk_set != FlagsSrkSet.NXP and hash_algo != "default":
                                hash_alg = EnumHashAlgorithm.from_label(hash_algo)
                                assert (
                                    container.signature_block.srk_assets._srk_tables[srk_id]
                                    .srk_records[0]
                                    .hash_algorithm.name
                                    == hash_alg.name
                                )

                                # Assert container hashes
                                assert container.get_srk_hash(0) == srk_hash0
                                assert container.get_srk_hash(1) == srk_hash1

                            # For SRKTableArray
                            expected_hash_len = (
                                64
                                if container.signature_block.srk_assets._srk_tables[
                                    srk_id
                                ].SRK_HASH_ALGORITHM
                                == EnumHashAlgorithm.SHA512
                                else 32
                            )
                        else:
                            if container.flag_srk_set != FlagsSrkSet.NXP and hash_algo != "default":
                                hash_alg = EnumHashAlgorithm.from_label(hash_algo)
                                assert (
                                    container.signature_block.srk_assets.srk_records[
                                        0
                                    ].hash_algorithm.name
                                    == hash_alg.name
                                )

                                assert container.get_srk_hash(0) == srk_hash0

                            # For SRKTable
                            expected_hash_len = (
                                32
                                if container.signature_block.srk_assets.SRK_HASH_ALGORITHM
                                == EnumHashAlgorithm.SHA256
                                else 64
                            )

                        assert (
                            len(srk_hash) == expected_hash_len
                        ), f"Container {i}, SRK {srk_id}: length {len(srk_hash)}, expected {expected_hash_len}"


@pytest.mark.parametrize(
    "variant",
    [
        "native",
        pytest.param(
            "legacy",
            marks=pytest.mark.skipif(
                not IS_DILITHIUM_SUPPORTED, reason="Legacy ML-DSA raw fixtures require spsdk-pqc"
            ),
        ),
    ],
)
def test_nxpimage_ahab_sign_raw_mldsa_keys(
    cli_runner: CliRunner, tmpdir: str, data_dir: str, variant: str
) -> None:
    """Test AHAB signing with raw ML-DSA private and public keys."""
    with use_working_directory(data_dir):
        config_file_path = _write_mldsa_raw_ahab_config(tmpdir, data_dir, variant)
        binary_for_sign = f"{data_dir}/ahab/ahab_mx95_dilithium3.bin"
        output_file = os.path.join(tmpdir, f"signed_{variant}.bin")

        cmd = f"ahab sign -c {config_file_path} -b {binary_for_sign} -o {output_file}"
        cli_runner.invoke(nxpimage.main, cmd.split(), expected_code=0)

        signed_image = load_binary(output_file)
        ahab = AHABImage.parse(signed_image, FamilyRevision("mx95"))
        ahab.verify().validate()

        signature_block = ahab.ahab_containers[0].signature_block
        assert signature_block is not None
        assert isinstance(signature_block.srk_assets, SRKTableArray)
        assert (
            signature_block.srk_assets._srk_tables[1].srk_records[0].signing_algorithm.label
            == "ML-DSA"
        )
        assert isinstance(
            signature_block.srk_assets._srk_tables[1].srk_records[0].get_public_key(),
            PublicKeyMLDSA,
        )


@pytest.mark.skipif(not IS_LMS_SUPPORTED, reason="pyhsslms not available")
def test_nxpimage_ahab_sign_rt2660_mixed_mldsa_lms(
    cli_runner: CliRunner, tmpdir: str, data_dir: str
) -> None:
    """Test RT2660 AHAB signing with mixed ML-DSA and LMS SRK entries."""
    with use_working_directory(data_dir):
        config_template = f"{data_dir}/ahab/container_sign_config_rt2660_mixed_mldsa_lms.yaml"
        config_path = f"{tmpdir}/container_sign_config_rt2660_mixed_mldsa_lms.yaml"
        output_file = f"{tmpdir}/signed_rt2660.bin"
        binary_for_sign = f"{tmpdir}/rt2660_serial_downloader.bin"
        keys_dir = os.path.normpath(os.path.join(data_dir, "..", "..", "_data", "keys")).replace(
            "\\", "/"
        )
        # RT2660 ahab sign expects a bootable image; for serial_downloader the AHAB container
        # starts at offset 0x400.
        input_ahab = load_binary(f"{data_dir}/ahab/ahab_mx95_dilithium3.bin")
        write_file(b"\x00" * 0x400 + input_ahab, binary_for_sign, mode="wb")
        lms_private = PrivateKeyLMS.generate_key(LMSParams(hash_length=32, height=5, w=1))
        lms_private_path = f"{tmpdir}/srk3_lms.prv".replace("\\", "/")
        lms_public_path = f"{tmpdir}/srk3_lms.pub".replace("\\", "/")
        write_file(lms_private.export(), lms_private_path, mode="wb")
        write_file(lms_private.get_public_key().export(), lms_public_path, mode="wb")

        config_text = load_text(config_template)
        config_text = config_text.replace("../../_data/keys", keys_dir)
        config_text = config_text.replace("__LMS_PRIVATE_KEY__", lms_private_path)
        config_text = config_text.replace("__LMS_PUBLIC_KEY__", lms_public_path)
        write_file(config_text, config_path)

        cmd = (
            f"ahab sign -c {config_path} -b {binary_for_sign} "
            f"--mem-type serial_downloader -o {output_file}"
        )
        cli_runner.invoke(nxpimage.main, cmd.split(), expected_code=0)

        bimg = BootableImage.parse(
            load_binary(output_file), FamilyRevision("mimxrt2662"), MemoryType.SERIAL_DOWNLOADER
        )
        segment = next(seg for seg in bimg.segments if isinstance(seg, SegmentAhab))
        ahab = segment.ahab
        assert isinstance(ahab, AHABImage)
        ahab.verify().validate()

        container = ahab.ahab_containers[0]
        generated_config = container.get_config(data_path=str(tmpdir))
        assert "parallel_verification" in generated_config["container"]
        assert "fast_boot" not in generated_config["container"]
        assert container.flag_used_srk_id == 3
        assert container.signature_block
        assert container.signature_block.signature
        assert container.signature_block.srk_assets
        signature = container.signature_block.signature
        assert signature.signature_data != signature.get_dummy_signature(
            len(signature.signature_data)
        )

        srk_assets = container.signature_block.srk_assets
        assert isinstance(srk_assets, SRKTableArray)
        srk_table = srk_assets._srk_tables[0]
        # Default hash algorithm of the first SRK key (ML-DSA-65) is used for the whole table
        assert {rec.hash_algorithm.label for rec in srk_table.srk_records} == {"SHA384"}

        container.flags |= 1 << AHABContainerV2.FLAGS_PARALLEL_VERIFICATION_OFFSET
        verification = ahab.verify()
        assert "Parallel verification with LMS" in str(verification)
        assert "LMS signing is not supported" in str(verification)


def test_nxpimage_ahab_sign_emmc(cli_runner: CliRunner, tmpdir: str, data_dir: str) -> None:
    """Regression test for SPSDK-6189: ahab sign with --mem-type emmc must not corrupt the image.

    The bug was in BootableImage.init_offset.setter, which incorrectly included dynamic
    segments (full_image_offset=-1) in the min() calculation when finding the closest upper
    segment boundary. For eMMC, the secondary_image_container_set has full_image_offset=-1.
    When the incomplete image parse tried init_offset=0x8_000, the setter computed
    min([0x8_000, -1]) = -1, causing all subsequent segment offset calculations to be off
    and producing a non-bootable output image.

    :param cli_runner: Runner for executing CLI commands in tests.
    :param tmpdir: Temporary directory for test output files.
    :param data_dir: Directory containing test data files.
    """
    with use_working_directory(data_dir):
        # Create eMMC-format binary: 0x8000 bytes of padding followed by the AHAB container
        serial_downloader_binary = load_binary(f"{data_dir}/ahab/test_img_for_sign.bin")
        emmc_binary = b"\x00" * 0x8000 + serial_downloader_binary
        input_file = f"{tmpdir}/test_emmc_input.bin"
        output_file = f"{tmpdir}/test_emmc_signed.bin"

        with open(input_file, "wb") as f:
            f.write(emmc_binary)

        config_file_path = f"{data_dir}/ahab/container_sign_config.yaml"
        cmd = f"ahab sign -c {config_file_path} -b {input_file} --mem-type emmc -o {output_file}"
        cli_runner.invoke(nxpimage.main, cmd.split(), expected_code=0)

        assert os.path.exists(output_file), "Signed output file was not created"
        signed_binary = load_binary(output_file)

        # Verify the eMMC structure: first 0x8000 bytes must be the padding area,
        # and the AHAB container must start at exactly 0x8000 (not at a corrupted offset).
        assert len(signed_binary) >= 0x8000, "Output binary is too short to contain eMMC padding"
        assert signed_binary[:8] == b"\x00" * 8, "eMMC padding area was corrupted"

        # Verify the signed output can be parsed as a valid eMMC bootable image
        family = FamilyRevision("mimx9352")
        mem_type = MemoryType.from_label("emmc")
        parsed_output = BootableImage.parse(signed_binary, family=family, mem_type=mem_type)
        assert (
            parsed_output.init_offset == 0
        ), "Output image init_offset must be 0 for full eMMC image"

        # Confirm the primary AHAB container is at exactly 0x8000 (not corrupted to 0x8001 etc.)
        primary_segments = [s for s in parsed_output.segments if "primary" in s.NAME.label]
        assert len(primary_segments) == 1, "Expected exactly one primary_image_container_set"
        assert primary_segments[0].full_image_offset == 0x8000, (
            f"AHAB container must be at 0x8000 in eMMC format, "
            f"but found at 0x{primary_segments[0].full_image_offset:x}"
        )


def test_bootable_image_parse_suppresses_probe_container_type_errors(
    data_dir: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Test bootable-image probing does not emit error logs for unsupported probe candidates.

    BootableImage parsing probes multiple memory types. Some probe offsets may accidentally
    match an AHAB V1-like header pattern even for a V2-only family (mimx943). Those expected
    probe failures must not be logged at ERROR level.

    :param data_dir: Directory containing test data files.
    :param caplog: Pytest log capture fixture.
    """
    binary_path = os.path.join(
        data_dir,
        "bootable_image",
        "mimx943",
        "serial_downloader",
        "inputs",
        "mx943a0-ahab-container.img",
    )
    binary = bytearray(load_binary(binary_path))

    # Inject a minimal V1-like header pattern at 0x1000 to trigger a probe mismatch
    # for one of alternative memory type candidates while serial_downloader parsing remains valid.
    binary[0x1000:0x1010] = bytes.fromhex("00100087") + (b"\x00" * 12)

    with caplog.at_level(logging.ERROR, logger="spsdk.image.ahab.ahab_image"):
        bimg = BootableImage.parse(bytes(binary), family=FamilyRevision("mimx943"))

    assert bimg.mem_type.label == "serial_downloader"
    assert not any("does not support container type V1" in rec.message for rec in caplog.records)


@pytest.mark.skip(reason="not ready yet")
def test_nxpimage_ahab_keyblob_export(cli_runner: CliRunner, tmpdir: str, data_dir: str) -> None:
    """Test AHAB keyblob export functionality.

    Verifies that the 'ahab keyblob export' command correctly generates an encrypted
    keyblob binary from a YAML configuration file. Tests the complete keyblob generation
    process including key derivation, encryption, and binary output creation.

    :param cli_runner: CLI runner instance for executing nxpimage commands.
    :param tmpdir: Temporary directory for storing generated keyblob files.
    :param data_dir: Directory containing test data and configuration files.
    """
    with use_working_directory(data_dir):
        config_file = f"{data_dir}/ahab/keyblobs/key_template.yaml"
        output_file = f"{tmpdir}/ahab_blob.bin"

        cmd = f"-vv ahab keyblob export -c {config_file} -o {output_file} --force"
        result = cli_runner.invoke(nxpimage.main, cmd.split())

        assert result.exit_code == 0, f"Command failed with output: {result.output}"
        assert os.path.isfile(output_file), f"Output file not created: {output_file}"

        # Verify the output file has expected structure (header + encrypted data)
        keyblob_data = load_binary(output_file)
        assert len(keyblob_data) == 88, "Keyblob invalid size"

        fam = FamilyRevision("rt266x")
        parsed_blob = AhabBlobOffline.parse(keyblob_data, fam)  # Skip header for parsing
        assert parsed_blob is not None
        parsed_blob.verify().validate()


@pytest.mark.skip(reason="not ready yet")
def test_nxpimage_ahab_keyblob_export_reference(
    cli_runner: CliRunner, tmpdir: str, data_dir: str
) -> None:
    """Test AHAB keyblob export functionality.

    Verifies that the 'ahab keyblob export' command correctly generates an encrypted
    keyblob binary from a YAML configuration file. Tests the complete keyblob generation
    process including key derivation, encryption, and binary output creation.

    :param cli_runner: CLI runner instance for executing nxpimage commands.
    :param tmpdir: Temporary directory for storing generated keyblob files.
    :param data_dir: Directory containing test data and configuration files.
    """
    with use_working_directory(data_dir):
        config_file = f"{data_dir}/ahab/keyblobs/key_template_reference.yaml"
        output_file = f"{tmpdir}/ahab_blob.bin"
        reference_binary = f"{data_dir}/ahab/keyblobs/encrypted_blob_reference.bin"

        cmd = f"-vv ahab keyblob export -c {config_file} -o {output_file} --force"
        result = cli_runner.invoke(nxpimage.main, cmd.split())

        assert result.exit_code == 0, f"Command failed with output: {result.output}"
        assert os.path.isfile(output_file), f"Output file not created: {output_file}"

        # Verify the output file has expected structure (header + encrypted data)
        keyblob_data = load_binary(output_file)
        assert len(keyblob_data) == 88, "Keyblob invalid size"

        fam = FamilyRevision("rt266x")
        parsed_blob = AhabBlobOffline.parse(keyblob_data, fam)  # Skip header for parsing
        assert parsed_blob is not None
        parsed_blob.verify().validate()

        # compare that the file is same as reference
        compare_bin_files(reference_binary, keyblob_data)


@pytest.mark.skip(reason="not ready yet")
def test_nxpimage_ahab_keyblob_parse(cli_runner: CliRunner, tmpdir: str, data_dir: str) -> None:
    """Test AHAB keyblob parsing functionality.

    Verifies that the 'ahab keyblob parse' command correctly decrypts and parses
    an encrypted keyblob binary file using the provided configuration. Tests the
    complete keyblob decryption process and validates the extracted DEK.

    :param cli_runner: CLI runner instance for executing nxpimage commands.
    :param tmpdir: Temporary directory for storing parsed output files.
    :param data_dir: Directory containing test data files.
    """
    with use_working_directory(data_dir):
        keyblob_file = f"{data_dir}/ahab/keyblobs/encrypted_blob.bin"
        config_file = f"{data_dir}/ahab/keyblobs/key_template.yaml"
        output_dir = f"{tmpdir}/parsed"

        cmd = f"ahab keyblob parse -b {keyblob_file} -c {config_file} -o {output_dir}"
        result = cli_runner.invoke(nxpimage.main, cmd.split())

        assert result.exit_code == 0, f"Command failed with output: {result.output}"
        assert os.path.exists(output_dir), f"Output directory not created: {output_dir}"
        assert os.path.isdir(output_dir), f"Output path is not a directory: {output_dir}"

        # Verify DEK file was extracted
        dek_file = os.path.join(output_dir, "decrypted_dek.bin")
        if os.path.isfile(dek_file):
            dek_data = load_binary(dek_file)
            assert len(dek_data) in [16, 24, 32], f"Invalid DEK size: {len(dek_data)}"


@pytest.mark.parametrize(
    "family,config_file,input_binary,mem_type",
    [
        (
            "mimx9352",
            "ahab/container_sign_config.yaml",
            "ahab/test_img_for_sign.bin",
            "serial_downloader",
        ),
    ],
)
def test_nxpimage_ahab_sign_preserves_absent_fields(
    data_dir: str,
    family: str,
    config_file: str,
    input_binary: str,
    mem_type: str,
) -> None:
    """Test that AHAB signing preserves container fields absent from the signing config.

    When a field (e.g. sw_version, fuse_version) is not present in the signing
    configuration, signing must not overwrite the value that was in the existing
    container with a hard-coded default. Covers SPSDK-6570.

    :param data_dir: Directory containing test data files.
    :param family: Target NXP family name.
    :param config_file: Path to the signing configuration file (relative to data_dir).
    :param input_binary: Path to the input binary file (relative to data_dir).
    :param mem_type: Memory type label for bootable image parsing.
    """
    with use_working_directory(data_dir):
        binary_path = os.path.join(data_dir, input_binary)
        config_path = os.path.join(data_dir, config_file)

        # Load signing config and strip optional fields to simulate a minimal config
        sign_config = Config.create_from_file(config_path)
        for optional_field in ("fuse_version", "sw_version"):
            sign_config.pop(optional_field, None)

        # Parse original image, set a non-default sw_version on the OEM container
        # so we can tell whether it was preserved or reset to 0
        bimg = BootableImage.parse(load_binary(binary_path), family=FamilyRevision(family))
        for segment in bimg.segments:
            if isinstance(segment, SegmentAhab) and segment.ahab is not None:
                for container in segment.ahab.ahab_containers:
                    if container.flag_srk_set in (FlagsSrkSet.OEM, FlagsSrkSet.NONE):
                        container.sw_version = 7
                        container.fuse_version = 3

        # Export the modified image so ahab_sign_image can read it from disk
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tmp:
            tmp_path = tmp.name
            tmp.write(bimg.export())

        try:
            signed_data, _ = ahab_sign_image(tmp_path, sign_config, mem_type, 0)
        finally:
            os.unlink(tmp_path)

        # Verify that sw_version=7 and fuse_version=3 survived the signing step
        signed_bimg = BootableImage.parse(signed_data, family=FamilyRevision(family))
        for segment in signed_bimg.segments:
            if isinstance(segment, SegmentAhab) and segment.ahab is not None:
                for container in segment.ahab.ahab_containers:
                    if container.flag_srk_set in (FlagsSrkSet.OEM, FlagsSrkSet.NONE):
                        assert (
                            container.sw_version == 7
                        ), f"sw_version was overwritten: expected 7, got {container.sw_version}"
                        assert (
                            container.fuse_version == 3
                        ), f"fuse_version was overwritten: expected 3, got {container.fuse_version}"


def test_nxpimage_ahab_sign_warns_on_changed_container_settings(
    data_dir: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Test that AHAB signing warns when the signing config changes container settings.

    Changes of container flags or versions made by the signing configuration must be reported
    as warnings to be visible without verbose logging, while setting the SRK set of an unsigned
    container (the purpose of signing) must not be reported.

    :param data_dir: Directory containing test data files.
    :param caplog: Pytest log capture fixture.
    """
    with use_working_directory(data_dir):
        sign_config = Config.create_from_file(
            os.path.join(data_dir, "ahab", "container_sign_config.yaml")
        )
        binary_path = os.path.join(data_dir, "ahab", "test_img_for_sign.bin")
        # Align the SRK ID with the unsigned image to get a configuration without changes
        sign_config["used_srk_id"] = 1

        with caplog.at_level(logging.WARNING, logger="spsdk.image.ahab.utils"):
            ahab_sign_image(binary_path, sign_config, "flexspi_nor", 0)
        assert not [rec for rec in caplog.records if "changed settings" in rec.message]

        caplog.clear()
        sign_config["used_srk_id"] = 0
        sign_config["sw_version"] = 5
        with caplog.at_level(logging.WARNING, logger="spsdk.image.ahab.utils"):
            ahab_sign_image(binary_path, sign_config, "flexspi_nor", 0)
        warnings = [rec for rec in caplog.records if "changed settings" in rec.message]
        assert warnings
        assert all(rec.levelno == logging.WARNING for rec in warnings)
        assert "used_srk_id: 1 -> 0" in warnings[0].message
        assert "sw_version: 0 -> 5" in warnings[0].message
        assert "srk_set" not in warnings[0].message


@pytest.mark.skip(reason="not ready yet")
def test_nxpimage_ahab_keyblob_export_parse_roundtrip(
    cli_runner: CliRunner, tmpdir: str, data_dir: str
) -> None:
    """Test AHAB keyblob export and parse roundtrip functionality.

    Verifies that a keyblob can be exported and then parsed back, with the
    decrypted DEK matching the original DEK from the configuration. This tests
    the complete encryption and decryption cycle.

    :param cli_runner: CLI runner instance for executing nxpimage commands.
    :param tmpdir: Temporary directory for test output files.
    :param data_dir: Directory containing test data files.
    """
    with use_working_directory(data_dir):
        config_file = f"{data_dir}/ahab/keyblobs/key_template.yaml"
        exported_keyblob = f"{tmpdir}/exported_blob.bin"
        parsed_output = f"{tmpdir}/parsed_roundtrip"

        # Step 1: Export keyblob
        export_cmd = f"-vv ahab keyblob export -c {config_file} -o {exported_keyblob} --force"
        export_result = cli_runner.invoke(nxpimage.main, export_cmd.split())
        assert export_result.exit_code == 0, f"Export failed: {export_result.output}"
        assert os.path.isfile(exported_keyblob)

        # Step 2: Parse the exported keyblob
        parse_cmd = f"ahab keyblob parse -b {exported_keyblob} -c {config_file} -o {parsed_output}"
        parse_result = cli_runner.invoke(nxpimage.main, parse_cmd.split())
        assert parse_result.exit_code == 0, f"Parse failed: {parse_result.output}"

        # Step 3: Verify the roundtrip
        # Load original configuration to get original DEK

        original_config = Config.create_from_file(config_file)
        original_dek = original_config.load_symmetric_key("dek", expected_size=32)

        # Load decrypted DEK from parsed output
        dek_file = os.path.join(parsed_output, "decrypted_dek.bin")
        if os.path.isfile(dek_file):
            decrypted_dek = load_binary(dek_file)
            assert decrypted_dek == original_dek, "Decrypted DEK does not match original"


def test_nxpimage_ahab_parse_nxp_containers_as_binary(data_dir: str, tmpdir: str) -> None:
    """Test SPSDK-3746: NXP containers are extracted as binary_container by default.

    Verifies that when parsing an AHAB binary that contains NXP-signed containers
    (flag_srk_set == FlagsSrkSet.NXP), the default behavior (parse_nxp=False) extracts
    those containers to a ``binary_container`` file rather than fully parsing them.
    The OEM container must still be fully parsed.

    :param data_dir: Directory containing test data files.
    :param tmpdir: Temporary directory for test output files.
    """
    binary_path = os.path.join(data_dir, "ahab", "cntr_signed_ctcm_cm33.bin")
    original = load_binary(binary_path)
    ahab = AHABImage.parse(original, FamilyRevision("mimxrt1189"), "nor")
    ahab.verify().validate()

    # Default: parse_nxp=False — NXP container must become binary_container
    cfg = ahab.get_config(tmpdir, parse_nxp=False)
    containers = cfg["containers"]
    assert len(containers) == 2
    assert (
        "binary_container" in containers[0]
    ), "NXP container must be extracted as binary_container"
    assert "container" in containers[1], "OEM container must be fully parsed"

    nxp_bin_path = os.path.join(tmpdir, containers[0]["binary_container"]["path"])
    assert os.path.isfile(nxp_bin_path), "NXP binary file must be created"

    # The NXP binary must be re-parseable and contain the NXP container
    nxp_bin = load_binary(nxp_bin_path)
    ahab_nxp = AHABImage.parse(nxp_bin, FamilyRevision("mimxrt1189"), "nor")
    assert len(ahab_nxp.ahab_containers) == 1
    assert ahab_nxp.ahab_containers[0].flag_srk_set == FlagsSrkSet.NXP


@pytest.fixture
def iccs_ahab_binary(data_dir: str) -> bytes:
    """Build a synthetic ICCS-signed container with encrypted ELE data and no blob."""
    family = FamilyRevision("mimxrt2662")
    source = AHABImage(family, target_memory="standard")
    key_dir = os.path.abspath(os.path.join(data_dir, "..", "..", "_data", "keys", "ecc256"))
    container = AHABContainerV2.load_from_config(
        source.chip_config,
        Config(
            {
                "srk_set": "iccs",
                "signer": os.path.join(key_dir, "srk0_ecc256.pem"),
                "srk_table": {
                    "srk_array": [os.path.join(key_dir, f"srk{i}_ecc256.pub") for i in range(4)]
                },
                "images": [],
            }
        ),
        0,
    )
    container.image_array.append(
        container.IAE_TYPE(
            container.chip_config,
            image=bytes(range(256)) * 2,
            flags=container.IAE_TYPE.create_flags(
                6, 6, AHABSignHashAlgorithm.SHA256, is_encrypted=True
            ),
            image_iv=bytes(range(32)),
            already_encrypted_image=True,
        )
    )
    source.add_container(container)
    source.update_fields()
    source.verify().validate()
    return source.export()


@pytest.mark.parametrize("family", ["mimxrt2660", "mimxrt2662"])
def test_nxpimage_ahab_iccs_export_roundtrip(
    cli_runner: CliRunner, tmpdir: str, iccs_ahab_binary: bytes, family: str
) -> None:
    """Import encrypted ICCS firmware, append an OEM image, and preserve the signed binary."""
    firmware_path = os.path.join(tmpdir, "ele.bin")
    application_path = os.path.join(tmpdir, "app.bin")
    config_path = os.path.join(tmpdir, "config.yaml")
    output_path = os.path.join(tmpdir, "image.bin")
    write_file(iccs_ahab_binary, firmware_path, mode="wb")
    write_file(bytes(512), application_path, mode="wb")
    config = {
        "family": family,
        "target_memory": "standard",
        "output": output_path,
        "containers": [
            {"binary_container": {"path": firmware_path}},
            {
                "container": {
                    "srk_set": "none",
                    "images": [
                        {
                            "image_path": application_path,
                            "core_id": "cortex-m85",
                            "image_type": "executable",
                            "load_address": 0x22000000,
                            "entry_point": 0x22000000,
                        }
                    ],
                }
            },
        ],
    }
    write_file(yaml.safe_dump(config), config_path)
    cli_runner.invoke(nxpimage.main, ["ahab", "export", "-c", config_path])
    exported = load_binary(output_path)
    parsed = AHABImage.parse(exported, FamilyRevision(family), "standard")
    container = parsed.ahab_containers[0]
    assert len(parsed.ahab_containers) == 2
    assert container.flag_srk_set.label == "iccs"
    assert container.chip_config.srk_set.label == "iccs"
    assert container.signature_block and container.signature_block.blob is None
    assert container.export() == iccs_ahab_binary[: len(container.export())]
    assert container.image_array[0].image == bytes(range(256)) * 2
    verifier = parsed.verify()
    verifier.validate()
    assert "ICCS image cannot be decrypted" in str(verifier)
    assert parsed.post_export(tmpdir) == []

    parsed_config = parsed.get_config(tmpdir)
    assert "binary_container" in parsed_config["containers"][0]
    parsed_config.search_paths = [str(tmpdir)]
    rebuilt = AHABImage.load_from_config(parsed_config)
    rebuilt.update_fields()
    rebuilt.verify().validate()
    assert rebuilt.export() == exported
    full_config = parsed.get_config(tmpdir, parse_nxp=True)
    assert full_config["containers"][0]["container"]["srk_set"] == "iccs"


@pytest.mark.parametrize("corruption", ["signature", "payload", "missing_signature_block"])
def test_ahab_iccs_authenticity_is_verified(iccs_ahab_binary: bytes, corruption: str) -> None:
    """Allowing ICCS firmware without a blob must not bypass signature or image hash checks."""
    parsed = AHABImage.parse(iccs_ahab_binary, FamilyRevision("mimxrt2662"), "standard")
    container = parsed.ahab_containers[0]
    assert container.signature_block and container.signature_block.signature
    if corruption == "signature":
        signature = container.signature_block.signature
        signature.signature_data = (
            bytes([signature.signature_data[0] ^ 1]) + signature.signature_data[1:]
        )
    elif corruption == "payload":
        container.image_array[0].encrypted_image = bytes(512)
    else:
        container.signature_block = None
    assert parsed.verify().has_errors


def test_nxpimage_ahab_parse_nxp_containers_full_with_flag(data_dir: str, tmpdir: str) -> None:
    """Test SPSDK-3746: --parse-nxp flag enables full parsing of NXP containers.

    Verifies that when parse_nxp=True, all containers including NXP-signed ones are
    fully parsed as ``container`` entries (not binary_container).

    :param data_dir: Directory containing test data files.
    :param tmpdir: Temporary directory for test output files.
    """
    binary_path = os.path.join(data_dir, "ahab", "cntr_signed_ctcm_cm33.bin")
    original = load_binary(binary_path)
    ahab = AHABImage.parse(original, FamilyRevision("mimxrt1189"), "nor")
    ahab.verify().validate()

    # parse_nxp=True — all containers must be fully parsed
    cfg = ahab.get_config(tmpdir, parse_nxp=True)
    containers = cfg["containers"]
    assert len(containers) == 2
    assert all("container" in c for c in containers), "All containers must be fully parsed"
    assert not any("binary_container" in c for c in containers)


def test_nxpimage_ahab_parse_nxp_cli_default(
    cli_runner: CliRunner, data_dir: str, tmpdir: str
) -> None:
    """Test SPSDK-3746: CLI 'ahab parse' without --parse-nxp extracts NXP as binary_container.

    Runs the CLI command without the --parse-nxp flag and checks that the output config
    YAML contains a binary_container entry for the NXP container.

    :param cli_runner: CLI runner instance for executing nxpimage commands.
    :param data_dir: Directory containing test data files.
    :param tmpdir: Temporary directory for test output files.
    """
    with use_working_directory(data_dir):
        cmd = f"ahab parse -f mimxrt1189 -b ahab/cntr_signed_ctcm_cm33.bin -o {tmpdir}/parsed"
        cli_runner.invoke(nxpimage.main, cmd.split())

        config_path = os.path.join(tmpdir, "parsed", "parsed_config.yaml")
        assert os.path.isfile(config_path)
        config_text = load_text(config_path)
        assert "binary_container" in config_text, "NXP container must appear as binary_container"
        assert os.path.isfile(os.path.join(tmpdir, "parsed", "ahab_nxp_containers_0.bin"))


def test_nxpimage_ahab_parse_nxp_cli_with_flag(
    cli_runner: CliRunner, data_dir: str, tmpdir: str
) -> None:
    """Test SPSDK-3746: CLI 'ahab parse --parse-nxp' fully parses NXP containers.

    Runs the CLI command with the --parse-nxp flag and checks that the output config
    YAML contains only regular container entries (no binary_container).

    :param cli_runner: CLI runner instance for executing nxpimage commands.
    :param data_dir: Directory containing test data files.
    :param tmpdir: Temporary directory for test output files.
    """
    with use_working_directory(data_dir):
        cmd = f"ahab parse -f mimxrt1189 -b ahab/cntr_signed_ctcm_cm33.bin -o {tmpdir}/parsed --parse-nxp"
        cli_runner.invoke(nxpimage.main, cmd.split())

        config_path = os.path.join(tmpdir, "parsed", "parsed_config.yaml")
        assert os.path.isfile(config_path)
        config_text = load_text(config_path)
        assert "binary_container" not in config_text, "No binary_container with --parse-nxp"


def test_nxpimage_ahab_parse_nxp_roundtrip(data_dir: str, tmpdir: str) -> None:
    """Test SPSDK-3746: Full roundtrip parse → binary_container config → reload → export == original.

    Verifies that an AHAB image containing an NXP-signed container (goes to binary_container)
    and an unsigned OEM container (srk_set=none, no signing keys needed) can be fully
    reconstructed from the parsed config. This is the primary use case: the user makes a
    small change to the unsigned OEM container while the NXP container is preserved as-is.

    The test uses test_img_for_sign.bin which contains:
    - Container 0: NXP-signed (extracted as binary_container)
    - Container 1: unsigned (srk_set=none, can be rebuilt without keys)

    The file is a full flash image; only the AHAB portion (= len(recreated)) is compared.

    :param data_dir: Directory containing test data files.
    :param tmpdir: Temporary directory for test output files.
    """
    binary_path = os.path.join(data_dir, "ahab", "test_img_for_sign.bin")
    original = load_binary(binary_path)
    ahab = AHABImage.parse(original, FamilyRevision("mimxrt1189"), "nor")
    ahab.verify().validate()

    # Verify the containers are NXP + unsigned (no keys needed)
    assert ahab.ahab_containers[0].flag_srk_set == FlagsSrkSet.NXP
    assert ahab.ahab_containers[1].flag_srk_set == FlagsSrkSet.NONE

    # Parse to config with binary_container for NXP
    yaml_str = ahab.get_config_yaml(tmpdir, parse_nxp=False)
    config_path = os.path.join(tmpdir, "config.yaml")
    write_file(yaml_str, config_path)

    # Reload from config (no keys needed — NXP is binary_container, OEM is unsigned)
    cfg = Config.create_from_file(config_path)
    ahab2 = AHABImage.load_from_config(cfg)
    ahab2.update_fields()
    ahab2.verify().validate()
    recreated = ahab2.export()

    # The recreated binary must match the original AHAB portion exactly
    ahab_size = len(recreated)
    assert original[:ahab_size] == recreated, "Roundtrip mismatch: AHAB portion differs"


def test_nxpimage_ahab_load_binary_container_with_v1_for_v2(tmpdir: str) -> None:
    """Test loading a binary container containing V2 and V1-for-V2 containers.

    :param tmpdir: Temporary directory path.
    """
    family = FamilyRevision("mimx943", "a1")
    source = AHABImage(family=family, target_memory="standard")
    container_config = Config(
        {
            "srk_set": "none",
            "fuse_version": 0,
            "sw_version": 0,
            "images": [],
        }
    )
    containers = [
        AHABContainerV2.load_from_config(source.chip_config, container_config, 0),
        AHABContainerV1forV2.load_from_config(source.chip_config, container_config, 1),
    ]

    binary = bytearray(AHABContainerV1forV2.CONTAINER_SIZE + len(containers[1]))
    for index, container in enumerate(containers):
        container.update_fields()
        container_offset = container.get_container_offset(index)
        container_binary = container.export()
        binary[container_offset : container_offset + len(container_binary)] = container_binary

    binary_path = os.path.join(tmpdir, "mixed_nxp_containers.bin")
    write_file(binary, binary_path, mode="wb")
    config = Config(
        {
            "family": family.name,
            "revision": family.revision,
            "target_memory": "standard",
            "containers": [{"binary_container": {"path": binary_path}}],
        }
    )

    loaded = AHABImage.load_from_config(config)

    assert [type(container) for container in loaded.ahab_containers] == [
        AHABContainerV2,
        AHABContainerV1forV2,
    ]
    assert [container.chip_config.container_offset for container in loaded.ahab_containers] == [
        0,
        0x4000,
    ]


ELF_MAGIC = b"\x7fELF"


def test_nxpimage_ahab_export_elf(cli_runner: CliRunner, tmpdir: str, data_dir: str) -> None:
    """Test AHAB export produces a valid ELF file when output_format is 'elf'.

    Writes a patched AHAB config with ``output_format: elf`` alongside the original
    config so relative image paths resolve correctly, then verifies ELF magic bytes.

    :param cli_runner: CLI test runner.
    :param tmpdir: Temporary directory for output.
    :param data_dir: Base test data directory.
    """
    src_config = os.path.join(data_dir, "ahab", "config_ctcm.yaml")
    out_file = os.path.join(tmpdir, "ahab_out.elf")

    with open(src_config, encoding="utf-8") as f:
        content = f.read()
    # Replace relative output name with absolute path and inject format
    patched = content.replace("cntr_ctcm_cm33_img.bin", out_file.replace("\\", "/"))
    patched += "\noutput_format: elf\n"

    # Write patched config next to original so relative image_path resolves
    patched_config = os.path.join(data_dir, "ahab", "_config_elf_tmp.yaml")
    try:
        with open(patched_config, "w", encoding="utf-8") as f:
            f.write(patched)
        with use_working_directory(data_dir):
            cli_runner.invoke(nxpimage.main, ["ahab", "export", "-c", patched_config])
    finally:
        if os.path.isfile(patched_config):
            os.remove(patched_config)

    assert os.path.isfile(out_file)
    with open(out_file, "rb") as f:
        assert f.read(4) == ELF_MAGIC


def test_nxpimage_ahab_export_elf_patch_fallback(
    cli_runner: CliRunner, tmpdir: str, data_dir: str
) -> None:
    """Test AHAB ELF_PATCH falls back to plain ELF when image_path is not an ELF.

    The AHAB config has a BIN file as image_path. ELF_PATCH should detect this,
    warn, and fall back to a plain section-less ELF.

    :param cli_runner: CLI test runner.
    :param tmpdir: Temporary directory for output.
    :param data_dir: Base test data directory.
    """
    src_config = os.path.join(data_dir, "ahab", "config_ctcm.yaml")
    out_file = os.path.join(tmpdir, "ahab_patch.elf")

    with open(src_config, encoding="utf-8") as f:
        content = f.read()
    patched = content.replace("cntr_ctcm_cm33_img.bin", out_file.replace("\\", "/"))
    patched += "\noutput_format: elf_patch\n"

    patched_config = os.path.join(data_dir, "ahab", "_config_elf_patch_tmp.yaml")
    try:
        with open(patched_config, "w", encoding="utf-8") as f:
            f.write(patched)
        with use_working_directory(data_dir):
            cli_runner.invoke(nxpimage.main, ["ahab", "export", "-c", patched_config])
    finally:
        if os.path.isfile(patched_config):
            os.remove(patched_config)

    assert os.path.isfile(out_file)
    with open(out_file, "rb") as f:
        assert f.read(4) == ELF_MAGIC


def test_find_ahab_source_elf_returns_none_for_bin(data_dir: str) -> None:
    """Test _find_ahab_source_elf returns the resolved path for an existing BIN image_path.

    The BIN file is not a valid ELF, but _find_ahab_source_elf only resolves the path.
    The ELF magic check happens inside _save_elf. This test verifies the helper
    correctly resolves an existing file path.

    :param data_dir: Base test data directory.
    """
    from spsdk.apps.nxpimage_apps.nxpimage_ahab import _find_ahab_source_elf
    from spsdk.utils.config import Config

    config_path = os.path.join(data_dir, "ahab", "config_ctcm.yaml")
    with use_working_directory(data_dir):
        config = Config.create_from_file(config_path)
        result = _find_ahab_source_elf(config)
    # The image_path is a BIN file which exists → returns resolved path (not None)
    assert result is not None
    assert os.path.isfile(result)


def test_nxpimage_ahab_export_elf_patch_with_elf_input(
    cli_runner: CliRunner, tmpdir: str, data_dir: str
) -> None:
    """Test AHAB ELF_PATCH with an actual ELF as image_path (non-fallback path).

    Patches the AHAB config so the first container's first image_path points to
    keil.elf instead of the default BIN file, then exports with output_format:
    elf_patch.  Because keil.elf is a valid ELF, the real ELF_PATCH code path
    executes and the output must be at least as large as keil.elf itself.

    :param cli_runner: CLI test runner.
    :param tmpdir: Temporary directory for output.
    :param data_dir: Base test data directory.
    """
    keil_elf = os.path.join(data_dir, "utils", "binary", "convert", "keil.elf")
    src_config = os.path.join(data_dir, "ahab", "config_ctcm.yaml")
    out_file = os.path.join(tmpdir, "ahab_elf_patch.elf")

    with open(src_config, encoding="utf-8") as f:
        content = f.read()
    # Replace output path with absolute path so the file lands in tmpdir
    patched = content.replace("cntr_ctcm_cm33_img.bin", out_file.replace("\\", "/"))
    # Replace the first image_path value (ctcm_cm33_img.bin) with keil.elf
    patched = patched.replace(
        r".\ahab\ctcm_cm33_img.bin",
        keil_elf.replace("\\", "/"),
    )
    patched += "\noutput_format: elf_patch\n"

    patched_config = os.path.join(data_dir, "ahab", "_config_elf_patch_elf_input_tmp.yaml")
    try:
        with open(patched_config, "w", encoding="utf-8") as f:
            f.write(patched)
        with use_working_directory(data_dir):
            cli_runner.invoke(nxpimage.main, ["ahab", "export", "-c", patched_config])
    finally:
        if os.path.isfile(patched_config):
            os.remove(patched_config)

    assert os.path.isfile(out_file)
    with open(out_file, "rb") as f:
        assert f.read(4) == ELF_MAGIC
    # Real patch preserves the source ELF and appends container data → output ≥ source size
    assert os.path.getsize(out_file) >= os.path.getsize(keil_elf)
