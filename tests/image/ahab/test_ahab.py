#!/usr/bin/env python
#
# Copyright 2021-2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""SPSDK AHAB container testing module.

This module provides comprehensive test cases for AHAB (Advanced High Assurance Boot)
container functionality, including validation, parsing, and error handling of AHAB
components used in secure boot processes.
"""

import copy
import os
from typing import Any, cast

import pytest

from spsdk.crypto.hash import EnumHashAlgorithm, get_hash
from spsdk.ele.ele_message import KeyBlobEncryptionAlgorithm
from spsdk.exceptions import SPSDKError, SPSDKLengthError, SPSDKValueError, SPSDKVerificationError
from spsdk.image.ahab.ahab_abstract_interfaces import HeaderContainer
from spsdk.image.ahab.ahab_blob import AhabBlob
from spsdk.image.ahab.ahab_certificate import AhabCertificate
from spsdk.image.ahab.ahab_container import AHABContainer, AHABContainerV2
from spsdk.image.ahab.ahab_data import (
    AhabChipContainerConfig,
    AHABSignAlgorithm,
    AHABSignHashAlgorithm,
    AHABTags,
    create_chip_config,
)
from spsdk.image.ahab.ahab_iae import ImageArrayEntry, ImageArrayEntryTemplates, ImageArrayEntryV2
from spsdk.image.ahab.ahab_image import AHABImage
from spsdk.image.ahab.ahab_sign_block import SignatureBlock
from spsdk.image.ahab.ahab_signature import ContainerSignature
from spsdk.image.ahab.ahab_srk import SRKRecord, SRKTable
from spsdk.utils.config import Config
from spsdk.utils.database import DatabaseManager
from spsdk.utils.family import FamilyRevision, get_db
from spsdk.utils.misc import extend_block, write_file
from spsdk.utils.verifier import Verifier, VerifierResult


@pytest.fixture
def container_head() -> HeaderContainer:
    """Create test container header instance.

    Creates a test implementation of HeaderContainer with predefined TAG, VERSION,
    and length values for testing purposes.

    :return: Test container header instance with tag=0x01, length=0x02, version=0x03.
    """

    class TestContainerHeader(HeaderContainer):
        """Test container header for AHAB testing purposes.

        This class extends HeaderContainer to provide a concrete implementation
        used in AHAB (Advanced High Assurance Boot) unit tests with predefined
        TAG and VERSION values.

        :cvar TAG: Container tag identifier (0x01).
        :cvar VERSION: Container version identifier (0x03).
        """

        TAG = 0x01
        VERSION = 0x03

        def __len__(self) -> int:
            """Get the length of the object.

            Returns the fixed length value of 2 for this AHAB object.

            :return: The length value as integer (always 2).
            """
            return 2

    return TestContainerHeader(tag=0x01, length=0x02, version=0x03)


@pytest.fixture(scope="function")
def srk_record() -> SRKRecord:
    """Create a test SRK record with predefined values.

    This function creates an SRKRecord instance with fixed test parameters including
    RSA signing algorithm, SHA256 hash type, and predefined crypto parameters.

    :return: SRKRecord instance configured for testing purposes.
    """
    return SRKRecord(
        signing_algorithm=AHABSignAlgorithm.from_label("rsa"),
        hash_type=cast(AHABSignHashAlgorithm, EnumHashAlgorithm.SHA256),
        key_size=0x05,
        srk_flags=0,
        crypto_params=bytes.fromhex(5 * "5511") + bytes.fromhex(10 * "aabb"),
    )


@pytest.fixture(scope="function")
def srk_table(request: Any) -> SRKTable:
    """Create SRK table fixture for testing.

    Creates a test fixture that returns an SRKTable instance populated with four
    identical SRK records for use in AHAB testing scenarios.

    :param request: Pytest fixture request object used to access other fixtures.
    :return: SRKTable instance containing four SRK records.
    """
    srk_record = request.getfixturevalue("srk_record")
    srk_table = SRKTable(srk_records=[srk_record, srk_record, srk_record, srk_record])
    return srk_table


@pytest.fixture(scope="function")
def container_signature() -> ContainerSignature:
    """Create a test container signature instance.

    This function creates a ContainerSignature object with predefined test data
    for use in unit tests and testing scenarios.

    :return: ContainerSignature instance with test signature data.
    """
    return ContainerSignature(
        signature_data=bytes.fromhex(20 * "11223344"),
    )


@pytest.fixture(scope="function")
def certificate(request: Any) -> AhabCertificate:
    """Create AHAB certificate fixture for testing.

    This fixture creates an AhabCertificate instance with predefined test values
    including family revision, permissions, UUID, and SRK record for use in
    AHAB-related unit tests.

    :param request: Pytest request object providing access to test fixtures.
    :return: Configured AhabCertificate instance for testing.
    """
    srk_record = request.getfixturevalue("srk_record")
    return AhabCertificate(
        family=FamilyRevision("mimxrt1189"),
        permissions=0x00,
        uuid=bytes.fromhex(16 * "33"),
        public_key_0=srk_record,
    )


@pytest.fixture(scope="function")
def blob() -> AhabBlob:
    """Create test AHAB blob instance.

    Creates a test AhabBlob object with predefined test values for use in unit tests.
    The blob is configured with standard test flags, size, and a DEK keyblob filled
    with test data.

    :return: AhabBlob instance configured for testing.
    """
    return AhabBlob(
        flags=0x80,
        size=0x20,
        dek_keyblob=bytes.fromhex(80 * "23"),
    )


@pytest.fixture(scope="function")
def signature_block(request: Any) -> SignatureBlock:
    """Create a SignatureBlock fixture for AHAB testing.

    This fixture creates a SignatureBlock instance with all necessary components
    including SRK table, container signature, certificate, and blob for testing
    AHAB (Advanced High Assurance Boot) functionality.

    :param request: Pytest request object providing access to other fixtures.
    :return: Configured SignatureBlock instance for testing.
    """
    srk_table = request.getfixturevalue("srk_table")
    container_signature = request.getfixturevalue("container_signature")
    certificate = request.getfixturevalue("certificate")
    blob = request.getfixturevalue("blob")

    return SignatureBlock(
        chip_config=AhabChipContainerConfig(
            base=create_chip_config(family=FamilyRevision("mimxrt1189"))
        ),
        srk_assets=srk_table,
        container_signature=container_signature,
        certificate=certificate,
        blob=blob,
    )


@pytest.fixture(scope="function")
def image_entry() -> ImageArrayEntry:
    """Create test ImageArrayEntry instance for AHAB testing.

    This method creates a pre-configured ImageArrayEntry object with test data
    suitable for AHAB (Advanced High Assurance Boot) unit testing. The entry
    includes a chip configuration for mimxrt1189 family, dummy image data,
    and various security-related parameters.

    :return: Configured ImageArrayEntry instance with test data for AHAB testing.
    """
    return ImageArrayEntry(
        chip_config=AhabChipContainerConfig(
            base=create_chip_config(family=FamilyRevision("mimxrt1189"))
        ),
        image=bytes.fromhex(1024 * "22"),
        image_offset=0x000001F8,
        load_address=0x00000000_00000000,
        entry_point=0x00000000_00000000,
        flags=0x00000003,
        image_meta_data=0x00,
        image_hash=bytes.fromhex(32 * "11" + 32 * "00"),
        image_iv=bytes.fromhex(32 * "55"),
    )


@pytest.fixture(scope="function")
def image_array(request: Any) -> list[ImageArrayEntry]:
    """Get image array fixture for testing.

    Creates a list containing a single image entry fixture for use in AHAB tests.

    :param request: Pytest request object used to access other fixtures.
    :return: List containing one ImageArrayEntry object for testing purposes.
    """
    image_entry = request.getfixturevalue("image_entry")

    image_array = []
    image_array.append(image_entry)
    return image_array


@pytest.fixture(scope="function")
def ahab_container(request: Any) -> AHABContainer:
    """Create AHAB container fixture for testing.

    This fixture creates an AHABContainer instance with predefined configuration
    for MIMXRT1189 family, including image array and signature block from other fixtures.

    :param request: Pytest request object used to access other fixtures.
    :return: Configured AHABContainer instance for testing.
    """
    image_array = request.getfixturevalue("image_array")
    signature_block = request.getfixturevalue("signature_block")
    return AHABContainer(
        chip_config=create_chip_config(family=FamilyRevision("mimxrt1189")),
        flags=0x00000000,
        fuse_version=0x00,
        sw_version=0x0001,
        image_array=image_array,
        signature_block=signature_block,
    )


@pytest.fixture(scope="function")
def ahab_image(request: Any) -> AHABImage:
    """Create AHAB image fixture for testing.

    This fixture creates an AHABImage instance with a predefined family revision
    and container configuration for use in AHAB-related tests.

    :param request: Pytest request object used to access other fixtures.
    :return: Configured AHABImage instance for testing.
    """
    return AHABImage(
        family=FamilyRevision("mimxrt1189"),
        ahab_containers=[request.getfixturevalue("ahab_container")],
    )


def test_image_array_entry_load_from_config_with_gap_after_image_file(tmp_path: Any) -> None:
    """Test ImageArrayEntry loads optional gap_after_image_file payload."""
    image_path = tmp_path / "image.bin"
    gap_path = tmp_path / "gap.bin"
    write_file(bytes.fromhex("AA55AA55"), str(image_path), mode="wb")
    write_file(bytes.fromhex("11223344"), str(gap_path), mode="wb")

    cfg = Config(
        {
            "image_path": str(image_path),
            "core_id": "cortex-m33",
            "gap_after_image": 16,
            "gap_after_image_file": str(gap_path),
        }
    )
    chip_config = AhabChipContainerConfig(
        base=create_chip_config(family=FamilyRevision("mimxrt1189"))
    )

    image_entry = ImageArrayEntry.load_from_config(chip_config, cfg)

    assert image_entry.gap_after_image == 16
    assert os.path.normpath(image_entry.gap_after_image_file or "") == os.path.normpath(
        str(gap_path)
    )
    assert image_entry.gap_after_image_binary == bytes.fromhex("11223344")


def test_image_array_entry_load_from_config_rejects_oversized_gap_after_image_file(
    tmp_path: Any,
) -> None:
    """Test ImageArrayEntry rejects gap_after_image_file larger than reserved gap."""
    image_path = tmp_path / "image.bin"
    gap_path = tmp_path / "gap.bin"
    write_file(bytes.fromhex("AA55AA55"), str(image_path), mode="wb")
    write_file(bytes(range(8)), str(gap_path), mode="wb")

    cfg = Config(
        {
            "image_path": str(image_path),
            "core_id": "cortex-m33",
            "gap_after_image": 4,
            "gap_after_image_file": str(gap_path),
        }
    )
    chip_config = AhabChipContainerConfig(
        base=create_chip_config(family=FamilyRevision("mimxrt1189"))
    )

    with pytest.raises(SPSDKValueError, match="gap_after_image"):
        ImageArrayEntry.load_from_config(chip_config, cfg)


def test_image_array_entry_serial_downloader_nonzero_offset_warns(caplog: Any) -> None:
    """A nonzero image_offset in serial_downloader mode is ignored with a warning (SPSDK-7169)."""
    import logging

    cfg = Config({"core_id": "cortex-m33", "image_offset": "0x1000"})
    chip_config = AhabChipContainerConfig(
        base=create_chip_config(
            family=FamilyRevision("mimxrt1189"), target_memory="serial_downloader"
        )
    )

    with caplog.at_level(logging.WARNING, logger="spsdk.image.ahab.ahab_iae"):
        image_entry = ImageArrayEntry.load_from_config(chip_config, cfg)

    assert image_entry.image_offset == 0
    assert "image_offset" in caplog.text
    assert "serial_downloader" in caplog.text


@pytest.mark.parametrize(
    "config_dict",
    [
        {"core_id": "cortex-m33"},
        {"core_id": "cortex-m33", "image_offset": 0},
        {"core_id": "cortex-m33", "image_offset": "0x0"},
    ],
)
def test_image_array_entry_serial_downloader_zero_offset_no_warning(
    caplog: Any, config_dict: dict
) -> None:
    """No warning is logged when image_offset is 0 (or omitted) in serial_downloader mode."""
    import logging

    cfg = Config(config_dict)
    chip_config = AhabChipContainerConfig(
        base=create_chip_config(
            family=FamilyRevision("mimxrt1189"), target_memory="serial_downloader"
        )
    )

    with caplog.at_level(logging.WARNING, logger="spsdk.image.ahab.ahab_iae"):
        image_entry = ImageArrayEntry.load_from_config(chip_config, cfg)

    assert image_entry.image_offset == 0
    assert "image_offset" not in caplog.text


def test_image_array_entry_standard_memory_respects_nonzero_offset(caplog: Any) -> None:
    """A nonzero image_offset is respected (not ignored/warned) outside serial_downloader mode."""
    import logging

    cfg = Config({"core_id": "cortex-m33", "image_offset": "0x1000"})
    chip_config = AhabChipContainerConfig(
        base=create_chip_config(family=FamilyRevision("mimxrt1189"), target_memory="standard")
    )

    with caplog.at_level(logging.WARNING, logger="spsdk.image.ahab.ahab_iae"):
        image_entry = ImageArrayEntry.load_from_config(chip_config, cfg)

    assert image_entry.image_offset == 0x1000
    assert "image_offset" not in caplog.text


def test_container_head_compare(container_head: HeaderContainer) -> None:
    """Test HeaderContainer class equality comparison functionality.

    Verifies that the HeaderContainer comparison operators work correctly by testing
    equality between identical containers and inequality when container properties
    are modified.

    :param container_head: HeaderContainer instance to test comparison operations on.
    """
    container_head2 = copy.copy(container_head)

    assert container_head2 == container_head
    container_head2.tag = 0
    assert container_head2 != container_head
    assert container_head != 1


def test_container_head_validate(container_head: HeaderContainer) -> None:
    """Test HeaderContainer class validate function.

    This test verifies that the HeaderContainer validation works correctly
    for valid headers and properly raises SPSDKVerificationError when
    header fields are invalid (None tag, zero length, None version).

    :param container_head: HeaderContainer instance to test validation on.
    :raises SPSDKVerificationError: When header validation fails due to invalid fields.
    """

    container_head.verify_header().validate()

    container_head.tag = None  # type: ignore
    with pytest.raises(SPSDKVerificationError):
        container_head.verify_header().validate()
    container_head.tag = 0x01

    container_head.length = 0
    with pytest.raises(SPSDKVerificationError):
        container_head.verify_header().validate()
    container_head.length = 0x01

    container_head.version = None  # type: ignore
    with pytest.raises(SPSDKVerificationError):
        container_head.verify_header().validate()
    container_head.version = 0x01


def test_container_head_verify_parsed_header_without_parsed_data(
    container_head: HeaderContainer,
) -> None:
    """Test that configured headers do not report missing parsed data as a warning."""
    verifier = container_head.verify_parsed_header()

    assert verifier.result.label == "Succeeded"
    assert "Not included" not in str(verifier)


def test_container_head_fixed_length(container_head: HeaderContainer) -> None:
    """Test HeaderContainer fixed input length validation functionality.

    Validates that the HeaderContainer correctly checks input data length against
    its fixed length property. Tests both valid length scenarios and invalid
    length scenarios that should raise verification errors.

    :param container_head: HeaderContainer instance to test length validation on
    :raises SPSDKVerificationError: When input data length doesn't match expected fixed length
    """
    data = bytes(container_head.fixed_length())
    container_head._check_fixed_input_length(data).validate()
    container_head.length += 1
    with pytest.raises(SPSDKVerificationError):
        container_head._check_fixed_input_length(bytes(3)).validate()


def test_rt2660_parallel_verification_config() -> None:
    """Test RT2660 parallel verification configuration and flag loading."""
    chip_config = AhabChipContainerConfig(base=create_chip_config(FamilyRevision("mimxrt2662")))
    container = AHABContainerV2(chip_config=chip_config.base)

    container._load_from_config_flags(Config({"parallel_verification": "enabled"}))

    assert container.flag_parallel_verification == AHABContainerV2.FlagsParallelVerification.Enabled
    assert container.flags == 1 << AHABContainerV2.FLAGS_PARALLEL_VERIFICATION_OFFSET
    flags_config = container._create_flags_config()
    assert flags_config["parallel_verification"] == "enabled"
    assert "fast_boot" not in flags_config

    with pytest.raises(SPSDKValueError, match="parallel_verification"):
        container._load_from_config_flags(Config({"fast_boot": "hash_and_copy"}))


@pytest.mark.parametrize("family", ["mimxrt2660", "mimxrt2662"])
@pytest.mark.parametrize(
    "srk_tag,srk_label", [(0, "none"), (1, "nxp"), (2, "oem"), (3, "dev"), (4, "iccs")]
)
def test_rt2660_srk_set_flags(family: str, srk_tag: int, srk_label: str) -> None:
    """Decode and configure chip-specific SRK sets without losing adjacent flag fields."""
    flags = srk_tag | (3 << 4) | (2 << 8) | (1 << 16)
    container = AHABContainerV2(create_chip_config(FamilyRevision(family)), flags=flags)

    assert container.flag_srk_set.label == srk_label
    assert container.chip_config.srk_set.label == srk_label
    assert container._create_flags_config()["srk_set"] == srk_label
    container._load_from_config_flags(Config({}))
    assert container.flags == flags

    container._load_from_config_flags(Config({"srk_set": "iccs"}))
    assert container.flags == (flags & ~0xF) | 4
    assert container.chip_config.srk_set.label == "iccs"
    container._load_from_config_flags(Config({"srk_set": "oem"}))
    assert container.flags == (flags & ~0xF) | 2
    assert container.chip_config.srk_set.label == "oem"


@pytest.mark.parametrize("srk_tag", [0, 1, 2])
def test_ahab_v1_srk_set_flags(srk_tag: int) -> None:
    """Keep the legacy two-bit SRK field and reserved bits unchanged for V1."""
    flags = srk_tag | 0xC | (3 << 4)
    container = AHABContainer(create_chip_config(FamilyRevision("mimxrt1189")), flags=flags)
    assert container.flag_srk_set.tag == srk_tag
    container._load_from_config_flags(Config({}))
    assert container.flags == flags


@pytest.mark.parametrize(
    "family,expected_core_ids",
    [
        ("mimxrt1181", ["CORTEX_M33", "ELE"]),
        ("mimxrt1182", ["CORTEX_M33", "ELE"]),
        ("mimxrt1189", ["CORTEX_M33", "CORTEX_M7", "ELE"]),
    ],
)
def test_ahab_core_ids_rt118x(family: str, expected_core_ids: list[str]) -> None:
    """mimxrt1181/mimxrt1182 are single application-core variants (no Cortex-M7).

    mimxrt1181 aliases mimxrt1182, which in turn aliases mimxrt1189 and overrides
    the inherited ``ahab.core_ids`` (via ``__replace__: true``) to drop the
    Cortex-M7 core that is only present on mimxrt1189 (SPSDK-7168).
    """
    db = get_db(FamilyRevision(family))
    core_ids = db.get_dict(DatabaseManager.AHAB, "core_ids")
    assert list(core_ids) == expected_core_ids


@pytest.mark.parametrize("srk_set", ["oem", "none"])
def test_rt2660_encrypted_image_requires_blob(srk_set: str) -> None:
    """Encrypted OEM and unsigned images must still report a missing blob."""
    container = AHABContainerV2(create_chip_config(FamilyRevision("mimxrt2662")))
    container.set_flags(srk_set)
    container.image_array.append(
        container.IAE_TYPE(
            container.chip_config,
            image=bytes(512),
            flags=container.IAE_TYPE.create_flags(
                3, 1, AHABSignHashAlgorithm.SHA256, is_encrypted=True
            ),
            image_iv=bytes(32),
            already_encrypted_image=True,
        )
    )
    container.update_fields()
    verifier = container.verify()
    assert verifier.has_errors
    assert "Missing Blob container" in str(verifier)


def test_rt2660_ahab_schema_uses_parallel_verification() -> None:
    """Test RT2660 AHAB schema exposes parallel verification instead of fast boot."""
    schema = AHABImage.get_validation_schemas(FamilyRevision("mimxrt2662"))[1]
    properties = schema["properties"]["containers"]["items"]["oneOf"][1]["properties"]["container"][
        "properties"
    ]

    assert "parallel_verification" in properties
    assert "fast_boot" not in properties


def test_container_head_parse() -> None:
    """Test HeaderContainer class head parsing functionality.

    Verifies that the parse_head method correctly extracts tag, length, and version
    from binary data, and properly raises SPSDKLengthError for insufficient data.

    :raises SPSDKLengthError: When input data is too short to parse.
    """
    data = b"\x03\x78\x56\x01"
    tag, length, version = HeaderContainer.parse_head(data)
    assert tag == 0x01 and length == 0x5678 and version == 0x03

    with pytest.raises(SPSDKLengthError):
        HeaderContainer.parse_head(b"\x00")


def test_container_head_check_head() -> None:
    """Test HeaderContainer class check_container_head method functionality.

    This test verifies that the check_container_head method correctly validates
    container headers against expected tag, length, and version values. It tests
    both single tag and multiple tag scenarios, as well as validation failure
    cases for mismatched tag, version, and length values.

    :raises SPSDKVerificationError: When container head validation fails due to
        mismatched tag, version, or length values.
    """

    class TestHeadContainer(HeaderContainer):
        """Test implementation of AHAB Header Container.

        This class extends HeaderContainer to provide a concrete implementation
        for testing AHAB (Advanced High Assurance Boot) container functionality
        with predefined tag and version values.

        :cvar TAG: Container tag identifier for test instances.
        :cvar VERSION: Container version number for test instances.
        """

        TAG = 0x01
        VERSION = 0x03

    TestHeadContainer(tag=0x01, length=0x05, version=0x03).check_container_head(
        b"\x03\x05\x00\x01\x99"
    ).validate()

    class TestHeadContainer2(HeaderContainer):
        """Test header container for AHAB image testing.

        This class extends HeaderContainer to provide a specific test implementation
        with predefined TAG and VERSION values for AHAB (Advanced High Assurance Boot)
        image testing scenarios.

        :cvar TAG: Container tag identifier for test header container.
        :cvar VERSION: Version number for test header container format.
        """

        TAG: list[int] = [0x01, 0x06]  # noqa: RUF012
        VERSION = 0x03

    TestHeadContainer2(tag=0x01, length=0x05, version=0x03).check_container_head(
        b"\x03\x05\x00\x01\x99"
    ).validate()

    head = TestHeadContainer(tag=0x01, length=0x05, version=0x03)

    with pytest.raises(SPSDKVerificationError):
        head.check_container_head(b"\x03\x05\x00\x10\x99").validate()

    with pytest.raises(SPSDKVerificationError):
        head.check_container_head(b"\x04\x05\x00\x01\x99").validate()

    with pytest.raises(SPSDKVerificationError):
        head.check_container_head(b"\x03\x06\x00\x01\x99").validate()


def test_keyblob() -> None:
    """Test AHAB key blob parsing and export functionality.

    This test verifies that an AHAB blob can be correctly parsed from binary data
    and that the parsed blob maintains the expected properties (algorithm, mode, flags).
    It also validates that the blob can be exported back to its original binary format.

    :raises AssertionError: If parsed blob properties don't match expected values or export differs from original.
    """
    keyblob = (
        b"\x00H\x00\x81\x01\x10\x03\x00\xfe\xda\x04v\xb3s\xcb\x8bE"
        + b"\xdc\x06(I\x8a\xd3\xe0\xf0\x86\xbf\xdc\xea\xeds-H\xb8"
        + b"\x94v\xe7\xc7\xae\x07\xca\xce;\x93Z\xcd\x0ff\x0c\xec{"
        + b'\xa6KMg\x97\x0e\xb3](]b"\xdd`\x16\xdb\xe5\x94*\x01\xea'
    )
    blob = AhabBlob().parse(keyblob)
    assert blob.algorithm == KeyBlobEncryptionAlgorithm.AES_CBC
    assert blob.mode == 0
    assert blob.flags == 1

    assert blob.export() == keyblob


@pytest.mark.parametrize(
    "family,feature,base_key",
    [
        ("mcxa457", DatabaseManager.MBI, ["ahab"]),
        ("mcxn556s", DatabaseManager.MBI, ["ahab"]),
        ("mcxa457", "ahab", None),
        ("mcxn556s", "ahab", None),
    ],
)
def test_signature_algorithms_include_ecdsa(family: str, feature: str, base_key: list) -> None:
    """Verify that ECDSA is present in signature_algorithms for ECC-capable devices.

    Regression test for SPSDK-6667: adding PQC algorithms to the YAML anchor
    must not drop the default ECC/RSA algorithms from MBI or AHAB paths.
    MCX devices support only ECDSA and ML-DSA (no RSA or SM2).
    """
    config = create_chip_config(FamilyRevision(family), feature=feature, base_key=base_key)
    algo_labels = {m.name for m in config.signature_algorithms}
    assert (
        "ECDSA" in algo_labels
    ), f"{family} {feature} signature_algorithms missing ECDSA: {algo_labels}"
    assert (
        "ML_DSA" in algo_labels
    ), f"{family} {feature} signature_algorithms missing ML_DSA: {algo_labels}"
    # MCX devices do NOT support RSA or SM2
    assert "RSA" not in algo_labels, f"{family} {feature} should not have RSA: {algo_labels}"
    assert "SM2" not in algo_labels, f"{family} {feature} should not have SM2: {algo_labels}"


def test_mimx943_revisions_use_expected_ahab_v2_algorithms() -> None:
    """Verify i.MX943 revision-specific AHAB v2 signature and hash algorithm metadata."""
    default_config = create_chip_config(FamilyRevision("mimx943"))
    a0_config = create_chip_config(FamilyRevision("mimx943", "a0"))
    a1_config = create_chip_config(FamilyRevision("mimx943", "a1"))

    default_signature_labels = {
        algorithm.label for algorithm in default_config.signature_algorithms
    }
    a0_signature_labels = {algorithm.label for algorithm in a0_config.signature_algorithms}
    a1_signature_labels = {algorithm.label for algorithm in a1_config.signature_algorithms}
    a0_hash_labels = {algorithm.label for algorithm in a0_config.hash_algorithms}
    a1_hash_labels = {algorithm.label for algorithm in a1_config.hash_algorithms}

    assert "ML-DSA" in default_signature_labels
    assert {"RSA_PSS", "ECDSA", "SM2", "DILITHIUM"}.issubset(a0_signature_labels)
    assert "RSA" not in a0_signature_labels
    assert "DILITHIUM" in a0_signature_labels
    assert "ML-DSA" not in a0_signature_labels
    assert {"RSA_PSS", "ECDSA", "SM2", "ML-DSA"}.issubset(a1_signature_labels)
    assert "DILITHIUM" not in a1_signature_labels
    v2_hash_labels = {
        "SHA3_256",
        "SHA3_384",
        "SHA3_512",
        "SHAKE_128_256",
        "SHAKE_256_512",
    }
    assert v2_hash_labels.issubset(a0_hash_labels)
    assert v2_hash_labels.issubset(a1_hash_labels)


@pytest.mark.parametrize(
    "family,revision,expected_images_max_cnt",
    [
        ("mimx943", "latest", 16),
        ("mimx943", "a0", 16),
        ("mimx943", "a1", 16),
        ("mimx95294", "latest", 16),
        ("mimx95224", "latest", 16),
        ("mimx9596", "b0", 16),
        ("mimx9596", "b1", 16),
        ("mimx9556", "b0", 16),
        # Older i.MX 95 revisions and other i.MX 9 devices keep the 8 images per container
        ("mimx9596", "a0", 8),
        ("mimx9596", "a1", 8),
        ("mimx9352", "latest", 8),
        ("mimx9131", "latest", 8),
        ("mimx8qxp", "latest", 8),
    ],
)
def test_images_max_cnt(family: str, revision: str, expected_images_max_cnt: int) -> None:
    """Verify the maximal number of images per AHAB container defined in the database."""
    chip_config = create_chip_config(FamilyRevision(family, revision))

    assert chip_config.images_max_cnt == expected_images_max_cnt


def _find_verifier_results(verifier: Verifier, name: str) -> list[VerifierResult]:
    """Collect results of all verifier records with the given name, including the nested ones.

    :param verifier: Verifier with the verification records.
    :param name: Name of the searched records.
    :return: Results of the matching records.
    """
    results: list[VerifierResult] = []
    for record in verifier.records:
        if isinstance(record, Verifier):
            results.extend(_find_verifier_results(record, name))
        elif record.name == name:
            results.append(record.result)
    return results


@pytest.mark.parametrize(
    "family,revision,images_cnt,images_max_cnt",
    [
        ("mimx943", "latest", 16, 16),
        ("mimx943", "latest", 17, 16),
        ("mimx95294", "latest", 16, 16),
        ("mimx95294", "latest", 17, 16),
        ("mimx9596", "b0", 16, 16),
        ("mimx9596", "b0", 17, 16),
        ("mimx9596", "a0", 8, 8),
        ("mimx9596", "a0", 9, 8),
    ],
)
def test_container_image_count_verification(
    family: str, revision: str, images_cnt: int, images_max_cnt: int, tmp_path: Any
) -> None:
    """Verify an exported AHAB container is accepted up to the image count limit of the device.

    :param family: Device family.
    :param revision: Device revision.
    :param images_cnt: Number of images in the container.
    :param images_max_cnt: Expected maximal number of images per container.
    :param tmp_path: Pytest temporary directory used to store the image data.
    """
    keys_dir = os.path.join(os.path.dirname(__file__), "..", "..", "_data", "keys", "ecc256")
    image_path = str(tmp_path / "image.bin")
    # Fixed content: the first image starts where the parser looks for the second container, so
    # random data with a container header tag at its 4th byte would make the parsing fail
    write_file(b"\xa5" * 0x400, image_path, mode="wb")
    config = Config(
        {
            "family": family,
            "revision": revision,
            "target_memory": "standard",
            "output": "ahab.bin",
            "containers": [
                {
                    "container": {
                        "srk_set": "oem",
                        "used_srk_id": 0,
                        "signer": os.path.join(keys_dir, "srk0_ecc256.pem"),
                        "srk_table": {
                            "flag_ca": False,
                            "srk_array": [
                                os.path.join(keys_dir, f"srk{i}_ecc256.pub") for i in range(4)
                            ],
                        },
                        "images": [
                            {"image_offset": 0x4000 + i * 0x400, "spl": image_path}
                            for i in range(images_cnt)
                        ],
                    }
                }
            ],
        }
    )
    config.config_dir = str(tmp_path)
    ahab = AHABImage.load_from_config(config)
    ahab.update_fields()
    exported = ahab.export()

    parsed = AHABImage.parse(exported, FamilyRevision(family, revision), "standard")
    assert len(parsed.ahab_containers[0].image_array) == images_cnt
    assert ahab.chip_config.images_max_cnt == images_max_cnt
    results = _find_verifier_results(ahab.verify(), "Container image count")
    expected = VerifierResult.SUCCEEDED if images_cnt <= images_max_cnt else VerifierResult.ERROR
    assert results == [expected]


@pytest.mark.parametrize("tag", [AHABTags.CONTAINER_HEADER, AHABTags.CONTAINER_HEADER_V1_WITH_V2])
def test_ahab_parse_payload_with_container_tag(tmp_path: Any, tag: AHABTags) -> None:
    """Do not detect a legacy container from a tag byte in an image payload.

    :param tmp_path: Temporary directory for the image data.
    :param tag: Container tag embedded in an otherwise invalid container header.
    """
    image_path = str(tmp_path / "image.bin")
    payload = b"\x68\xf7\x22" + tag.to_bytes(1, "little") + bytes(0x3FC)
    write_file(payload, image_path, mode="wb")
    config = Config(
        {
            "family": "mimx9596",
            "revision": "b0",
            "target_memory": "standard",
            "containers": [
                {
                    "container": {
                        "srk_set": "none",
                        "images": [{"image_offset": 0x4000, "spl": image_path}],
                    }
                }
            ],
        }
    )
    config.config_dir = str(tmp_path)
    ahab = AHABImage.load_from_config(config)
    ahab.update_fields()
    binary = ahab.export()
    assert binary[AHABContainerV2.get_container_offset(1) :][:4] == payload[:4]

    parsed = AHABImage.parse(binary, FamilyRevision("mimx9596", "b0"))

    assert len(parsed.ahab_containers) == 1
    assert parsed.export() == binary


@pytest.mark.parametrize(
    "target_memory",
    ["serial_downloader", "standard", "nor", "nand_4k"],
)
def test_rt2660_start_recommended_image_address(target_memory: str) -> None:
    """Test that RT2660 uses the database defined first image offset for all target memories."""
    ahab = AHABImage(FamilyRevision("mimxrt2662"), target_memory=target_memory)
    ahab.ahab_containers.append(AHABContainerV2(chip_config=ahab.chip_config))

    assert ahab.start_recommended_image_address == 0x9000


@pytest.mark.parametrize(
    "target_memory,expected_offset",
    [
        ("serial_downloader", AHABContainerV2.START_IMAGE_ADDRESS),
        ("standard", AHABContainerV2.START_IMAGE_ADDRESS),
        ("nor", AHABContainerV2.START_IMAGE_ADDRESS),
        ("nand_4k", AHABContainerV2.START_IMAGE_ADDRESS_NAND),
    ],
)
def test_start_recommended_image_address_default(target_memory: str, expected_offset: int) -> None:
    """Test that families without database record keep the container class default offset."""
    ahab = AHABImage(FamilyRevision("mimx943"), target_memory=target_memory)
    ahab.ahab_containers.append(AHABContainerV2(chip_config=ahab.chip_config))

    assert ahab.chip_config.start_image_address == 0
    assert ahab.start_recommended_image_address == expected_offset


@pytest.mark.parametrize("dual_key", [False, True])
def test_ahab_certificate_signatures_word_aligned(dual_key: bool, tmp_path: Any) -> None:
    """Certificate signatures must start at word aligned offsets on affected MCUs.

    RSA SRK data has a 3-byte exponent, so the signature inside the certificate ends up
    at an unaligned offset unless padding is added. See SPSDK-7128.

    :param dual_key: Whether the certificate contains a second key/signature pair.
    :param tmp_path: Pytest temporary directory used to store the signing keys.
    """
    from spsdk.crypto.keys import PrivateKeyRsa
    from spsdk.crypto.signature_provider import PlainFileSP
    from spsdk.image.ahab.ahab_certificate import get_ahab_certificate_class
    from spsdk.image.ahab.ahab_srk import SRKData, SRKRecordV2

    family = FamilyRevision("mcxn556s")
    klass = get_ahab_certificate_class(family)

    def make_key(srk_id: int) -> tuple[SRKRecordV2, PlainFileSP]:
        key = PrivateKeyRsa.generate_key(2048)
        record = SRKRecordV2.create_from_key(key.get_public_key(), srk_id=srk_id)
        record.srk_data = SRKData.create_from_key(key.get_public_key(), srk_id)
        key_file = str(tmp_path / f"key_{srk_id}.pem")
        key.save(key_file)
        return record, PlainFileSP(key_file)

    key_0, sp_0 = make_key(0)
    key_1, sp_1 = make_key(1) if dual_key else (None, None)

    cert = klass(
        family=family,
        permissions=klass.create_permissions(["container"]),
        public_key_0=key_0,
        signature_provider_0=sp_0,
        public_key_1=key_1,
        signature_provider_1=sp_1,
    )
    cert.update_fields()

    alignment = cert.member_alignment
    assert alignment == 4
    assert cert.signature_offset % alignment == 0
    exported = cert.export()
    assert len(exported) == len(cert)
    if dual_key:
        # The second signature must also start at an aligned offset
        assert cert.signature_0 is not None
        second_signature_offset = cert.signature_offset + len(cert.signature_0)
        assert second_signature_offset % alignment == 0
    # Round trip must reconstruct an identical certificate
    parsed = klass.parse(exported, family)
    assert parsed.signature_offset == cert.signature_offset
    assert parsed.export() == exported
    assert not parsed.verify().has_errors


def test_ahab_certificate_parse_without_padding() -> None:
    """Certificates exported before SPSDK-7128 must remain parseable.

    The certificate length must not include any trailing padding, otherwise
    binary certificates created by older SPSDK versions are rejected with
    "The final parsing size of container doesn't fit to declared container length".
    See SPSDK-7128.

    """
    import os

    from spsdk.crypto.keys import PrivateKey
    from spsdk.crypto.signature_provider import PlainFileSP
    from spsdk.image.ahab.ahab_certificate import get_ahab_certificate_class
    from spsdk.image.ahab.ahab_srk import SRKData, SRKRecordV2

    family = FamilyRevision("kw43l43z97")
    klass = get_ahab_certificate_class(family)

    # ML-DSA-87 signature makes the certificate length unaligned (4635 % 4 == 3),
    # which is exactly the case that must not be padded.
    key_file = os.path.join(
        os.path.dirname(__file__), "..", "..", "_data", "keys", "mldsa87", "srk0_mldsa87_native.pem"
    )
    public_key = PrivateKey.load(key_file).get_public_key()
    record = SRKRecordV2.create_from_key(public_key, srk_id=0)
    record.srk_data = SRKData.create_from_key(public_key, 0)

    cert = klass(
        family=family,
        permissions=klass.create_permissions(["container"]),
        public_key_0=record,
        signature_provider_0=PlainFileSP(key_file),
    )
    cert.update_fields()
    exported = cert.export()

    # The declared length must match the data exactly, with no trailing padding
    assert cert.length == len(exported)
    assert cert.length == cert.signature_offset + len(cert.signature_0)

    # Parsing must not require any padding beyond the declared length
    parsed = klass.parse(exported, family)
    assert parsed.export() == exported
    assert not parsed.verify().has_errors


SHA2 = ["sha256", "sha384", "sha512"]
SHA3 = ["sha3_256", "sha3_384", "sha3_512"]
SHAKE = ["shake_128_256", "shake_256_512"]


@pytest.mark.parametrize(
    "family,revision,expected",
    [
        ("mimxrt1189", "latest", SHA2 + ["sm3"]),
        ("mimx9352", "latest", SHA2 + ["sm3"]),
        ("mimx8ulp", "latest", SHA2 + ["sm3"]),
        ("mimx9131", "latest", SHA2 + ["sm3"]),
        ("mimx9596", "a1", SHA2),
        ("mimx9596", "b0", SHA2 + SHA3 + SHAKE),
        ("mimx943", "latest", SHA2 + SHA3 + SHAKE),
        ("mimxrt2662", "latest", SHA2 + SHA3),
        ("mimxrt2660", "latest", SHA2 + SHA3),
    ],
)
def test_image_hash_type_schema_options(family: str, revision: str, expected: list[str]) -> None:
    """Image hash type options follow the image hash types supported by the device."""
    images = AHABImage.get_image_schemas(FamilyRevision(family, revision))
    hash_type = images[-1]["properties"]["hash_type"]
    assert hash_type["enum_template"] == expected
    # Uppercase labels stay accepted for configurations exported by older SPSDK versions
    assert hash_type["enum"] == expected + [x.upper() for x in expected]
    assert hash_type["template_value"] in expected


@pytest.mark.parametrize(
    "family,revision,iae_cls,expected",
    [
        ("mimxrt1189", "latest", ImageArrayEntry, SHA2 + ["sm3"]),
        ("mimx9596", "b0", ImageArrayEntry, SHA2),
        ("mimx9596", "b0", ImageArrayEntryV2, SHA2 + SHA3 + SHAKE),
        ("mimx943", "latest", ImageArrayEntryV2, SHA2 + SHA3 + SHAKE),
        ("mimxrt2662", "latest", ImageArrayEntryV2, SHA2 + SHA3),
        ("mcxa457", "latest", ImageArrayEntryV2, ["sha256", "sha384"]),
    ],
)
def test_image_hash_type_supported_per_container_version(
    family: str, revision: str, iae_cls: type[ImageArrayEntry], expected: list[str]
) -> None:
    """Supported image hash types depend on the device and container version, not on SRK."""
    chip_config = AhabChipContainerConfig(base=create_chip_config(FamilyRevision(family, revision)))
    supported = iae_cls.get_supported_hash_types(chip_config)
    assert [algo.label.lower() for algo in supported] == expected
    for label in expected:
        assert iae_cls.get_hash_type(chip_config, label.upper()).label.lower() == label


@pytest.mark.parametrize(
    "family,revision,iae_cls,hash_type",
    [
        ("mimxrt1189", "latest", ImageArrayEntry, "sha3_256"),
        ("mimx9596", "a1", ImageArrayEntry, "sm3"),
        ("mimx9596", "b0", ImageArrayEntry, "sm3"),
        ("mimxrt1189", "latest", ImageArrayEntry, "default"),
        ("mimx9596", "b0", ImageArrayEntry, "sha3_512"),  # not supported by container version 1
        ("mimx9596", "b0", ImageArrayEntryV2, "sm3"),
        ("mimx943", "latest", ImageArrayEntryV2, "sm3"),
        ("mimxrt2662", "latest", ImageArrayEntryV2, "shake_256_512"),
    ],
)
def test_image_hash_type_unsupported(
    family: str, revision: str, iae_cls: type[ImageArrayEntry], hash_type: str
) -> None:
    """Image hash types unsupported by the device or by the container version are rejected."""
    chip_config = AhabChipContainerConfig(base=create_chip_config(FamilyRevision(family, revision)))
    with pytest.raises(SPSDKValueError, match="not supported"):
        iae_cls.get_hash_type(chip_config, hash_type)


def _ahab_hash_type_config(
    tmp_path: Any,
    family: str,
    key_type: str,
    hash_type: str | None,
    container_version: int | None,
) -> Config:
    """Create a simple signed AHAB configuration with one image of given hash type."""
    key_dir = os.path.join(os.path.dirname(__file__), "..", "..", "_data", "keys", key_type)
    image_path = os.path.join(str(tmp_path), "image.bin")
    write_file(bytes(range(256)) * 4, image_path, mode="wb")
    image: dict[str, Any] = {
        "image_path": image_path,
        "image_offset": 0x4000,
        "load_address": 0x1000,
        "entry_point": 0x1000,
        "image_type": "executable",
        "core_id": "cortex-m33",
    }
    if hash_type:
        image["hash_type"] = hash_type
    cfg: dict[str, Any] = {
        "family": family,
        "target_memory": "standard",
        "output": os.path.join(str(tmp_path), "ahab.bin"),
        "containers": [
            {
                "container": {
                    "srk_set": "oem",
                    "used_srk_id": 1,
                    "signer": os.path.join(key_dir, f"srk1_{key_type}.pem"),
                    "images": [image],
                    "srk_table": {
                        "srk_array": [
                            os.path.join(key_dir, f"srk{i}_{key_type}.pub") for i in range(4)
                        ]
                    },
                }
            }
        ],
    }
    if container_version:
        cfg["container_version"] = container_version
    return Config(cfg)


@pytest.mark.parametrize(
    "family,key_type,hash_type,container_version,expected",
    [
        # Without hash_type the image hash stays SHA256 regardless of the SRK hash
        ("mimxrt1189", "ecc384", None, None, AHABSignHashAlgorithm.SHA256),
        ("mimxrt1189", "ecc521", None, None, AHABSignHashAlgorithm.SHA256),
        ("mimx943", "ecc384", None, 2, AHABSignHashAlgorithm.SHA256),
        ("mimxrt1189", "ecc256", "sha512", None, AHABSignHashAlgorithm.SHA512),
        ("mimxrt1189", "ecc256", "sm3", None, AHABSignHashAlgorithm.SM3),
        ("mimx943", "ecc256", "sha3_256", 2, AHABSignHashAlgorithm.SHA3_256),
        ("mimx943", "ecc256", "sha3_384", 2, AHABSignHashAlgorithm.SHA3_384),
        ("mimx943", "ecc256", "sha3_512", 2, AHABSignHashAlgorithm.SHA3_512),
        ("mimx943", "ecc256", "shake_256_512", 2, AHABSignHashAlgorithm.SHAKE_256_512),
        ("mimx9596", "ecc256", "sha3_384", 2, AHABSignHashAlgorithm.SHA3_384),
    ],
)
def test_image_hash_type_in_ahab_image(
    tmp_path: Any,
    family: str,
    key_type: str,
    hash_type: str | None,
    container_version: int | None,
    expected: AHABSignHashAlgorithm,
) -> None:
    """AHAB image is built with the requested image hash type, verified and parsed back."""
    cfg = _ahab_hash_type_config(tmp_path, family, key_type, hash_type, container_version)
    AHABImage.pre_check_config(cfg)
    ahab = AHABImage.load_from_config(cfg)
    ahab.update_fields()
    iae = ahab.ahab_containers[0].image_array[0]
    assert iae.get_hash_from_flags(iae.flags) == expected
    assert iae.image_hash == extend_block(
        get_hash(iae.image, EnumHashAlgorithm.from_label(expected.label)), iae.HASH_LEN, padding=0
    )
    assert not ahab.verify().has_errors

    binary = ahab.export()
    parsed = AHABImage.parse(binary, FamilyRevision(family))
    parsed_iae = parsed.ahab_containers[0].image_array[0]
    assert parsed_iae.get_hash_from_flags(parsed_iae.flags) == expected
    assert not parsed.verify().has_errors
    assert parsed.export() == binary


@pytest.mark.parametrize(
    "family,hash_type,container_version",
    [
        ("mimxrt1189", "sha3_256", None),
        ("mimx9596", "sm3", 1),
        ("mimx9596", "sha3_256", 1),
        ("mimx943", "sm3", 2),
    ],
)
def test_image_hash_type_unsupported_in_config(
    tmp_path: Any, family: str, hash_type: str, container_version: int | None
) -> None:
    """Configuration with an image hash type unsupported by the container version is rejected."""
    cfg = _ahab_hash_type_config(tmp_path, family, "ecc256", hash_type, container_version)
    with pytest.raises(SPSDKError):
        AHABImage.pre_check_config(cfg)
        AHABImage.load_from_config(cfg)


@pytest.mark.parametrize(
    "family,container_version,hash_val",
    [
        ("mimxrt1189", None, AHABSignHashAlgorithm.SHA3_256.tag),
        ("mimx9596", 1, AHABSignHashAlgorithm.SM3.tag),
        ("mimx943", 2, AHABSignHashAlgorithm.SM3.tag),
        ("mimx943", 2, 0x0F),
    ],
)
def test_image_hash_type_verify_unsupported(
    tmp_path: Any, family: str, container_version: int | None, hash_val: int
) -> None:
    """Verifier reports an image hash type unsupported by the device and container version."""
    cfg = _ahab_hash_type_config(tmp_path, family, "ecc256", None, container_version)
    ahab = AHABImage.load_from_config(cfg)
    ahab.update_fields()
    iae = ahab.ahab_containers[0].image_array[0]
    hash_mask = ((1 << iae.FLAGS_HASH_SIZE) - 1) << iae.FLAGS_HASH_OFFSET
    iae.flags = (iae.flags & ~hash_mask) | (hash_val << iae.FLAGS_HASH_OFFSET)
    verifier = iae.verify()
    assert verifier.has_errors
    assert "is not supported by" in verifier.draw(results=[VerifierResult.ERROR], colorize=False)


@pytest.mark.parametrize(
    "family,load_address",
    [
        ("mimxrt2662", 0x60030000),
        ("mimxrt2663", 0x6000C000),
        ("mimxrt2660", 0x7000C000),
        ("mimxrt2661", 0x80020000),
        ("mimxrt2662", 0x90030000),
        ("mimxrt2662", 0x60000800),
        ("mimxrt2662", 0x00000000),
        ("mimxrt2662", 0x20010000),
    ],
)
@pytest.mark.parametrize(
    "target_memory", ["standard", "nor", "sd_emmc", "nand_2k", "nand_4k", "fastboot"]
)
@pytest.mark.parametrize("image_offset", [None, 0, 0xC000, 0x2F000])
def test_rt2660_image_layout_independent_of_load_address(
    tmp_path: Any, family: str, load_address: int, target_memory: str, image_offset: int | None
) -> None:
    """Test that load addresses do not override user offsets or sequential data placement.

    :param tmp_path: Temporary directory for the image file.
    :param family: RT2660 family name or alias.
    :param load_address: Load address of the image.
    :param target_memory: Target memory of the AHAB image.
    :param image_offset: Explicit offset, or None to omit it from the configuration.
    """
    image_path = os.path.join(tmp_path, "image.bin")
    write_file(bytes(0x1000), image_path, mode="wb")
    image_config: dict[str, Any] = {
        "image_path": image_path,
        "load_address": hex(load_address),
        "entry_point": hex(load_address),
        "image_type": "executable",
        "core_id": "cortex-m85",
    }
    first_image_config = image_config.copy()
    if image_offset is not None:
        first_image_config["image_offset"] = image_offset
    config = Config(
        {
            "family": family,
            "target_memory": target_memory,
            "output": "ahab.bin",
            "containers": [
                {
                    "container": {
                        "srk_set": "none",
                        "fuse_version": 0,
                        "sw_version": 0,
                        "images": [first_image_config, image_config],
                    }
                }
            ],
        }
    )
    config.config_dir = str(tmp_path)
    ahab = AHABImage.load_from_config(config)
    ahab.update_fields()

    expected_offset = image_offset or 0x9000
    images = ahab.ahab_containers[0].image_array
    assert [image.image_offset for image in images] == [expected_offset, expected_offset + 0x1000]
    assert all(image.load_address == load_address for image in images)
    verifier = ahab.verify()
    verifier.validate()
    assert not verifier.has_warnings

    ahab.update_fields()
    binary = ahab.export()
    parsed = AHABImage.parse(binary, family=FamilyRevision(family), target_memory=target_memory)
    assert [image.image_offset for image in parsed.ahab_containers[0].image_array] == [
        expected_offset,
        expected_offset + 0x1000,
    ]
    assert parsed.export() == binary


def _create_simple_ahab_config(tmp_path: Any, hash_type: str | None = None) -> Config:
    """Create a minimal AHAB configuration with one image for mimxrt1189.

    :param tmp_path: Temporary directory for the image file.
    :param hash_type: Optional value of 'hash_type' image property.
    :return: AHAB configuration.
    """
    image_path = os.path.join(tmp_path, "image.bin")
    write_file(bytes(0x1000), image_path, mode="wb")
    image_config: dict[str, Any] = {
        "image_path": image_path,
        "load_address": "0x1FFE0000",
        "entry_point": "0x1FFE0000",
        "image_type": "executable",
        "core_id": "cortex-m33",
    }
    if hash_type is not None:
        image_config["hash_type"] = hash_type
    config = Config(
        {
            "family": "mimxrt1189",
            "target_memory": "standard",
            "output": "ahab.bin",
            "containers": [
                {
                    "container": {
                        "srk_set": "none",
                        "fuse_version": 0,
                        "sw_version": 0,
                        "images": [image_config],
                    }
                }
            ],
        }
    )
    config.config_dir = str(tmp_path)
    return config


@pytest.mark.parametrize("hash_type", ["sha256", "sha384", "sha512"])
def test_ahab_parse_exports_lowercase_hash_type(tmp_path: Any, hash_type: str) -> None:
    """Test that parsed AHAB config uses lowercase 'hash_type' and passes schema validation.

    :param tmp_path: Temporary directory for the image and parsed data.
    :param hash_type: Hash type used in the original configuration.
    """
    config = _create_simple_ahab_config(tmp_path, hash_type)
    config.check(AHABImage.get_validation_schemas(FamilyRevision("mimxrt1189")))
    ahab = AHABImage.load_from_config(config)
    ahab.update_fields()
    binary = ahab.export()

    parsed = AHABImage.parse(binary, family=FamilyRevision("mimxrt1189"))
    parsed_dir = os.path.join(tmp_path, "parsed")
    parsed_cfg = parsed.get_config(data_path=parsed_dir)
    image_cfg = parsed_cfg["containers"][0]["container"]["images"][0]
    assert image_cfg["hash_type"] == hash_type

    # Parsed configuration must be valid for export again
    parsed_cfg.config_dir = parsed_dir
    parsed_cfg.search_paths = [parsed_dir]
    parsed_cfg.check(AHABImage.get_validation_schemas(FamilyRevision("mimxrt1189")))
    reloaded = AHABImage.load_from_config(parsed_cfg)
    reloaded.update_fields()
    assert reloaded.export() == binary


@pytest.mark.parametrize("hash_type", ["SHA256", "SHA384", "SHA512"])
def test_ahab_config_accepts_uppercase_hash_type(tmp_path: Any, hash_type: str) -> None:
    """Test backward compatibility with uppercase 'hash_type' created by older SPSDK parse.

    :param tmp_path: Temporary directory for the image file.
    :param hash_type: Uppercase hash type label.
    """
    config = _create_simple_ahab_config(tmp_path, hash_type)
    config.check(AHABImage.get_validation_schemas(FamilyRevision("mimxrt1189")))
    ahab = AHABImage.load_from_config(config)
    image = ahab.ahab_containers[0].image_array[0]
    assert image.get_hash_from_flags(image.flags) == AHABSignHashAlgorithm.from_label(hash_type)


def test_ahab_template_shows_lowercase_hash_type_only() -> None:
    """Test that AHAB template lists only lowercase hash type options."""
    template = AHABImage.get_config_template(FamilyRevision("mimxrt1189"))
    hash_lines = [line for line in template.splitlines() if "Possible options: <sha" in line]
    assert hash_lines
    assert all("SHA" not in line for line in hash_lines)


@pytest.mark.parametrize(
    "fast_boot,with_v2x_dummy,expected",
    [
        ("disabled", False, None),
        ("hash_and_copy_with_external_accelerator", True, VerifierResult.SUCCEEDED),
        ("hash_and_copy_with_external_accelerator", False, VerifierResult.WARNING),
        ("external_accelerator", True, VerifierResult.SUCCEEDED),
        ("external_accelerator", False, VerifierResult.WARNING),
        ("hash_and_copy", True, VerifierResult.WARNING),
    ],
)
def test_mimx943_fast_boot_verification(
    fast_boot: str, with_v2x_dummy: bool, expected: VerifierResult | None
) -> None:
    """Verify fast boot flags against presence of the V2X dummy image entry on i.MX943.

    :param fast_boot: Fast boot configuration label.
    :param with_v2x_dummy: Add the V2X dummy image entry into the container.
    :param expected: Expected result of the fast boot record, None when no record is expected.
    """
    chip_config = AhabChipContainerConfig(base=create_chip_config(FamilyRevision("mimx943")))
    container = AHABContainerV2(chip_config=chip_config.base)
    container._load_from_config_flags(Config({"fast_boot": fast_boot}))
    if with_v2x_dummy:
        container.image_array = cast(
            list[ImageArrayEntryV2],
            ImageArrayEntryTemplates.create_image_array_entries(
                iae_cls=AHABContainerV2.IAE_TYPE,
                chip_config=container.chip_config,
                config=[Config({"v2x_dummy": True})],
            ),
        )
        assert container.image_array[0].flags_image_type_name == "v2x_dummy"

    verifier = Verifier("Fast boot")
    container._verify_fast_boot(verifier)

    if expected is None:
        assert not verifier.records
        return
    assert verifier.result == expected
    assert "Fast boot" in str(verifier)
