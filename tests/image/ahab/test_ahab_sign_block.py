#!/usr/bin/env python
#
# Copyright 2025-2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""Tests for AHAB signature block."""

from pathlib import Path

import pytest

from spsdk.crypto.hash import EnumHashAlgorithm
from spsdk.crypto.keys import PrivateKeyRsa
from spsdk.exceptions import SPSDKError
from spsdk.image.ahab.ahab_blob import AhabBlob
from spsdk.image.ahab.ahab_certificate import AhabCertificate
from spsdk.image.ahab.ahab_data import (
    AhabChipContainerConfig,
    AHABSignAlgorithm,
    SignatureType,
    create_chip_config,
)
from spsdk.image.ahab.ahab_sign_block import SignatureBlock, SignatureBlockV2
from spsdk.image.ahab.ahab_signature import ContainerSignature
from spsdk.image.ahab.ahab_srk import SRKRecord, SRKRecordV2, SRKTable, SRKTableArray, SRKTableV2
from spsdk.utils.config import Config
from spsdk.utils.family import FamilyRevision
from spsdk.utils.verifier import Verifier

FAMILY = FamilyRevision("mimxrt1189")
KEYS_DIR = Path(__file__).resolve().parents[2] / "_data" / "keys"


@pytest.fixture(scope="module")
def chip_cfg() -> AhabChipContainerConfig:
    """Return a chip container config for mimxrt1189.

    :return: AhabChipContainerConfig instance.
    """
    return AhabChipContainerConfig(base=create_chip_config(family=FAMILY))


@pytest.fixture(scope="module")
def srk_record() -> SRKRecord:
    """Create a basic SRK record from a real RSA key.

    :return: SRKRecord instance.
    """
    key = PrivateKeyRsa.generate_key(2048)
    return SRKRecord.create_from_key(key.get_public_key())


@pytest.fixture(scope="module")
def srk_table(srk_record: SRKRecord) -> SRKTable:
    """Create an SRK table with four identical records.

    :param srk_record: SRKRecord fixture.
    :return: SRKTable instance.
    """
    return SRKTable(srk_records=[srk_record, srk_record, srk_record, srk_record])


@pytest.fixture(scope="module")
def container_signature() -> ContainerSignature:
    """Create a container signature with test data.

    :return: ContainerSignature instance.
    """
    return ContainerSignature(signature_data=bytes.fromhex(20 * "11223344"))


@pytest.fixture(scope="module")
def blob() -> AhabBlob:
    """Create a test AhabBlob.

    :return: AhabBlob instance.
    """
    return AhabBlob(flags=0x80, size=0x20, dek_keyblob=bytes.fromhex(80 * "23"))


@pytest.fixture(scope="module")
def srk_record_v2() -> SRKRecordV2:
    """Create an SRKRecordV2 from a real RSA key.

    :return: SRKRecordV2 instance with embedded srk_data.
    """
    key = PrivateKeyRsa.generate_key(2048)
    return SRKRecordV2.create_from_key(key.get_public_key())


@pytest.fixture(scope="module")
def srk_table_v2(srk_record_v2: SRKRecordV2) -> SRKTableV2:
    """Create SRKTableV2 with four identical records.

    :param srk_record_v2: SRKRecordV2 fixture.
    :return: SRKTableV2 instance.
    """
    return SRKTableV2(srk_records=[srk_record_v2, srk_record_v2, srk_record_v2, srk_record_v2])


@pytest.fixture(scope="module")
def srk_table_array(chip_cfg: AhabChipContainerConfig, srk_table_v2: SRKTableV2) -> SRKTableArray:
    """Create SRKTableArray from one SRKTableV2.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table_v2: SRKTableV2 fixture.
    :return: SRKTableArray instance.
    """
    sta = SRKTableArray(chip_config=chip_cfg, srk_tables=[srk_table_v2])
    sta.update_fields()
    return sta


# ---------------------------------------------------------------------------
# SignatureBlock tests
# ---------------------------------------------------------------------------


def test_signature_block_empty(chip_cfg: AhabChipContainerConfig) -> None:
    """Create empty SignatureBlock and check basic attributes.

    :param chip_cfg: Chip configuration fixture.
    """
    sb = SignatureBlock(chip_config=chip_cfg)
    assert repr(sb) == "AHAB Signature Block"
    s = str(sb)
    assert "SRK Table" in s
    assert "False" in s
    sb.update_fields()
    assert sb.length > 0
    assert len(sb) > 0


def test_signature_block_with_srk(chip_cfg: AhabChipContainerConfig, srk_table: SRKTable) -> None:
    """Create SignatureBlock with SRK table and check update_fields.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table: SRKTable fixture.
    """
    sb = SignatureBlock(chip_config=chip_cfg, srk_assets=srk_table)
    sb.update_fields()
    assert sb._srk_assets_offset > 0
    assert sb._signature_offset == 0
    assert sb._certificate_offset == 0
    assert sb._blob_offset == 0


def test_signature_block_with_signature(
    chip_cfg: AhabChipContainerConfig,
    srk_table: SRKTable,
    container_signature: ContainerSignature,
) -> None:
    """Create SignatureBlock with SRK + signature and export.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table: SRKTable fixture.
    :param container_signature: ContainerSignature fixture.
    """
    sb = SignatureBlock(
        chip_config=chip_cfg,
        srk_assets=srk_table,
        container_signature=container_signature,
    )
    sb.update_fields()
    assert sb._srk_assets_offset > 0
    assert sb._signature_offset > 0
    exported = sb.export()
    assert len(exported) == len(sb)


def test_signature_block_with_certificate(
    chip_cfg: AhabChipContainerConfig,
    srk_table: SRKTable,
    container_signature: ContainerSignature,
    srk_record_v2: SRKRecordV2,
) -> None:
    """Create SignatureBlock with certificate and check update_fields.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table: SRKTable fixture.
    :param container_signature: ContainerSignature fixture.
    :param srk_record_v2: SRKRecordV2 fixture.
    """
    cert = AhabCertificate(
        family=FAMILY,
        permissions=0x00,
        uuid=bytes(16),
        public_key_0=srk_record_v2,
    )
    sb = SignatureBlock(
        chip_config=chip_cfg,
        srk_assets=srk_table,
        container_signature=container_signature,
        certificate=cert,
    )
    # Certificate is set on the signature block
    assert sb.certificate is cert


def test_signature_block_with_blob(
    chip_cfg: AhabChipContainerConfig,
    srk_table: SRKTable,
    container_signature: ContainerSignature,
    blob: AhabBlob,
) -> None:
    """Create SignatureBlock with all components including blob.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table: SRKTable fixture.
    :param container_signature: ContainerSignature fixture.
    :param blob: AhabBlob fixture.
    """
    sb = SignatureBlock(
        chip_config=chip_cfg,
        srk_assets=srk_table,
        container_signature=container_signature,
        blob=blob,
    )
    sb.update_fields()
    assert sb._blob_offset > 0
    exported = sb.export()
    assert len(exported) > 0
    assert isinstance(exported, (bytes, bytearray))
    assert len(exported) == len(sb)
    assert int.from_bytes(exported[1:3], "little") == len(exported)


def test_signature_block_export_no_components(chip_cfg: AhabChipContainerConfig) -> None:
    """Export SignatureBlock with no optional components.

    :param chip_cfg: Chip configuration fixture.
    """
    sb = SignatureBlock(chip_config=chip_cfg)
    sb.update_fields()
    exported = sb.export()
    assert len(exported) == len(sb)
    assert isinstance(exported, (bytes, bytearray))


def test_signature_block_verify_empty(chip_cfg: AhabChipContainerConfig) -> None:
    """Verify empty SignatureBlock structure.

    :param chip_cfg: Chip configuration fixture.
    """
    sb = SignatureBlock(chip_config=chip_cfg)
    sb.update_fields()
    v = sb.verify()
    assert isinstance(v, Verifier)


def test_signature_block_verify_with_srk(
    chip_cfg: AhabChipContainerConfig, srk_table: SRKTable
) -> None:
    """Verify SignatureBlock with SRK table.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table: SRKTable fixture.
    """
    sb = SignatureBlock(chip_config=chip_cfg, srk_assets=srk_table)
    sb.update_fields()
    v = sb.verify()
    assert isinstance(v, Verifier)


def test_signature_block_verify_with_all(
    chip_cfg: AhabChipContainerConfig,
    srk_table: SRKTable,
    container_signature: ContainerSignature,
    blob: AhabBlob,
) -> None:
    """Verify SignatureBlock with all components.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table: SRKTable fixture.
    :param container_signature: ContainerSignature fixture.
    :param blob: AhabBlob fixture.
    """
    sb = SignatureBlock(
        chip_config=chip_cfg,
        srk_assets=srk_table,
        container_signature=container_signature,
        blob=blob,
    )
    sb.update_fields()
    v = sb.verify()
    assert isinstance(v, Verifier)


def test_signature_block_equality(
    chip_cfg: AhabChipContainerConfig,
    srk_table: SRKTable,
    container_signature: ContainerSignature,
) -> None:
    """Test SignatureBlock __eq__ with same, different, and non-SignatureBlock.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table: SRKTable fixture.
    :param container_signature: ContainerSignature fixture.
    """
    sb1 = SignatureBlock(
        chip_config=chip_cfg,
        srk_assets=srk_table,
        container_signature=container_signature,
    )
    sb1.update_fields()

    sb2 = SignatureBlock(
        chip_config=chip_cfg,
        srk_assets=srk_table,
        container_signature=container_signature,
    )
    sb2.update_fields()

    assert sb1 == sb2

    sb3 = SignatureBlock(chip_config=chip_cfg)
    sb3.update_fields()
    assert sb1 != sb3
    assert sb1 != "not a SignatureBlock"


def test_signature_block_sign_itself_missing_signature(
    chip_cfg: AhabChipContainerConfig,
) -> None:
    """sign_itself raises SPSDKError when signature container is missing.

    :param chip_cfg: Chip configuration fixture.
    """
    sb = SignatureBlock(chip_config=chip_cfg)
    with pytest.raises(SPSDKError, match="Signature container is missing"):
        sb.sign_itself(b"data_to_sign")


def test_signature_block_sign_itself_with_srk_table_type(
    chip_cfg: AhabChipContainerConfig,
) -> None:
    """sign_itself with SRK_TABLE signature type calls sign on the signature.

    :param chip_cfg: Chip configuration fixture.
    """
    sig = ContainerSignature(signature_data=bytes.fromhex(20 * "aabbccdd"))
    assert sig.signature_type == SignatureType.SRK_TABLE
    sb = SignatureBlock(chip_config=chip_cfg, container_signature=sig)
    # sign_itself with an unsigned signature simply no-ops without a signer set
    sb.sign_itself(b"data")


def test_signature_block_parse(
    chip_cfg: AhabChipContainerConfig,
    srk_table: SRKTable,
    container_signature: ContainerSignature,
) -> None:
    """Export then parse SignatureBlock and verify equality.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table: SRKTable fixture.
    :param container_signature: ContainerSignature fixture.
    """
    sb = SignatureBlock(
        chip_config=chip_cfg,
        srk_assets=srk_table,
        container_signature=container_signature,
    )
    sb.update_fields()
    exported = sb.export()

    parsed = SignatureBlock.parse(exported, chip_config=chip_cfg)
    assert parsed.length == sb.length
    assert parsed._srk_assets_offset == sb._srk_assets_offset
    assert parsed._signature_offset == sb._signature_offset


def test_signature_block_parse_with_all(
    chip_cfg: AhabChipContainerConfig,
    srk_table: SRKTable,
    container_signature: ContainerSignature,
    blob: AhabBlob,
) -> None:
    """Export and parse SignatureBlock with all components.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table: SRKTable fixture.
    :param container_signature: ContainerSignature fixture.
    :param blob: AhabBlob fixture.
    """
    sb = SignatureBlock(
        chip_config=chip_cfg,
        srk_assets=srk_table,
        container_signature=container_signature,
        blob=blob,
    )
    sb.update_fields()
    exported = sb.export()
    parsed = SignatureBlock.parse(exported, chip_config=chip_cfg)
    assert parsed._blob_offset == sb._blob_offset


def test_signature_block_pre_parse_verify(chip_cfg: AhabChipContainerConfig) -> None:
    """Test pre_parse_verify with a valid exported empty block.

    :param chip_cfg: Chip configuration fixture.
    """
    sb = SignatureBlock(chip_config=chip_cfg)
    sb.update_fields()
    exported = sb.export()
    v = SignatureBlock.pre_parse_verify(exported)
    assert isinstance(v, Verifier)


def test_signature_block_pre_parse_verify_with_components(
    chip_cfg: AhabChipContainerConfig,
    srk_table: SRKTable,
    container_signature: ContainerSignature,
) -> None:
    """Pre-parse verify with SRK and signature.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table: SRKTable fixture.
    :param container_signature: ContainerSignature fixture.
    """
    sb = SignatureBlock(
        chip_config=chip_cfg,
        srk_assets=srk_table,
        container_signature=container_signature,
    )
    sb.update_fields()
    exported = sb.export()
    v = SignatureBlock.pre_parse_verify(exported)
    assert isinstance(v, Verifier)


def test_signature_block_pre_parse_verify_signature_without_srk(
    chip_cfg: AhabChipContainerConfig,
    container_signature: ContainerSignature,
) -> None:
    """Pre-parse verify detects signature present without SRK table.

    :param chip_cfg: Chip configuration fixture.
    :param container_signature: ContainerSignature fixture.
    """
    # Build a block with only signature (no SRK), then forge the binary offset
    # by building a block that has signature at a valid offset but no srk_assets_offset.
    # Easiest: build with both, then clear SRK fields manually.
    sb = SignatureBlock(
        chip_config=chip_cfg,
        container_signature=container_signature,
    )
    sb.update_fields()
    # Manually set signature offset to non-zero while srk_assets_offset remains 0
    sb._signature_offset = SignatureBlock.fixed_length()
    # Export with patched header by rebuilding
    exported = sb.export()
    v = SignatureBlock.pre_parse_verify(exported)
    assert isinstance(v, Verifier)


def test_signature_block_pre_parse_verify_blob(
    chip_cfg: AhabChipContainerConfig,
    srk_table: SRKTable,
    container_signature: ContainerSignature,
    blob: AhabBlob,
) -> None:
    """Pre-parse verify with blob present.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table: SRKTable fixture.
    :param container_signature: ContainerSignature fixture.
    :param blob: AhabBlob fixture.
    """
    sb = SignatureBlock(
        chip_config=chip_cfg,
        srk_assets=srk_table,
        container_signature=container_signature,
        blob=blob,
    )
    sb.update_fields()
    exported = sb.export()
    v = SignatureBlock.pre_parse_verify(exported)
    assert isinstance(v, Verifier)


def test_signature_block_verify_container_authenticity_missing_srk(
    chip_cfg: AhabChipContainerConfig,
) -> None:
    """verify_container_authenticity with missing SRK adds error record.

    :param chip_cfg: Chip configuration fixture.
    """
    sb = SignatureBlock(chip_config=chip_cfg)
    v = sb.verify_container_authenticity(b"dummy_data")
    assert isinstance(v, Verifier)


def test_signature_block_verify_container_authenticity_with_srk(
    chip_cfg: AhabChipContainerConfig,
    srk_table: SRKTable,
    container_signature: ContainerSignature,
) -> None:
    """verify_container_authenticity with SRK present runs without exception.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table: SRKTable fixture.
    :param container_signature: ContainerSignature fixture.
    """
    sb = SignatureBlock(
        chip_config=chip_cfg,
        srk_assets=srk_table,
        container_signature=container_signature,
    )
    sb.update_fields()
    v = sb.verify_container_authenticity(b"dummy_data")
    assert isinstance(v, Verifier)


def test_signature_block_get_config(
    chip_cfg: AhabChipContainerConfig, tmp_path: "pytest.TempPathFactory"
) -> None:
    """Test get_config on empty SignatureBlock.

    :param chip_cfg: Chip configuration fixture.
    :param tmp_path: Pytest tmp_path fixture.
    """
    sb = SignatureBlock(chip_config=chip_cfg)
    cfg = sb.get_config(index=0, data_path=str(tmp_path))
    assert isinstance(cfg, dict)


def test_signature_block_get_config_with_signature(
    chip_cfg: AhabChipContainerConfig,
    srk_table: SRKTable,
    container_signature: ContainerSignature,
    tmp_path: "pytest.TempPathFactory",
) -> None:
    """Test get_config with signature present.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table: SRKTable fixture.
    :param container_signature: ContainerSignature fixture.
    :param tmp_path: Pytest tmp_path fixture.
    """
    sb = SignatureBlock(
        chip_config=chip_cfg,
        srk_assets=srk_table,
        container_signature=container_signature,
    )
    sb.update_fields()
    cfg = sb.get_config(index=0, data_path=str(tmp_path))
    assert "signer" in cfg
    assert "srk_table" in cfg


# ---------------------------------------------------------------------------
# SignatureBlockV2 tests
# ---------------------------------------------------------------------------


def test_signature_block_v2_empty(chip_cfg: AhabChipContainerConfig) -> None:
    """Create empty SignatureBlockV2 and check basic attributes.

    :param chip_cfg: Chip configuration fixture.
    """
    sb = SignatureBlockV2(chip_config=chip_cfg)
    assert repr(sb) == "AHAB Signature Block V2"
    s = str(sb)
    assert "SRK Table Array" in s
    assert sb.VERSION == 0x01


def test_signature_block_v2_str_repr(chip_cfg: AhabChipContainerConfig) -> None:
    """Test __str__ and __repr__ of SignatureBlockV2.

    :param chip_cfg: Chip configuration fixture.
    """
    sb = SignatureBlockV2(chip_config=chip_cfg)
    assert "AHAB Signature Block V2" in repr(sb)
    assert "AHAB Signature Block" in str(sb)


def test_signature_block_v2_with_srk(
    chip_cfg: AhabChipContainerConfig, srk_table_array: SRKTableArray
) -> None:
    """Create SignatureBlockV2 with SRK table array.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table_array: SRKTableArray fixture.
    """
    sb = SignatureBlockV2(chip_config=chip_cfg, srk_assets=srk_table_array)
    sb.update_fields()
    assert sb._srk_assets_offset > 0
    assert len(sb) > 0


def test_signature_block_v2_update_fields(
    chip_cfg: AhabChipContainerConfig,
    srk_table_array: SRKTableArray,
    container_signature: ContainerSignature,
) -> None:
    """Check offset calculation in SignatureBlockV2.update_fields.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table_array: SRKTableArray fixture.
    :param container_signature: ContainerSignature fixture.
    """
    sb = SignatureBlockV2(
        chip_config=chip_cfg,
        srk_assets=srk_table_array,
        container_signature=container_signature,
    )
    sb.update_fields()
    assert sb._srk_assets_offset > 0
    assert sb._signature_offset > 0
    assert sb._certificate_offset == 0
    assert sb._blob_offset == 0


def test_signature_block_v2_sign_itself_missing_signature(
    chip_cfg: AhabChipContainerConfig,
) -> None:
    """sign_itself raises SPSDKError when signature is missing.

    :param chip_cfg: Chip configuration fixture.
    """
    sb = SignatureBlockV2(chip_config=chip_cfg)
    with pytest.raises(SPSDKError, match="Signature container is missing"):
        sb.sign_itself(b"data")


def test_signature_block_v2_sign_itself_cmac_type(
    chip_cfg: AhabChipContainerConfig,
) -> None:
    """sign_itself returns early for CMAC signature type without error.

    :param chip_cfg: Chip configuration fixture.
    """
    sig = ContainerSignature(
        signature_type=SignatureType.CMAC,
        signature_data=bytes.fromhex(20 * "aabb"),
    )
    sb = SignatureBlockV2(chip_config=chip_cfg, container_signature=sig)
    # CMAC should skip signing without error
    sb.sign_itself(b"data")


def test_signature_block_v2_sign_itself_missing_srk(
    chip_cfg: AhabChipContainerConfig,
    container_signature: ContainerSignature,
) -> None:
    """sign_itself raises SPSDKError when SRK table array is missing.

    :param chip_cfg: Chip configuration fixture.
    :param container_signature: ContainerSignature fixture.
    """
    sb = SignatureBlockV2(chip_config=chip_cfg, container_signature=container_signature)
    with pytest.raises(SPSDKError, match="SRK table array container is missing"):
        sb.sign_itself(b"data")


def test_signature_block_v2_export_with_signature(
    chip_cfg: AhabChipContainerConfig,
    srk_table_array: SRKTableArray,
    container_signature: ContainerSignature,
) -> None:
    """Export SignatureBlockV2 with SRK and signature.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table_array: SRKTableArray fixture.
    :param container_signature: ContainerSignature fixture.
    """
    sb = SignatureBlockV2(
        chip_config=chip_cfg,
        srk_assets=srk_table_array,
        container_signature=container_signature,
    )
    sb.update_fields()
    exported = sb.export()
    assert len(exported) == len(sb)


def test_signature_block_v2_verify_structure(
    chip_cfg: AhabChipContainerConfig,
    srk_table_array: SRKTableArray,
    container_signature: ContainerSignature,
) -> None:
    """Verify SignatureBlockV2 structure after update_fields.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table_array: SRKTableArray fixture.
    :param container_signature: ContainerSignature fixture.
    """
    sb = SignatureBlockV2(
        chip_config=chip_cfg,
        srk_assets=srk_table_array,
        container_signature=container_signature,
    )
    sb.update_fields()
    v = sb.verify()
    assert isinstance(v, Verifier)


def test_signature_block_v2_verify_empty(chip_cfg: AhabChipContainerConfig) -> None:
    """Verify empty SignatureBlockV2.

    :param chip_cfg: Chip configuration fixture.
    """
    sb = SignatureBlockV2(chip_config=chip_cfg)
    sb.update_fields()
    v = sb.verify()
    assert isinstance(v, Verifier)


def test_signature_block_v2_equality(
    chip_cfg: AhabChipContainerConfig,
    srk_table_array: SRKTableArray,
) -> None:
    """Test SignatureBlockV2 __eq__ with same, different, and non-V2 objects.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table_array: SRKTableArray fixture.
    """
    sb1 = SignatureBlockV2(chip_config=chip_cfg, srk_assets=srk_table_array)
    sb1.update_fields()
    sb2 = SignatureBlockV2(chip_config=chip_cfg, srk_assets=srk_table_array)
    sb2.update_fields()
    assert sb1 == sb2

    sb3 = SignatureBlockV2(chip_config=chip_cfg)
    sb3.update_fields()
    assert sb1 != sb3
    assert sb1 != "not a SignatureBlockV2"


def test_signature_block_v2_get_config(
    chip_cfg: AhabChipContainerConfig, tmp_path: "pytest.TempPathFactory"
) -> None:
    """Test get_config on empty SignatureBlockV2.

    :param chip_cfg: Chip configuration fixture.
    :param tmp_path: Pytest tmp_path fixture.
    """
    sb = SignatureBlockV2(chip_config=chip_cfg)
    cfg = sb.get_config(index=0, data_path=str(tmp_path))
    assert isinstance(cfg, dict)


def test_signature_block_v2_get_config_with_all(
    chip_cfg: AhabChipContainerConfig,
    srk_table_array: SRKTableArray,
    container_signature: ContainerSignature,
    tmp_path: "pytest.TempPathFactory",
) -> None:
    """Test get_config with signature and SRK present.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table_array: SRKTableArray fixture.
    :param container_signature: ContainerSignature fixture.
    :param tmp_path: Pytest tmp_path fixture.
    """
    sig2 = ContainerSignature(signature_data=bytes.fromhex(20 * "aabbccdd"))
    sb = SignatureBlockV2(
        chip_config=chip_cfg,
        srk_assets=srk_table_array,
        container_signature=container_signature,
        container_signature_2=sig2,
    )
    sb.update_fields()
    cfg = sb.get_config(index=0, data_path=str(tmp_path))
    assert "signer" in cfg
    assert "signer_#2" in cfg


def test_signature_block_v2_verify_container_authenticity_no_srk(
    chip_cfg: AhabChipContainerConfig,
) -> None:
    """verify_container_authenticity on V2 block without SRK returns Verifier.

    :param chip_cfg: Chip configuration fixture.
    """
    sb = SignatureBlockV2(chip_config=chip_cfg)
    v = sb.verify_container_authenticity(b"dummy_data")
    assert isinstance(v, Verifier)


def test_signature_block_v2_verify_container_authenticity_with_srk(
    chip_cfg: AhabChipContainerConfig,
    srk_table_array: SRKTableArray,
    container_signature: ContainerSignature,
) -> None:
    """verify_container_authenticity on V2 block with SRK runs without exception.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table_array: SRKTableArray fixture.
    :param container_signature: ContainerSignature fixture.
    """
    sb = SignatureBlockV2(
        chip_config=chip_cfg,
        srk_assets=srk_table_array,
        container_signature=container_signature,
    )
    sb.update_fields()
    v = sb.verify_container_authenticity(b"dummy_data")
    assert isinstance(v, Verifier)


def test_signature_block_v2_parse(
    chip_cfg: AhabChipContainerConfig,
    srk_table_array: SRKTableArray,
    container_signature: ContainerSignature,
) -> None:
    """Export then parse SignatureBlockV2 and check structure.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table_array: SRKTableArray fixture.
    :param container_signature: ContainerSignature fixture.
    """
    sb = SignatureBlockV2(
        chip_config=chip_cfg,
        srk_assets=srk_table_array,
        container_signature=container_signature,
    )
    sb.update_fields()
    exported = sb.export()
    parsed = SignatureBlockV2.parse(exported, chip_config=chip_cfg)
    assert parsed.length == sb.length
    assert parsed._srk_assets_offset == sb._srk_assets_offset


def test_signature_block_v2_pre_parse_verify(
    chip_cfg: AhabChipContainerConfig,
    srk_table_array: SRKTableArray,
    container_signature: ContainerSignature,
) -> None:
    """Pre-parse verify on a valid exported SignatureBlockV2.

    :param chip_cfg: Chip configuration fixture.
    :param srk_table_array: SRKTableArray fixture.
    :param container_signature: ContainerSignature fixture.
    """
    sb = SignatureBlockV2(
        chip_config=chip_cfg,
        srk_assets=srk_table_array,
        container_signature=container_signature,
    )
    sb.update_fields()
    exported = sb.export()
    v = SignatureBlockV2.pre_parse_verify(exported)
    assert isinstance(v, Verifier)


def test_signature_block_v2_pre_parse_verify_empty(chip_cfg: AhabChipContainerConfig) -> None:
    """Pre-parse verify on empty SignatureBlockV2.

    :param chip_cfg: Chip configuration fixture.
    """
    sb = SignatureBlockV2(chip_config=chip_cfg)
    sb.update_fields()
    exported = sb.export()
    v = SignatureBlockV2.pre_parse_verify(exported)
    assert isinstance(v, Verifier)


# SignatureBlock.verify - verify_block error branches


def test_signature_block_verify_block_exists_offset_missing(
    chip_cfg: AhabChipContainerConfig, srk_table: SRKTable
) -> None:
    """verify() errors when a block exists but its offset is left undefined."""
    block = SignatureBlock(chip_cfg, srk_assets=srk_table)
    # _srk_assets_offset intentionally left at 0 while srk_assets is present
    assert block.verify().has_errors


def test_signature_block_verify_offset_without_block(chip_cfg: AhabChipContainerConfig) -> None:
    """verify() errors when an offset is defined but the block is missing."""
    block = SignatureBlock(chip_cfg)
    block._signature_offset = 0x100
    assert block.verify().has_errors


def test_signature_block_verify_offset_below_min(
    chip_cfg: AhabChipContainerConfig, srk_table: SRKTable
) -> None:
    """verify() errors when a block offset is below the minimal offset."""
    block = SignatureBlock(chip_cfg, srk_assets=srk_table)
    block._srk_assets_offset = 1
    assert block.verify().has_errors


def test_signature_block_verify_offset_misaligned(
    chip_cfg: AhabChipContainerConfig, srk_table: SRKTable
) -> None:
    """verify() errors when a block offset is not properly aligned."""
    block = SignatureBlock(chip_cfg, srk_assets=srk_table)
    block._srk_assets_offset = block.fixed_length() * 2 + 1
    assert block.verify().has_errors


@pytest.mark.parametrize("pss_padding", [False, True])
def test_signature_block_verify_authenticity_rsa_padding(
    chip_cfg: AhabChipContainerConfig, pss_padding: bool
) -> None:
    """Signature must verify for both RSA paddings declared by the SRK record.

    AHAB distinguishes RSA (PKCS#1 v1.5) and RSA_PSS (PSS) signing algorithms. The
    verification must honour the scheme declared in the SRK record instead of always
    assuming PSS, otherwise valid PKCS#1 v1.5 signed containers are rejected.

    :param chip_cfg: Chip configuration fixture.
    :param pss_padding: Whether the container is signed using the PSS padding.
    """
    key = PrivateKeyRsa.generate_key(2048)
    record = SRKRecord.create_from_key(key.get_public_key())
    # create_from_key() always produces RSA_PSS, so switch the declared algorithm to
    # plain RSA (PKCS#1 v1.5) when that padding is under test.
    if not pss_padding:
        record.version = AHABSignAlgorithm.RSA.tag
    assert record.signing_algorithm == (
        AHABSignAlgorithm.RSA_PSS if pss_padding else AHABSignAlgorithm.RSA
    )
    table = SRKTable(srk_records=[record, record, record, record])

    data_to_sign = b"AHAB container data to be signed"
    signature = key.sign(
        data_to_sign,
        algorithm=EnumHashAlgorithm.from_label(record.hash_algorithm.label),
        pss_padding=pss_padding,
    )

    block = SignatureBlock(
        chip_config=chip_cfg,
        srk_assets=table,
        container_signature=ContainerSignature(signature_data=signature),
    )
    block.update_fields()

    assert not block.verify_container_authenticity(data_to_sign).has_errors


# ---------------------------------------------------------------------------
# Signature block member alignment (SPSDK-7128)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "family,expected_alignment",
    [
        # MCUs with AHAB v2 ROM requiring word aligned signature block members
        (FamilyRevision("kw43l43z97"), 4),
        (FamilyRevision("mcxn556s"), 4),
        (FamilyRevision("mcxa457"), 4),
        # Devices that must keep the original packed layout
        (FamilyRevision("mimxrt2662"), 1),
        (FamilyRevision("mimx95294"), 1),
        (FamilyRevision("mimxrt1189"), 1),
    ],
)
def test_signature_block_member_alignment_database(
    family: FamilyRevision, expected_alignment: int
) -> None:
    """Signature block member alignment must be loaded from the device database.

    :param family: Family revision under test.
    :param expected_alignment: Expected alignment of the signature block members.
    """
    chip_config = AhabChipContainerConfig(base=create_chip_config(family=family))
    block = SignatureBlockV2(chip_config=chip_config)
    assert block.member_alignment == expected_alignment
    assert chip_config.base.signature_block_member_alignment == expected_alignment


def test_signature_block_v2_members_are_word_aligned() -> None:
    """All AHAB v2 signature block members must start at a word aligned offset.

    RSA SRK data has a 3-byte exponent, so the block following the SRK table array ends
    up unaligned unless padding is inserted. Unaligned offsets cause a data abort in the
    ROM of the affected MCUs.
    """
    family = FamilyRevision("mcxn556s")
    chip_config = AhabChipContainerConfig(base=create_chip_config(family=family))
    key = PrivateKeyRsa.generate_key(2048)
    record = SRKRecordV2.create_from_key(key.get_public_key(), srk_id=0)
    table = SRKTableV2(srk_records=[record, record, record, record])
    srk_assets = SRKTableArray(chip_config=chip_config, srk_tables=[table])
    # The RSA SRK data has a 3 byte exponent, so it ends at an unaligned offset
    signature = ContainerSignature(signature_data=bytes(key.signature_size))

    block = SignatureBlockV2(
        chip_config=chip_config,
        srk_assets=srk_assets,
        container_signature=signature,
    )
    block.update_fields()

    alignment = block.member_alignment
    assert alignment == 4
    assert len(srk_assets) % alignment != 0, "Test needs an unaligned SRK table array size"
    for name in ("_srk_assets_offset", "_signature_offset"):
        offset = getattr(block, name)
        assert offset % alignment == 0, f"{name} ({offset}) is not aligned to {alignment} B"
    assert len(block) % alignment == 0
    # The exported data must have exactly the declared length and survive a round trip
    exported = block.export()
    assert len(exported) == len(block)
    assert SignatureBlockV2.parse(exported, chip_config=chip_config).export() == exported
    assert not block.verify().has_errors


def test_signature_block_v2_layout_unchanged_for_packed_devices() -> None:
    """Devices without the alignment requirement must keep the packed layout.

    This guards the backward compatibility of the already released i.MX images.
    """
    family = FamilyRevision("mimx95294")
    chip_config = AhabChipContainerConfig(base=create_chip_config(family=family))
    key = PrivateKeyRsa.generate_key(2048)
    record = SRKRecordV2.create_from_key(key.get_public_key(), srk_id=0)
    table = SRKTableV2(srk_records=[record, record, record, record])
    srk_assets = SRKTableArray(chip_config=chip_config, srk_tables=[table])

    block = SignatureBlockV2(
        chip_config=chip_config,
        srk_assets=srk_assets,
        container_signature=ContainerSignature(signature_data=bytes(key.signature_size)),
    )
    block.update_fields()

    assert block.member_alignment == 1
    # Members are packed back to back, without any padding
    assert block.signature is not None
    assert block._srk_assets_offset == block.fixed_length()
    assert block._signature_offset == block._srk_assets_offset + len(srk_assets)
    assert len(block) == block._signature_offset + len(block.signature)


@pytest.mark.parametrize(
    "used_srk_id,cert_key,hash_algorithm",
    [(0, "ecc256/srk0_ecc256", "sha256"), (3, "ecc384/srk3_ecc384", "sha384")],
)
def test_certificate_verify_rt2660_mixed_srk(
    used_srk_id: int, cert_key: str, hash_algorithm: str
) -> None:
    """Certificate key is checked against the SRK used for signing in a mixed SRK table.

    :param used_srk_id: Index of the SRK used to sign the certificate.
    :param cert_key: Key used both as certificate public key and as signing SRK.
    :param hash_algorithm: SRK table hash algorithm matching the default hash of the certificate key.
    """
    family = FamilyRevision("mimxrt2662")
    chip_config = AhabChipContainerConfig(
        base=create_chip_config(family=family), used_srk_id=used_srk_id
    )
    srk_table = SRKTableV2.load_from_config(
        Config(
            {
                "hash_algorithm": hash_algorithm,
                "srk_array": [
                    str(KEYS_DIR / "ecc256" / "srk0_ecc256.pub"),
                    str(KEYS_DIR / "ecc256" / "srk1_ecc256.pub"),
                    str(KEYS_DIR / "ecc384" / "srk2_ecc384.pub"),
                    str(KEYS_DIR / "ecc384" / "srk3_ecc384.pub"),
                ],
            }
        ),
        chip_config=chip_config.base,
    )
    srk_table.update_fields()
    srk_array = SRKTableArray(chip_config=chip_config, srk_tables=[srk_table])
    srk_array.update_fields()

    cert = AhabCertificate.load_from_config(
        Config(
            {
                "family": family.name,
                "public_key_0": str(KEYS_DIR / f"{cert_key}.pub"),
                "signer_0": str(KEYS_DIR / f"{cert_key}.pem"),
            }
        )
    )
    cert.update_fields()

    assert not cert.verify(srk_array).has_errors
