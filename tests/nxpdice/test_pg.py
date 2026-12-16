#!/usr/bin/env python
#
# Copyright 2025-2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""SPSDK NXP DICE Prove Genuinity testing module.

This module contains test cases for the NXP DICE Prove Genuinity functionality,
validating both ECDSA and hybrid cryptographic response mechanisms.
"""

import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from spsdk.apps.nxpdice import main as nxpdice_main
from spsdk.crypto.hash import EnumHashAlgorithm
from spsdk.crypto.keys import EccCurve, PrivateKeyEcc, PrivateKeyMLDSA, SPSDKEncoding
from spsdk.dice.data_container import (
    AuthenticationType,
    DataAuthenticationEntry,
    DataEntry,
    PayloadType,
    TPDataContainer,
)
from spsdk.dice.utils import ProveGenuinity
from spsdk.exceptions import SPSDKError
from spsdk.utils.database import DatabaseManager
from spsdk.utils.family import FamilyRevision, get_db
from spsdk.utils.misc import load_binary, write_file
from tests.cli_runner import CliRunner

HybridKeys = tuple[PrivateKeyEcc, PrivateKeyMLDSA]

#: Tags of the ECDSA and ML-DSA authentication entries in the NXP device certificate
NXP_CERT_TAGS = (AuthenticationType.ECDSA.tag, AuthenticationType.MLDSA.tag)
#: Tags of the device ECDSA and ML-DSA signatures in the hybrid sample response
DEVICE_TAGS = (AuthenticationType.MLDSA.tag, AuthenticationType.NONE.tag)
#: Errors of an invalid ECDSA or ML-DSA signature; the ECDSA signature is verified first
ECDSA_FAILED = r"Authentication failed for ECDSA \(entry #0\)"
MLDSA_FAILED = r"Authentication failed for MLDSA \(entry #1\)"

# RAM reserved by the mimxrtl3450 ROM (inclusive range, reported by the reserved-regions property)
MIMXRTL3450_RESERVED_RAM = (0x2000_0000, 0x2001_7FFF)


def test_pg_ecdsa_response(cli_runner: CliRunner, data_dir: str) -> None:
    """Test ECDSA response for Prove Genuinity.

    This test verifies that the nxpdice CLI can successfully validate an ECDSA
    response using the verify-pg-response command with the provided response file
    and public key.

    :param cli_runner: CLI test runner for invoking commands
    :param data_dir: Directory path containing test data files
    :raises AssertionError: If the CLI command fails or returns non-zero exit code
    """

    result = cli_runner.invoke(
        nxpdice_main,
        [
            "verify-pg-response",
            "-r",
            f"{data_dir}/ecdsa_response.bin",
            "-k",
            f"{data_dir}/prod_p384.puk.bin",
        ],
    )
    assert result.exit_code == 0, f"Command failed with output: {result.output}"


def test_pg_hybrid_response(cli_runner: CliRunner, data_dir: str) -> None:
    """Test Hybrid response for Prove Genuinity.

    This test verifies that the nxpdice CLI can successfully validate a hybrid cryptographic
    response using both ML-DSA and P-384 public keys for the Prove Genuinity functionality.

    :param cli_runner: CLI test runner for invoking command line operations.
    :param data_dir: Directory path containing test data files including response and key files.
    """
    result = cli_runner.invoke(
        nxpdice_main,
        [
            "verify-pg-response",
            "-r",
            f"{data_dir}/hybrid_response.bin",
            "-k",
            f"{data_dir}/prod_hyb_mldsa.puk.bin",
            "-k",
            f"{data_dir}/prod_hyb_p384.puk.bin",
        ],
    )
    assert result.exit_code == 0, f"Command failed with output: {result.output}"


def _corrupt_last_entry(data: bytes) -> bytes:
    """Flip one byte of the last entry of a container (the ML-DSA signature in hybrid records).

    :param data: Exported container.
    :return: Container with corrupted last entry.
    """
    corrupted = bytearray(data)
    corrupted[-0x800] ^= 0xFF
    return bytes(corrupted)


def test_pg_hybrid_response_corrupted_mldsa_signature(
    cli_runner: CliRunner, data_dir: str, tmp_path: Path
) -> None:
    """Test that a hybrid response with a corrupted device ML-DSA signature is rejected.

    :param cli_runner: CLI test runner for invoking command line operations.
    :param data_dir: Directory path containing test data files including response and key files.
    :param tmp_path: Temporary directory for the corrupted response.
    """
    response_path = str(tmp_path / "hybrid_response.bin")
    response = load_binary(f"{data_dir}/hybrid_response.bin")
    write_file(_corrupt_last_entry(response), response_path, mode="wb")
    result = cli_runner.invoke(
        nxpdice_main,
        [
            "verify-pg-response",
            "-r",
            response_path,
            "-k",
            f"{data_dir}/prod_hyb_mldsa.puk.bin",
            "-k",
            f"{data_dir}/prod_hyb_p384.puk.bin",
        ],
        expected_code=-1,
    )
    assert "Authentication failed for MLDSA (entry #1)" in str(result.exception)


@pytest.mark.parametrize("record", ["nxp_cert", "pg_response"])
def test_pg_verify_ecdsa_response_invalid_signature(data_dir: str, record: str) -> None:
    """Test that an ECDSA response with an invalid ECDSA signature is rejected.

    The signature of the NXP device certificate is verified before the response signature, so an
    invalid certificate signature must be rejected by the certificate check.

    :param data_dir: Directory path containing test data files including response and key files.
    :param record: Record with the invalid signature: NXP device certificate or response.
    """
    response = load_binary(f"{data_dir}/ecdsa_response.bin")
    container = TPDataContainer.parse(response)
    if record == "nxp_cert":
        container = TPDataContainer.parse(
            container.get_entry(PayloadType.NXP_DIE_ID_AUTH_CERT).payload
        )
    signature = container.get_auth_entries()[0].payload
    corrupted = bytearray(response)
    corrupted[response.index(signature)] ^= 0xFF
    messages: list[str] = []
    with pytest.raises(SPSDKError, match=ECDSA_FAILED):
        ProveGenuinity.verify_response(
            bytes(corrupted),
            [load_binary(f"{data_dir}/prod_p384.puk.bin")],
            print_fn=messages.append,
        )
    cert_passed = "Authentication certificate signature(s) validation passed" in messages
    assert cert_passed == (record == "pg_response")


@pytest.fixture(scope="module", name="hybrid_keys")
def hybrid_keys_fixture() -> dict[str, HybridKeys]:
    """Generate ECDSA P-384 and ML-DSA-87 keys of the NXP product, the device and the DICE CA.

    :return: Dictionary of private key pairs.
    """
    return {
        name: (
            PrivateKeyEcc.generate_key(curve_name=EccCurve.SECP384R1),
            PrivateKeyMLDSA.generate_key(level=5),
        )
        for name in ("prod", "device", "dice_ca")
    }


def _public_keys(keys: HybridKeys) -> list[bytes]:
    """Get raw public keys of a key pair.

    :param keys: ECDSA and ML-DSA private keys.
    :return: Raw ECDSA and ML-DSA public keys.
    """
    return [key.get_public_key().export(SPSDKEncoding.NXP) for key in keys]


def _hybrid_signed(
    entries: list[DataEntry],
    keys: HybridKeys,
    tags: tuple[int, int],
    mldsa_replaced_by_ecdsa: bool = False,
    valid: tuple[bool, bool] = (True, True),
) -> bytes:
    """Create a container signed by ECDSA P-384 and ML-DSA-87.

    :param entries: Data entries of the container.
    :param keys: ECDSA and ML-DSA private keys for signing.
    :param tags: Tags of the ECDSA and ML-DSA authentication entries.
    :param mldsa_replaced_by_ecdsa: Use a second ECDSA signature instead of the ML-DSA one.
    :param valid: Validity of the ECDSA and the ML-DSA signature.
    :return: Exported container.
    """
    ecdsa_key, mldsa_key = keys
    container = TPDataContainer()
    for entry in entries:
        container.add_entry(entry)
    ecdsa_entry = DataAuthenticationEntry(payload=bytes(96), payload_type=tags[0])
    # ML-DSA-87 signature (0x1213 bytes) followed by one padding byte
    second_entry = DataAuthenticationEntry(
        payload=bytes(96 if mldsa_replaced_by_ecdsa else 0x1214), payload_type=tags[1]
    )
    container.add_entry(ecdsa_entry)
    container.add_entry(second_entry)
    # the signed data contain the container header with the size of all entries
    data_to_sign = container.get_tbs_data()
    ecdsa_entry.payload = ecdsa_key.sign(data_to_sign)
    if mldsa_replaced_by_ecdsa:
        second_entry.payload = ecdsa_key.sign(data_to_sign)
    else:
        mldsa_signature = mldsa_key.sign(data_to_sign, algorithm=EnumHashAlgorithm.SHA512)
        second_entry.payload = mldsa_signature + b"\x00"
    # an invalid signature has its first byte flipped
    for entry, signature_valid in zip((ecdsa_entry, second_entry), valid, strict=True):
        if not signature_valid:
            entry.payload = bytes([entry.payload[0] ^ 0xFF]) + entry.payload[1:]
    return container.export()


def _pg_response(
    hybrid_keys: dict[str, HybridKeys],
    cert_valid: tuple[bool, bool] = (True, True),
    response_valid: tuple[bool, bool] = (True, True),
    mldsa_replaced_by_ecdsa: bool = False,
) -> bytes:
    """Create a hybrid Prove Genuinity response with the layout of the hybrid sample response.

    The device signs the response also when the NXP device certificate in it is invalid.

    :param hybrid_keys: Key pairs of the NXP product, the device and the DICE CA.
    :param cert_valid: Validity of the ECDSA and the ML-DSA signature of the NXP device certificate.
    :param response_valid: Validity of the ECDSA and the ML-DSA signature of the response.
    :param mldsa_replaced_by_ecdsa: Sign the response by two ECDSA signatures instead of hybrid.
    :return: Prove Genuinity response.
    """
    cert_entries = [
        DataEntry(bytes(16), PayloadType.NXP_DIE_ECID_ID_UID.tag),
        DataEntry(bytes(16), PayloadType.NXP_DIE_RFC4122v4_ID_UUID.tag),
    ]
    cert_entries += [
        DataEntry(puk, PayloadType.NXP_DIE_ID_AUTH_PUK.tag)
        for puk in _public_keys(hybrid_keys["device"])
    ]
    cert = _hybrid_signed(cert_entries, hybrid_keys["prod"], NXP_CERT_TAGS, valid=cert_valid)
    response_entries = [
        DataEntry(bytes(16), PayloadType.CHALLENGE.tag),
        DataEntry(bytes(16), PayloadType.PLATFORM_DATA.tag),
        DataEntry(bytes(48), PayloadType.ROM_PATCH_HASH.tag),
        DataEntry(cert, PayloadType.NXP_DIE_ID_AUTH_CERT.tag),
    ]
    return _hybrid_signed(
        response_entries,
        hybrid_keys["device"],
        DEVICE_TAGS,
        mldsa_replaced_by_ecdsa=mldsa_replaced_by_ecdsa,
        valid=response_valid,
    )


def _verify_hybrid_record(
    hybrid_keys: dict[str, HybridKeys], record: str, valid: tuple[bool, bool]
) -> bool:
    """Create a hybrid record with valid or invalid signatures and verify it.

    A record that contains the tested record is signed validly over it, as a device signs its
    Prove Genuinity response also when its NXP device certificate is invalid.

    :param hybrid_keys: Key pairs of the NXP product, the device and the DICE CA.
    :param record: Tested record: "nxp_cert", "pg_response" or "dice_csr".
    :param valid: Validity of the ECDSA and the ML-DSA signature of the tested record.
    :return: Verification result.
    """
    prod_keys = _public_keys(hybrid_keys["prod"])
    if record == "nxp_cert":
        return ProveGenuinity.verify_response(
            _pg_response(hybrid_keys, cert_valid=valid), prod_keys
        )
    if record == "pg_response":
        return ProveGenuinity.verify_response(
            _pg_response(hybrid_keys, response_valid=valid), prod_keys
        )
    csr_entries = [
        DataEntry(_pg_response(hybrid_keys), PayloadType.NXP_DIE_ID_AUTH_CERT.tag),
        DataEntry(bytes(16), PayloadType.CHALLENGE.tag),
    ]
    csr = _hybrid_signed(csr_entries, hybrid_keys["dice_ca"], DEVICE_TAGS, valid=valid)
    return ProveGenuinity.verify_csr(csr, prod_keys, _public_keys(hybrid_keys["dice_ca"]))[0]


@pytest.mark.parametrize(
    "ecdsa_valid, mldsa_valid, error",
    [
        pytest.param(True, True, None, id="tc1_ecdsa_good_mldsa_good"),
        pytest.param(True, False, MLDSA_FAILED, id="tc2_ecdsa_good_mldsa_bad"),
        pytest.param(False, True, ECDSA_FAILED, id="tc3_ecdsa_bad_mldsa_good"),
        pytest.param(False, False, ECDSA_FAILED, id="tc4_ecdsa_bad_mldsa_bad"),
    ],
)
@pytest.mark.parametrize("record", ["nxp_cert", "pg_response", "dice_csr"])
def test_verify_hybrid_record_signatures(
    hybrid_keys: dict[str, HybridKeys],
    record: str,
    ecdsa_valid: bool,
    mldsa_valid: bool,
    error: str | None,
) -> None:
    """Test that a hybrid record is good only when both its ECDSA and ML-DSA signatures are good.

    :param hybrid_keys: Key pairs of the NXP product, the device and the DICE CA.
    :param record: Tested record: NXP device certificate, Prove Genuinity response or DICE CSR.
    :param ecdsa_valid: The ECDSA P-384 signature of the record is valid.
    :param mldsa_valid: The ML-DSA-87 signature of the record is valid.
    :param error: Expected error message pattern, None if the record is good.
    """
    valid = (ecdsa_valid, mldsa_valid)
    if error is None:
        assert _verify_hybrid_record(hybrid_keys, record, valid)
    else:
        with pytest.raises(SPSDKError, match=error):
            _verify_hybrid_record(hybrid_keys, record, valid)


def test_pg_verify_hybrid_response_mldsa_replaced_by_ecdsa(
    hybrid_keys: dict[str, HybridKeys],
) -> None:
    """Test that a hybrid response with a second ECDSA signature instead of ML-DSA is rejected.

    :param hybrid_keys: Key pairs of the NXP product, the device and the DICE CA.
    """
    response = _pg_response(hybrid_keys, mldsa_replaced_by_ecdsa=True)
    with pytest.raises(
        SPSDKError, match="Number of ML-DSA keys does not match number of ML-DSA signatures"
    ):
        ProveGenuinity.verify_response(response, _public_keys(hybrid_keys["prod"]))


def test_pg_verify_hybrid_response_one_product_key(hybrid_keys: dict[str, HybridKeys]) -> None:
    """Test that the key count error of a hybrid NXP device certificate lists both signatures.

    :param hybrid_keys: Key pairs of the NXP product, the device and the DICE CA.
    """
    ecdsa_prod_key = _public_keys(hybrid_keys["prod"])[0]
    with pytest.raises(
        SPSDKError,
        match=r"Number of keys \(1\) does not match number of signatures \(2: ECDSA, ML-DSA-87\)",
    ):
        ProveGenuinity.verify_response(_pg_response(hybrid_keys), [ecdsa_prod_key])


@pytest.mark.parametrize("family_name", ["mcxa457", "mcxn556s"])
@pytest.mark.parametrize(
    "mode, method, response_file",
    [
        (ProveGenuinity.Mode.ECDSA, "tp_prove_genuinity", "ecdsa_response.bin"),
        (ProveGenuinity.Mode.HYBRID, "tp_prove_genuinity_hybrid", "hybrid_response.bin"),
    ],
)
def test_pg_get_response(
    data_dir: str, family_name: str, mode: ProveGenuinity.Mode, method: str, response_file: str
) -> None:
    """Test that the response buffer of the device fits both the ECDSA and the hybrid response.

    :param data_dir: Directory path containing test data files.
    :param family_name: Device supporting both the ECDSA and the hybrid Prove Genuinity.
    :param mode: Prove Genuinity mode.
    :param method: Expected McuBoot method.
    :param response_file: Sample response of the mode.
    """
    response = load_binary(f"{data_dir}/{response_file}")
    with patch("spsdk.dice.utils.McuBoot") as mock_mboot_class:
        mock_mboot = mock_mboot_class.return_value.__enter__.return_value
        getattr(mock_mboot, method).return_value = len(response)
        mock_mboot.read_memory.return_value = response
        family = FamilyRevision(family_name)
        assert ProveGenuinity.get_response(family, MagicMock(), mode=mode) == response
    _, buffer_size = getattr(mock_mboot, method).call_args.args
    assert buffer_size >= len(response)


def test_pg_get_response_larger_than_buffer() -> None:
    """Test that a Prove Genuinity response larger than the response buffer is rejected."""
    family = FamilyRevision("mcxa457")
    buffer_size = get_db(family).get_int(DatabaseManager.DICE, "buffer_size")
    with patch("spsdk.dice.utils.McuBoot") as mock_mboot_class:
        mock_mboot = mock_mboot_class.return_value.__enter__.return_value
        mock_mboot.tp_prove_genuinity_hybrid.return_value = buffer_size + 1
        with pytest.raises(SPSDKError, match="doesn't fit into the response buffer"):
            ProveGenuinity.get_response(family, MagicMock(), mode=ProveGenuinity.Mode.HYBRID)
    mock_mboot.read_memory.assert_not_called()


@pytest.mark.parametrize(
    "mode, method, response_file",
    [
        ("ecdsa", "tp_prove_genuinity", "ecdsa_response.bin"),
        ("hybrid", "tp_prove_genuinity_hybrid", "hybrid_response.bin"),
    ],
)
def test_pg_get_response_mimxrtl3450(
    cli_runner: CliRunner,
    data_dir: str,
    tmp_path: Path,
    mode: str,
    method: str,
    response_file: str,
) -> None:
    """Test getting the Prove Genuinity response from mimxrtl3450.

    The simulated device reads the challenge from the buffer given by the host and writes the
    response into the same buffer. Like the real device, it rejects the request when the response
    does not fit into the buffer. The buffer must not overlap the RAM reserved by the ROM.

    :param cli_runner: CLI test runner for invoking commands.
    :param data_dir: Directory path containing test data files.
    :param tmp_path: Temporary directory for the output file.
    :param mode: Prove Genuinity mode passed to the CLI.
    :param method: McuBoot method that sends the Prove Genuinity command in this mode.
    :param response_file: File with the response returned by the simulated device.
    """
    response = load_binary(os.path.join(data_dir, response_file))
    challenge = bytes(range(16))
    memory: dict[int, bytes] = {}

    def write_memory(address: int, data: bytes) -> bool:
        """Store data into the simulated device memory.

        :param address: Start address of the data.
        :param data: Data to store.
        :return: Always True.
        """
        memory[address] = data
        return True

    def prove_genuinity(address: int, buffer_size: int) -> int | None:
        """Replace the challenge in the buffer with the response if the response fits.

        :param address: Address of the buffer with the challenge.
        :param buffer_size: Size of the buffer.
        :return: Length of the response, None if the response does not fit into the buffer.
        """
        assert memory[address] == challenge
        if len(response) > buffer_size:
            return None
        memory[address] = response
        return len(response)

    output = tmp_path / "pg_response.bin"
    with (
        patch(
            "spsdk.apps.utils.common_cli_options.load_interface_config",
            return_value=MagicMock(IDENTIFIER="uart", get_scan_args=dict),
        ),
        patch("spsdk.apps.utils.common_cli_options.MbootProtocolBase.get_interface_class"),
        patch("spsdk.dice.utils.McuBoot") as mboot_class,
    ):
        mboot = mboot_class.return_value.__enter__.return_value
        mboot.write_memory.side_effect = write_memory
        getattr(mboot, method).side_effect = prove_genuinity
        mboot.read_memory.side_effect = lambda address, length: memory[address][:length]
        cli_runner.invoke(
            nxpdice_main,
            [
                "get-pg-response",
                "-f",
                "mimxrtl3450",
                "-m",
                mode,
                "-ch",
                challenge.hex(),
                "-o",
                str(output),
            ],
        )

    assert load_binary(str(output)) == response
    address, buffer_size = getattr(mboot, method).call_args.args
    reserved_start, reserved_end = MIMXRTL3450_RESERVED_RAM
    assert address > reserved_end or address + buffer_size - 1 < reserved_start
