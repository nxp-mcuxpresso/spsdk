#!/usr/bin/env python
#
# Copyright 2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""Tests for spsdk/dice/utils.py covering key utility functions."""

import logging
import os

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from spsdk.crypto.dilithium import IS_DILITHIUM_SUPPORTED
from spsdk.crypto.keys import EccCurve, PrivateKeyEcc, PrivateKeyMLDSA, PublicKey, SPSDKEncoding
from spsdk.dice.data_container import DataEntry, PayloadType, TPDataContainer
from spsdk.dice.exceptions import SPSDKDICEError
from spsdk.dice.utils import (
    HADDiff,
    ProveGenuinity,
    get_supported_devices,
    get_x509_name,
    reconstruct_ecc_key,
    serialize_ecc_key,
)
from spsdk.exceptions import SPSDKError
from spsdk.utils.family import FamilyRevision

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# get_supported_devices
# ---------------------------------------------------------------------------


def test_get_supported_devices_returns_list() -> None:
    """get_supported_devices must return a non-empty list of FamilyRevision."""
    devices = get_supported_devices()
    assert isinstance(devices, list)
    assert len(devices) > 0
    assert all(isinstance(d, FamilyRevision) for d in devices)


@pytest.mark.parametrize(
    "family_name",
    ["mcxn236", "mcxn235", "mcxa457", "mcxa286", "mcxa287", "mcxa557", "mcxa566", "mcxa577"],
)
def test_get_supported_devices_mcx(family_name: str) -> None:
    """MCXN236, MCXA457, and their aliases must be available to DICE clients."""
    assert FamilyRevision(family_name) in get_supported_devices()


@pytest.mark.parametrize("family_name", ["mcxn236", "mcxn235"])
def test_haddiff_mcxn23x(family_name: str) -> None:
    """MCXN23x must decode critical HAD differences using the shared register layout."""
    diff = HADDiff(FamilyRevision(family_name, "a0"))
    expected = bytes(diff.had_length)
    actual = b"\x00\x00\x00\x01" + expected[4:]

    assert diff.get_diff(expected, expected) == []
    differences = diff.get_diff(expected, actual, critical_only=True)
    assert len(differences) == 1
    expected_field, actual_field = differences[0]
    assert expected_field.name == actual_field.name == "CFG_LC_STATE"
    assert expected_field.get_value() == 0
    assert actual_field.get_value() == 1


# ---------------------------------------------------------------------------
# reconstruct_ecc_key
# ---------------------------------------------------------------------------


def _make_raw_xy() -> bytes:
    """Generate a valid raw 64-byte X||Y representation of a P-256 point."""
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    nums = pub.public_numbers()
    x_bytes = nums.x.to_bytes(32, byteorder="big")
    y_bytes = nums.y.to_bytes(32, byteorder="big")
    return x_bytes + y_bytes


def test_reconstruct_ecc_key_from_bytes() -> None:
    """reconstruct_ecc_key should accept raw bytes and return valid key."""
    raw = _make_raw_xy()
    key = reconstruct_ecc_key(raw)
    assert isinstance(key, ec.EllipticCurvePublicKey)


def test_reconstruct_ecc_key_from_hex_string() -> None:
    """reconstruct_ecc_key should accept a hex string."""
    raw = _make_raw_xy()
    hex_str = raw.hex()
    key = reconstruct_ecc_key(hex_str)
    assert isinstance(key, ec.EllipticCurvePublicKey)


def test_reconstruct_ecc_key_round_trip() -> None:
    """Key reconstructed from raw bytes should match the original key."""
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    nums = pub.public_numbers()
    raw = nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")

    reconstructed = reconstruct_ecc_key(raw)
    r_nums = reconstructed.public_numbers()
    assert r_nums.x == nums.x
    assert r_nums.y == nums.y


# ---------------------------------------------------------------------------
# serialize_ecc_key
# ---------------------------------------------------------------------------


def test_serialize_ecc_key_returns_pem() -> None:
    """serialize_ecc_key should return a PEM string."""
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    pem = serialize_ecc_key(pub)
    assert isinstance(pem, str)
    assert "BEGIN PUBLIC KEY" in pem


def test_serialize_ecc_key_round_trip() -> None:
    """Serialized key can be re-parsed to the same public numbers."""
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    pem = serialize_ecc_key(pub)

    loaded = load_pem_public_key(pem.encode("utf-8"))
    assert isinstance(loaded, ec.EllipticCurvePublicKey)
    assert loaded.public_numbers() == pub.public_numbers()


# ---------------------------------------------------------------------------
# get_x509_name
# ---------------------------------------------------------------------------


def test_get_x509_name_returns_tuple() -> None:
    """get_x509_name should return (Name, bytes)."""
    from spsdk.crypto.keys import PublicKeyEcc

    priv = ec.generate_private_key(ec.SECP256R1())
    pub_ecc = PublicKeyEcc(priv.public_key())
    name, key_hash = get_x509_name("Test Device", pub_ecc)
    from cryptography import x509

    assert isinstance(name, x509.Name)
    assert isinstance(key_hash, bytes)
    assert len(key_hash) == 20


def test_get_x509_name_common_name() -> None:
    """get_x509_name should embed the given common name in the certificate Name."""
    from cryptography import x509

    from spsdk.crypto.keys import PublicKeyEcc

    priv = ec.generate_private_key(ec.SECP256R1())
    pub_ecc = PublicKeyEcc(priv.public_key())
    cn = "My Custom CN"
    name, _ = get_x509_name(cn, pub_ecc)
    cn_attr = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    assert cn_attr[0].value == cn


def test_get_x509_name_with_full_der() -> None:
    """get_x509_name with use_full_der_for_serial should still produce valid output."""
    from spsdk.crypto.keys import PublicKeyEcc

    priv = ec.generate_private_key(ec.SECP256R1())
    pub_ecc = PublicKeyEcc(priv.public_key())
    _, key_hash = get_x509_name("Test", pub_ecc, use_full_der_for_serial=True)
    assert isinstance(key_hash, bytes)
    assert len(key_hash) == 20


# ---------------------------------------------------------------------------
# HADDiff
# ---------------------------------------------------------------------------


# We need a family that actually supports DICE in the database.
# Use the first one returned by get_supported_devices().
@pytest.fixture(scope="module")
def dice_family() -> FamilyRevision:
    """Return the first DICE-supported family revision that has register specs."""
    from spsdk.utils.family import get_db

    for family in get_supported_devices():
        try:
            db = get_db(family)
            db.get_str("dice", "reg_spec")
            return family
        except Exception:  # noqa: BLE001
            logger.debug("Skipping DICE family without DICE register specs")
            continue
    pytest.skip("No DICE-supported family with register specs found")


def test_haddiff_init(dice_family: FamilyRevision) -> None:
    """HADDiff should initialize without error for a supported family."""
    diff = HADDiff(dice_family)
    assert diff.had_length > 0


def test_haddiff_identical_data_no_diffs(dice_family: FamilyRevision) -> None:
    """Identical HAD data should produce zero differences."""
    diff = HADDiff(dice_family)
    data = bytes(diff.had_length)
    differences = diff.get_diff(data, data)
    assert differences == []


def test_haddiff_wrong_expected_length(dice_family: FamilyRevision) -> None:
    """get_diff should raise SPSDKDICEError when expected length is wrong."""
    diff = HADDiff(dice_family)
    wrong = bytes(diff.had_length - 1)
    correct = bytes(diff.had_length)
    with pytest.raises(SPSDKDICEError, match="Expected HAD length"):
        diff.get_diff(wrong, correct)


def test_haddiff_wrong_actual_length(dice_family: FamilyRevision) -> None:
    """get_diff should raise SPSDKDICEError when actual length is wrong."""
    diff = HADDiff(dice_family)
    correct = bytes(diff.had_length)
    wrong = bytes(diff.had_length + 1)
    with pytest.raises(SPSDKDICEError, match="Actual HAD length"):
        diff.get_diff(correct, wrong)


def test_haddiff_from_hex_string(dice_family: FamilyRevision) -> None:
    """get_diff should accept hex strings as arguments."""
    diff = HADDiff(dice_family)
    data_hex = "00" * diff.had_length
    differences = diff.get_diff(data_hex, data_hex)
    assert differences == []


def test_haddiff_critical_only_flag(dice_family: FamilyRevision) -> None:
    """critical_only=True should return a subset of all differences."""
    diff = HADDiff(dice_family)
    data_a = bytes(diff.had_length)
    # Flip a byte to create a difference
    data_b = bytearray(diff.had_length)
    data_b[0] ^= 0xFF

    all_diffs = diff.get_diff(data_a, bytes(data_b), critical_only=False)
    critical_diffs = diff.get_diff(data_a, bytes(data_b), critical_only=True)
    # critical subset must be <= all diffs
    assert len(critical_diffs) <= len(all_diffs)


# ---------------------------------------------------------------------------
# ProveGenuinity.create_cert
# ---------------------------------------------------------------------------


def _create_pg_response(*device_keys: PublicKey) -> bytes:
    """Create a Prove Genuinity response containing the given device public keys."""
    cert_container = TPDataContainer()
    for device_key in device_keys:
        cert_container.add_entry(
            DataEntry(
                payload=device_key.export(SPSDKEncoding.NXP),
                payload_type=PayloadType.NXP_DIE_ID_AUTH_PUK.tag,
            )
        )
    response = TPDataContainer()
    response.add_entry(
        DataEntry(
            payload=cert_container.export(), payload_type=PayloadType.NXP_DIE_ID_AUTH_CERT.tag
        )
    )
    return response.export()


@pytest.mark.skipif(not IS_DILITHIUM_SUPPORTED, reason="spsdk-pqc not installed")
def test_create_cert_legacy_mldsa_ca_key_without_public_portion(
    tests_root_dir: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """create_cert must sign with a legacy ML-DSA-87 CA key stored without the public portion."""
    from cryptography import x509

    full_ca_key = PrivateKeyMLDSA.load(
        os.path.join(tests_root_dir, "_data", "keys", "mldsa87", "srk0_mldsa87.pem")
    )
    ca_public_key = full_ca_key.get_public_key()
    ca_private_data = full_ca_key.export(encoding=SPSDKEncoding.NXP)[
        : -len(ca_public_key.public_numbers)
    ]
    device_key = PrivateKeyMLDSA.generate_key(level=5).get_public_key()
    response = _create_pg_response(
        PrivateKeyEcc.generate_key(EccCurve.SECP384R1).get_public_key(), device_key
    )

    cert_data = ProveGenuinity.create_cert(
        response=response,
        ca_prk=ca_private_data,
        ca_puk=ca_public_key.export(SPSDKEncoding.PEM),
        ca_name="Test CA",
    )

    cert = x509.load_der_x509_certificate(cert_data)
    assert device_key.export(SPSDKEncoding.DER) in cert.tbs_certificate_bytes
    assert ca_public_key.verify_signature(
        cert.signature, cert.tbs_certificate_bytes, prehashed=True
    )
    assert capsys.readouterr().out == ""


def test_create_cert_no_key_match_error_hides_ca_private_key() -> None:
    """create_cert error about missing key type match must not contain the CA private key."""
    ca_key = PrivateKeyEcc.generate_key(EccCurve.SECP384R1)
    response = _create_pg_response(PrivateKeyMLDSA.generate_key(level=5).get_public_key())

    with pytest.raises(SPSDKError) as exc_info:
        ProveGenuinity.create_cert(response=response, ca_prk=ca_key.export())

    assert repr(ca_key) in str(exc_info.value)
    assert hex(ca_key.d) not in str(exc_info.value)
