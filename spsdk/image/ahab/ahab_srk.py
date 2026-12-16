#!/usr/bin/env python
#
# Copyright 2021-2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""SPSDK AHAB container Super Root Keys (SRK) management utilities.

This module provides functionality for creating, parsing, verifying and exporting
Super Root Keys used in AHAB (Advanced High Assurance Boot) secure boot implementations.
The module supports multiple cryptographic algorithms including RSA, ECDSA, SM2, and
post-quantum cryptography (Dilithium/ML-DSA).
"""

import logging
import math
import os
from collections.abc import Sequence
from struct import pack, unpack
from typing import ClassVar, TypeAlias, TypedDict, TypeVar, cast

from typing_extensions import Self

from spsdk.crypto.hash import EnumHashAlgorithm, get_hash
from spsdk.crypto.keys import (
    IS_DILITHIUM_SUPPORTED,
    IS_LMS_SUPPORTED,
    IS_OSCCA_SUPPORTED,
    EccCurve,
    PublicKey,
    PublicKeyDilithium,
    PublicKeyEcc,
    PublicKeyLMS,
    PublicKeyMLDSA,
    PublicKeyRsa,
    PublicKeySM2,
)
from spsdk.crypto.utils import extract_public_key
from spsdk.exceptions import (
    SPSDKError,
    SPSDKLengthError,
    SPSDKUnsupportedOperation,
    SPSDKValueError,
)
from spsdk.image.ahab.ahab_abstract_interfaces import (
    HeaderContainer,
    HeaderContainerData,
    HeaderContainerInverted,
)
from spsdk.image.ahab.ahab_data import (
    RESERVED,
    AhabChipConfig,
    AhabChipContainerConfig,
    AHABSignAlgorithm,
    AHABSignHashAlgorithm,
    AHABTags,
    get_hash_algorithm_enum,
    get_signature_algorithm_enum,
)
from spsdk.utils.config import Config
from spsdk.utils.misc import (
    LITTLE_ENDIAN,
    UINT8,
    UINT16,
    Endianness,
    bytes_to_print,
    extend_block,
    find_file,
    value_to_bytes,
    write_file,
)
from spsdk.utils.spsdk_enum import SpsdkEnum
from spsdk.utils.verifier import Verifier, VerifierResult

logger = logging.getLogger(__name__)
_EXPECTED_PUBLIC_KEY_TYPE_ATTR = "_expected_public_key_type"
_EXPECTED_PUBLIC_KEY_TYPES_ATTR = "_expected_public_key_types"


def _clone_config_with_expected_public_key_type(
    config: Config, expected_public_key_type: type[PublicKey] | None
) -> Config:
    """Clone config and attach an internal public-key type hint for ambiguous raw key formats."""
    cloned = Config(config)
    if expected_public_key_type is not None:
        setattr(cloned, _EXPECTED_PUBLIC_KEY_TYPE_ATTR, expected_public_key_type)
    return cloned


def _get_expected_public_key_type(config: Config) -> type[PublicKey] | None:
    """Get an internal public-key type hint from config."""
    return cast(type[PublicKey] | None, getattr(config, _EXPECTED_PUBLIC_KEY_TYPE_ATTR, None))


K = TypeVar("K")
V = TypeVar("V")


def get_key_by_val(dictionary: dict[K, V], val: V) -> K:
    """Get dictionary key by its value.

    Searches through the provided dictionary to find the key that corresponds to the given value.

    :param dictionary: Dictionary to search in.
    :param val: Value to search for in the dictionary.
    :raises SPSDKValueError: In case that dictionary doesn't contain the value.
    :return: Key corresponding to the given value.
    """
    for key, value in dictionary.items():
        if value == val:
            return key
    raise SPSDKValueError(
        f"The requested value [{val}] in dictionary [{dictionary}] is not available."
    )


class KeyParameters(TypedDict):
    """Parameters for creating an SRK record from a key."""

    signing_algorithm: SpsdkEnum
    hash_type: SpsdkEnum
    key_size: int


class SRKRecordBase(HeaderContainerInverted):
    """SRK (Super Root Key) record representation for AHAB container SRK tables.

    This class manages SRK record data containing cryptographic key information for various
    signing algorithms including RSA, ECDSA, SM2, and Dilithium/ML-DSA. It handles the
    binary structure and provides access to key parameters and metadata.
    SRK Record Binary Format::

        +-----+---------------------------------------------------------------+
        |Off  |    Byte 3    |    Byte 2      |    Byte 1    |     Byte 0     |
        +-----+---------------------------------------------------------------+
        |0x00 |    Tag       |         Length of SRK         | Signing Algo   |
        +-----+---------------------------------------------------------------+
        |0x04 |    Hash Algo | Key Size/Curve |    Not Used  |   SRK Flags    |
        +-----+---------------------------------------------------------------+
        |0x08 | RSA modulus len / ECDSA X len | RSA exponent len / ECDSA Y len|
        |     |                Dilithium Raw keys length                      |
        +-----+---------------------------------------------------------------+
        |0x0C |                 SRK record general data                       |
        +-----+---------------------------------------------------------------+

    :cvar KEY_SIZES: Mapping of key type identifiers to their parameter lengths.
    :cvar ECC_KEY_TYPE: Mapping of ECC curves to their type identifiers.
    :cvar RSA_KEY_TYPE: Mapping of RSA key sizes to their type identifiers.
    :cvar DILITHIUM_KEY_TYPE: Mapping of Dilithium security levels to type identifiers.
    :cvar MLDSA_KEY_TYPE: Mapping of ML-DSA parameter sets to type identifiers.
    """

    TAG = AHABTags.SRK_RECORD
    VERSION = AHABSignAlgorithm.tags()
    ECC_KEY_TYPE: ClassVar[dict[EccCurve, int]] = {
        EccCurve.SECP521R1: 0x3,
        EccCurve.SECP384R1: 0x2,
        EccCurve.SECP256R1: 0x1,
    }
    RSA_KEY_TYPE: ClassVar[dict[int, int]] = {2048: 0x5, 3072: 0x6, 4096: 0x7}
    SM2_KEY_TYPE = 0x8
    DILITHIUM_KEY_TYPE: ClassVar[dict[int, int]] = {3: 0x9, 5: 0xA}
    MLDSA_KEY_TYPE: ClassVar[dict[int, int]] = {65: 0x9, 87: 0xA}
    LMS_KEY_TYPE: ClassVar[dict[int, int]] = {32: 0xB, 24: 0xC}

    # Dictionary of key sizes for different algorithms.
    KEY_SIZES: ClassVar[dict[int, tuple[int, int]]] = {
        0x1: (32, 32),  # PRIME256V1: (32, 32) bytes for X and Y coordinates
        0x2: (48, 48),  # SEC384R1: (48, 48) bytes for X and Y coordinates
        0x3: (66, 66),  # SEC521R1: (66, 66) bytes for X and Y coordinates
        0x5: (256, 4),  # RSA2048: (256, 4) bytes for modulus and exponent
        0x6: (384, 4),  # RSA3072: (384, 4) bytes for modulus and exponent
        0x7: (512, 4),  # RSA4096: (512, 4) bytes for modulus and exponent
        0x8: (32, 32),  # SM2: (32, 32) bytes for X and Y coordinates
        0x9: (1952, 0),  # Dilithium 3 / ML-DSA-65: (1952, 0) bytes for raw key data
        0xA: (2592, 0),  # Dilithium 5 / ML-DSA-87: (2592, 0) bytes for raw key data
        0xB: (56, 0),  # LMS SHA256 key
        0xC: (48, 0),  # LMS SHA256-192 key
    }

    FLAGS_CA_MASK = 0x80
    DIFF_ATTRIBUTES_VALUES: ClassVar[list[str]] = [
        "version",
        "hash_algorithm",
        "key_size",
        "srk_flags",
        "crypto_params",
    ]

    def __init__(
        self,
        src_key: PublicKey | None = None,
        signing_algorithm: SpsdkEnum | None = None,
        hash_type: SpsdkEnum | None = None,
        key_size: int = 0,
        srk_flags: int = 0,
        crypto_params: bytes = b"",
        legacy_rsa_exponent_size: bool = False,
        chip_config: AhabChipConfig | None = None,
    ):
        """Initialize AHAB SRK Record object.

        Creates a new SRK (Super Root Key) Record for AHAB (Advanced High Assurance Boot)
        with specified cryptographic parameters and key information.

        :param src_key: Source public key used to create the SRKRecord, defaults to None.
        :param signing_algorithm: Signing algorithm type for the SRK record.
        :param hash_type: Hash algorithm type used for cryptographic operations.
        :param key_size: Size of the cryptographic key or curve in bits.
        :param srk_flags: Configuration flags for the SRK record.
        :param crypto_params: Cryptographic parameters - RSA modulus (big endian), ECDSA X
            coordinate (big endian), or hash of SRK data.
        :param legacy_rsa_exponent_size: Enable legacy 4-byte RSA exponent size for backward
            compatibility with older implementations.
        """
        # Get the appropriate enum classes
        sig_enum = get_signature_algorithm_enum(chip_config)
        hash_enum = get_hash_algorithm_enum(chip_config)

        # Use default values if not provided
        if signing_algorithm is None:
            signing_algorithm = sig_enum.from_label("RSA_PSS")
        if hash_type is None:
            hash_type = hash_enum.from_label("SHA256")

        super().__init__(
            tag=self.TAG,
            length=-1,
            version=signing_algorithm,
        )
        self.chip_config = chip_config
        self.src_key = src_key
        self.hash_algorithm = hash_type
        self.key_size = key_size
        self.srk_flags = srk_flags
        self.crypto_params = crypto_params
        self.legacy_rsa_exponent_size = legacy_rsa_exponent_size
        self._param_lengths: tuple[int, int] | None = None

    @property
    def key_sizes(self) -> tuple[int, int]:
        """Get the key parameter sizes for the current key.

        This property determines the sizes of the key parameters based on the key_size attribute.
        For RSA keys, it calculates the actual exponent size if a source key is available.
        The returned tuple contains:
        - For RSA keys: (modulus_size, exponent_size) in bytes
        - For ECDSA keys: (x_coordinate_size, y_coordinate_size) in bytes
        - For SM2 keys: (x_coordinate_size, y_coordinate_size) in bytes
        - For Dilithium/ML-DSA keys: (raw_key_size, 0) in bytes

        :raises SPSDKError: If the key_size value is not supported.
        :return: Tuple containing the sizes of the two key parameters in bytes.
        """
        # If we have parsed parameter lengths, use them
        if self._param_lengths:
            return self._param_lengths

        if self.key_size not in self.KEY_SIZES:
            raise SPSDKError(f"Key size value is not supported: {self.key_size}")

        key_sizes = self.KEY_SIZES[self.key_size]
        key_size_0 = key_sizes[0]
        key_size_1 = key_sizes[1]

        # For RSA keys, check if we need to use actual exponent size
        if self.signing_algorithm in [
            AHABSignAlgorithm.RSA,
            AHABSignAlgorithm.RSA_PSS,
        ]:
            if self.legacy_rsa_exponent_size:
                # Use legacy 4-byte exponent size
                key_size_1 = key_sizes[1]  # This is already 4 from KEY_SIZES
            elif self.src_key:
                assert isinstance(self.src_key, PublicKeyRsa)
                key_size_1 = math.ceil(int(self.src_key.e).bit_length() / 8)
                # Warn user about potential compatibility issues
                if key_size_1 != 4:
                    logger.info(
                        f"RSA exponent size is {key_size_1} bytes (not the legacy 4 bytes). "
                        f"If you previously used older SPSDK versions and need backward compatibility, "
                        f"consider using the 'rsa_exponent_legacy_size: true' option in your SRK configuration."
                    )

                # Ensure even with src_key, the exponent size is within bounds
                if key_size_1 > 65535:
                    logger.warning(
                        f"RSA exponent size {key_size_1} exceeds maximum allowed value of 65535, "
                        f"using default size {key_sizes[1]}"
                    )
                    key_size_1 = key_sizes[1]
            else:
                # Calculate actual exponent size with bounds checking
                if self.crypto_params and len(self.crypto_params) > key_size_0:
                    key_size_1 = len(self.crypto_params) - key_size_0
                    # Ensure the exponent size is within valid bounds (1-65535)
                    if key_size_1 <= 0 or key_size_1 > 65535:
                        logger.warning(
                            f"Invalid calculated exponent size {key_size_1}, "
                            f"using default size {key_sizes[1]}"
                        )
                        key_size_1 = key_sizes[1]
                else:
                    # Use default if crypto_params is too short or empty
                    key_size_1 = key_sizes[1]

        # For non-RSA keys or if we don't have crypto_params yet, use the default sizes
        self._param_lengths = (key_size_0, key_size_1)
        return self._param_lengths

    @property
    def parameter_lengths(self) -> bytes:
        """Get parameter lengths field as bytes.

        Packs the key sizes into a binary format using little-endian byte order
        with two 16-bit unsigned integers representing the parameter lengths.

        :return: Binary representation of parameter lengths field containing key sizes.
        """
        key_sizes = self.key_sizes
        return pack(LITTLE_ENDIAN + UINT16 + UINT16, key_sizes[0], key_sizes[1])

    @classmethod
    def _crypto_params_length(cls, parameter_lengths: bytes) -> int:
        """Decode crypto parameters length from parameter lengths bytes.

        The method unpacks two 16-bit unsigned integers from the input bytes and returns
        their sum as the total length of crypto parameters.

        :param parameter_lengths: Byte data containing two packed 16-bit length values.
        :return: Combined length of crypto parameters as integer.
        """
        len1, len2 = unpack(LITTLE_ENDIAN + UINT16 + UINT16, parameter_lengths[:4])
        return len1 + len2

    @property
    def signing_algorithm(self) -> SpsdkEnum:
        """Get signing algorithm used by this SRK record.

        Converts the internal version tag into the corresponding AHABSignAlgorithm enum value.

        :return: The signing algorithm as an AHABSignAlgorithm enum value.
        """
        sig_enum = get_signature_algorithm_enum(self.chip_config)
        return sig_enum.from_tag(self.version)

    def __eq__(self, other: object) -> bool:
        """Check equality of two SRK (Super Root Key) objects.

        Compares this SRK object with another object by checking the hash algorithm,
        key size, SRK flags, and cryptographic parameters in addition to the parent
        class equality check.

        :param other: Object to compare with this SRK instance.
        :return: True if objects are equal, False otherwise.
        """
        return isinstance(other, type(self)) and (  # pylint: disable=too-many-boolean-expressions
            super().__eq__(other)
            and self.hash_algorithm == other.hash_algorithm
            and self.key_size == other.key_size
            and self.srk_flags == other.srk_flags
            and self.crypto_params == other.crypto_params
        )

    def __len__(self) -> int:
        """Get the total length of the SRK table including crypto parameters.

        The length includes the base SRK table size plus the size of all
        associated cryptographic parameters.

        :return: Total length in bytes of the SRK table with crypto parameters.
        """
        return super().__len__() + len(self.crypto_params)

    def __repr__(self) -> str:
        """Return string representation of AHAB SRK record.

        :return: String containing AHAB SRK record information with key name.
        """
        return f"AHAB SRK record, key: {self.get_key_name()}"

    def __str__(self) -> str:
        """Return string representation of AHAB SRK Record.

        Provides a formatted string containing the key name, SRK flags, and crypto
        parameters for debugging and logging purposes.

        :return: Formatted string representation of the AHAB SRK Record.
        """
        return (
            "AHAB SRK Record:\n"
            f"  Key:                {self.get_key_name()}\n"
            f"  SRK flags:          {hex(self.srk_flags)}\n"
            f"  Crypto param value: {bytes_to_print(self.crypto_params)}\n"
        )

    @classmethod
    def format(cls) -> str:
        """Get format string for binary representation of SRK table entry.

        The format string defines the structure used for packing/unpacking the binary
        data of a Super Root Key (SRK) table entry, including hash algorithm, key size,
        curve information, SRK flags, and crypto parameters length.

        :return: Format string compatible with struct module for binary operations.
        """
        return (
            super().format()
            + UINT8  # Hash Algorithm
            + UINT8  # Key Size / Curve
            + UINT8  # Not Used
            + UINT8  # SRK Flags
            + "4s"  # crypto_params_len
        )

    def update_fields(self) -> None:
        """Update all fields dependent on input values.

        This method automatically calculates and sets the length field if it's not
        properly initialized (i.e., if length is zero or negative).
        """
        if self.length <= 0:
            self.length = len(self)

    def export(self) -> bytes:
        """Export one SRK record in little endian format.

        The crypto parameters (X/Y for ECDSA or modulus/exponent) are kept in
        big endian form.

        :return: Bytes representing the SRK record container content.
        """
        return (
            pack(
                self.format(),
                self.tag,
                self.length,
                self.version,
                self.hash_algorithm,
                self.key_size,
                RESERVED,
                self.srk_flags,
                self.parameter_lengths,
            )
            + self.crypto_params
        )

    def _verify(self, name: str) -> Verifier:
        """Verify AHAB SRK object data integrity.

        Performs comprehensive validation of the Super Root Key (SRK) object including
        header verification, signing algorithm validation, flag checks, hash algorithm
        verification, and crypto parameter length validation.

        :param name: Name identifier for the verification process.
        :return: Verifier object with loaded verification records and results.
        """

        def verify_flags() -> Verifier:
            """Verify SRK flags and create verification report.

            Creates a verifier object that validates the SRK (Super Root Key) flags,
            including range checks and CA (Certificate Authority) flag validation.

            :return: Verifier object containing SRK flags validation results.
            """
            ver_flags = Verifier("Flags")
            ver_flags.add_record_bit_range("Range", self.srk_flags, 8)
            ver_flags.add_record(
                "CA flag", VerifierResult.SUCCEEDED, bool(self.srk_flags & self.FLAGS_CA_MASK)
            )
            return ver_flags

        def verify_key_size() -> None:
            """Validate key size against the configured signing algorithm.

            Verifies that the key size is compatible with the current signing algorithm
            (RSA, RSA-PSS, ECDSA, or SM2) and adds appropriate verification records to
            the result object.
            """
            if self.signing_algorithm in (
                AHABSignAlgorithm.RSA,
                AHABSignAlgorithm.RSA_PSS,
            ):  # Signing algorithm RSA
                if self.key_size not in self.RSA_KEY_TYPE.values():
                    ret.add_record(
                        "Key size",
                        VerifierResult.ERROR,
                        f"Invalid Key size in match to RSA signing algorithm: {self.key_size}",
                    )
            elif self.signing_algorithm == AHABSignAlgorithm.ECDSA:  # Signing algorithm ECDSA
                if self.key_size not in self.ECC_KEY_TYPE.values():
                    ret.add_record(
                        "Key size",
                        VerifierResult.ERROR,
                        f"Invalid Key size in match to ECDSA signing algorithm: {self.key_size}",
                    )
            elif self.signing_algorithm == AHABSignAlgorithm.SM2:  # Signing algorithm SM2
                if self.key_size != self.SM2_KEY_TYPE:
                    ret.add_record(
                        "Key size",
                        VerifierResult.ERROR,
                        f"Invalid Key size in match to SM2 signing algorithm: {self.key_size}",
                    )
            else:
                ret.add_record("Key size", VerifierResult.SUCCEEDED, self.key_size)

        ret = Verifier(name, description="")
        key_sizes = self.key_sizes
        ret.add_child(self.verify_parsed_header())
        ret.add_child(self.verify_header())
        ret.add_record_enum("Signing algorithm", self.signing_algorithm, AHABSignAlgorithm)
        ret.add_child(verify_flags())
        ret.add_record_enum("Signing hash algorithm", self.hash_algorithm, AHABSignHashAlgorithm)
        ret.add_record_range("Crypto parameter 1 length", key_sizes[0], 32, 2592)
        ret.add_record_range("Crypto parameter 2 length", key_sizes[1], 0, 66)
        verify_key_size()
        return ret

    def verify(self, name: str) -> Verifier:
        """Verify SRK object data integrity.

        Validates the SRK (Super Root Key) object by checking if the actual length
        matches the computed length based on key sizes and fixed components.

        :param name: Name identifier for the verification context.
        :return: Verifier object with loaded verification records including any errors found.
        """
        ret = self._verify(name)
        key_sizes = self.key_sizes

        computed_length = self.fixed_length() + key_sizes[0] + key_sizes[1]

        if self.length != computed_length:
            ret.add_record(
                "SRK Length",
                VerifierResult.ERROR,
                f"Length of SRK:{self.length}" f", Required Length of SRK:{computed_length}",
            )

        return ret

    @classmethod
    def create_from_key(
        cls,
        public_key: PublicKey,
        srk_flags: int = 0,
        srk_id: int = 0,
        hash_algorithm: SpsdkEnum | None = None,
        legacy_rsa_exponent_size: bool = False,
        chip_config: AhabChipConfig | None = None,
    ) -> Self:
        """Create AHAB SRK instance from cryptographic key data.

        Converts a public key into an AHAB SRK (Super Root Key) table entry with appropriate
        cryptographic parameters. Supports RSA, ECC, and SM2 key types with automatic algorithm
        selection based on key characteristics.

        :param public_key: Public key object (RSA, ECC, or SM2) to convert.
        :param srk_flags: SRK configuration flags for the key entry.
        :param srk_id: Index position of key in the SRK table.
        :param hash_algorithm: Hash algorithm to use, defaults to key-type appropriate algorithm.
        :param legacy_rsa_exponent_size: Use 4-byte RSA exponent for backward compatibility.
        :param chip_config: Chip config
        :raises SPSDKValueError: Unsupported key size or invalid key parameters.
        :raises SPSDKUnsupportedOperation: Unsupported public key type.
        :return: New AHAB SRK instance configured with the provided key data.
        """
        if hasattr(public_key, "ca"):
            srk_flags |= cls.FLAGS_CA_MASK

        sig_enum = get_signature_algorithm_enum(chip_config)
        hash_enum = get_hash_algorithm_enum(chip_config)

        if isinstance(public_key, PublicKeyRsa):
            par_n: int = public_key.public_numbers.n
            par_e: int = public_key.public_numbers.e
            key_size = cls.RSA_KEY_TYPE[public_key.key_size]

            # Determine exponent size based on legacy mode
            if legacy_rsa_exponent_size:
                actual_e_size = 4  # Use legacy 4-byte size
                logger.info("Using legacy 4-byte RSA exponent size for backward compatibility")
            else:
                actual_e_size = math.ceil(par_e.bit_length() / 8)
                if actual_e_size != 4:
                    logger.info(
                        f"RSA exponent size is {actual_e_size} bytes (not the legacy 4 bytes). "
                        f"If you previously used older SPSDK versions and need backward compatibility, "
                        f"consider using the 'rsa_exponent_legacy_size: true' option in your configuration."
                    )
            return cls(
                src_key=public_key,
                signing_algorithm=sig_enum.from_label("RSA_PSS"),
                hash_type=(
                    hash_algorithm if hash_algorithm is not None else hash_enum.from_label("SHA256")
                ),
                key_size=key_size,
                srk_flags=srk_flags,
                crypto_params=par_n.to_bytes(
                    length=cls.KEY_SIZES[key_size][0], byteorder=Endianness.BIG.value
                )
                + par_e.to_bytes(length=actual_e_size, byteorder=Endianness.BIG.value),
                legacy_rsa_exponent_size=legacy_rsa_exponent_size,
                chip_config=chip_config,
            )

        if isinstance(public_key, PublicKeyEcc):
            par_x: int = public_key.x
            par_y: int = public_key.y
            key_size = cls.ECC_KEY_TYPE[public_key.curve]

            if public_key.key_size not in [256, 384, 521]:
                raise SPSDKValueError(
                    f"Unsupported ECC key for AHAB container: {public_key.key_size}"
                )
            if hash_algorithm is not None:
                hash_type = hash_algorithm
            else:
                _ecc_hash_label = {256: "SHA256", 384: "SHA384", 521: "SHA512"}
                hash_type = hash_enum.from_label(_ecc_hash_label[public_key.key_size])

            return cls(
                signing_algorithm=sig_enum.from_label("ECDSA"),
                hash_type=hash_type,
                key_size=key_size,
                srk_flags=srk_flags,
                crypto_params=par_x.to_bytes(
                    length=cls.KEY_SIZES[key_size][0], byteorder=Endianness.BIG.value
                )
                + par_y.to_bytes(length=cls.KEY_SIZES[key_size][1], byteorder=Endianness.BIG.value),
                chip_config=chip_config,
            )

        if IS_OSCCA_SUPPORTED and isinstance(public_key, PublicKeySM2):
            param1: bytes = value_to_bytes("0x" + public_key.public_numbers[:64], byte_cnt=32)
            param2: bytes = value_to_bytes("0x" + public_key.public_numbers[64:], byte_cnt=32)
            if len(param1 + param2) != 64:
                raise SPSDKValueError("Invalid length of the SM2 key")
            key_size = cls.SM2_KEY_TYPE
            return cls(
                src_key=public_key,
                signing_algorithm=sig_enum.from_label("SM2"),
                hash_type=(
                    hash_algorithm if hash_algorithm is not None else hash_enum.from_label("SM3")
                ),
                key_size=key_size,
                srk_flags=srk_flags,
                crypto_params=param1 + param2,
                chip_config=chip_config,
            )

        raise SPSDKUnsupportedOperation(f"Unsupported public key type: {type(public_key)}")

    @classmethod
    def parse(cls, data: bytes, chip_config: AhabChipConfig | None = None) -> Self:
        """Parse input binary chunk to the container object.

        The method parses binary data containing SRK (Super Root Key) record block and recreates
        the SRK record object. It handles both RSA and non-RSA keys, with special processing for
        RSA exponent size determination.

        :param data: Binary data with SRK record block to parse.
        :param chip_config: Optional chip configuration for dynamic enum resolution.
        :raises SPSDKLengthError: Invalid length of SRK record data block.
        :return: SRK record recreated from the binary data.
        """
        cls.check_container_head(data).validate()
        (
            _,  # tag
            container_length,
            signing_algo,
            hash_algo,
            key_size_curve,
            _,  # reserved
            srk_flags,
            parameters_len_raw,
        ) = unpack(cls.format(), data[: cls.fixed_length()])

        sig_enum = get_signature_algorithm_enum(chip_config)
        hash_enum = get_hash_algorithm_enum(chip_config)

        signing_algorithm = sig_enum.from_tag(signing_algo)
        hash_algorithm = hash_enum.from_tag(hash_algo)

        # Although we know from the total length, that we have enough bytes,
        # the crypto param lengths may be set improperly and we may get into trouble
        # while parsing. So we need to check the lengths as well.
        parameters_sizes = unpack(LITTLE_ENDIAN + UINT16 + UINT16, parameters_len_raw)
        parameters_len = cls._crypto_params_length(parameters_len_raw)
        cnt_len_computed = parameters_len + cls.fixed_length()
        if parameters_len + cls.fixed_length() > container_length:
            raise SPSDKLengthError(
                "Parsing error of SRK Record data."
                "SRK record lengths mismatch. Sum of lengths declared in container "
                f"({cnt_len_computed} (= {cls.fixed_length()} + "
                f"{parameters_len})) doesn't match total length declared in container ({container_length})!"
            )
        crypto_params = data[cls.fixed_length() : cls.fixed_length() + parameters_len]

        # For RSA keys, determine the actual exponent size
        rsa_labels = ["RSA", "RSA_PSS"]
        is_rsa = any(
            signing_algorithm == sig_enum.from_label(label)
            for label in rsa_labels
            if label in sig_enum.labels()
        )
        if is_rsa:
            modulus_size = cls.KEY_SIZES[key_size_curve][0]
            # The exponent starts after the modulus
            exponent_data = crypto_params[modulus_size:]
            # Find the actual exponent size by removing any trailing zeros
            actual_exponent_size = len(exponent_data)

            # Create the SRK record with the actual exponent
            srk_rec = cls(
                signing_algorithm=signing_algorithm,
                hash_type=hash_algorithm,
                key_size=key_size_curve,
                srk_flags=srk_flags,
                crypto_params=crypto_params[: modulus_size + actual_exponent_size],
                chip_config=chip_config,
            )
        else:
            # For non-RSA keys, use the existing approach
            srk_rec = cls(
                signing_algorithm=signing_algorithm,
                hash_type=hash_algorithm,
                key_size=key_size_curve,
                srk_flags=srk_flags,
                crypto_params=crypto_params,
                chip_config=chip_config,
            )

        srk_rec.length = container_length
        srk_rec._param_lengths = parameters_sizes
        srk_rec._parsed_header = HeaderContainerData.parse(binary=data, inverted=True)
        return srk_rec

    def get_key_name(self) -> str:
        """Get text key name in SRK record.

        The method determines the appropriate key name string based on the signing algorithm
        and key size. Supports RSA, RSA-PSS, ECDSA, SM2, Dilithium, ML-DSA and LMS algorithms.

        :return: Formatted key name string for the current signing algorithm and key size,
            or "Unknown Key name!" if algorithm is not recognized.
        """
        if self.signing_algorithm == AHABSignAlgorithm.RSA:
            return f"rsa{get_key_by_val(self.RSA_KEY_TYPE, self.key_size)}"
        if self.signing_algorithm == AHABSignAlgorithm.RSA_PSS:
            return f"rsa_pss{get_key_by_val(self.RSA_KEY_TYPE, self.key_size)}"
        if self.signing_algorithm == AHABSignAlgorithm.ECDSA:
            curve = get_key_by_val(self.ECC_KEY_TYPE, self.key_size)
            return curve.name
        if self.signing_algorithm == AHABSignAlgorithm.SM2:
            return "sm2"
        if self.signing_algorithm == AHABSignAlgorithm.DILITHIUM:
            return f"dilithium{get_key_by_val(self.DILITHIUM_KEY_TYPE, self.key_size)}"
        if self.signing_algorithm == AHABSignAlgorithm.ML_DSA:
            return f"mldsa{get_key_by_val(self.MLDSA_KEY_TYPE, self.key_size)}"
        if self.signing_algorithm == AHABSignAlgorithm.LMS:
            return f"lms{get_key_by_val(self.LMS_KEY_TYPE, self.key_size) * 8}"

        return "Unknown Key name!"

    def get_public_key(self) -> PublicKey:
        """Recreate the SRK public key.

        :raises SPSDKError: Unsupported public key.
        :return: The SRK public key object.
        """
        raise NotImplementedError()


class SRKRecord(SRKRecordBase):
    """SPSDK SRK Record for AHAB container operations.

    This class represents a Super Root Key (SRK) record as part of the SRK table
    in AHAB containers. It manages RSA and ECDSA signing algorithm information
    and provides cryptographic parameter access for secure boot operations.
    SRK Record Format::

        +-----+---------------------------------------------------------------+
        |Off  |    Byte 3    |    Byte 2      |    Byte 1    |     Byte 0     |
        +-----+---------------------------------------------------------------+
        |0x00 |    Tag       |         Length of SRK         | Signing Algo   |
        +-----+---------------------------------------------------------------+
        |0x04 |    Hash Algo | Key Size/Curve |    Not Used  |   SRK Flags    |
        +-----+---------------------------------------------------------------+
        |0x08 | RSA modulus len / ECDSA X len | RSA exponent len / ECDSA Y len|
        +-----+---------------------------------------------------------------+
        |0x0C | RSA modulus (big endian) / ECDSA X (big endian)               |
        +-----+---------------------------------------------------------------+
        |...  | RSA exponent (big endian) / ECDSA Y (big endian)              |
        +-----+---------------------------------------------------------------+

    """

    def __eq__(self, other: object) -> bool:
        """Check equality of two AHAB SRK objects.

        Compares this AHAB SRK object with another object for equality by checking the parent class
        equality and comparing crypto_param1 and crypto_param2 attributes.

        :param other: Object to compare with this AHAB SRK object.
        :return: True if objects are equal, False otherwise.
        """
        return bool(
            isinstance(other, type(self))
            and (
                super().__eq__(other)
                and self.crypto_param1 == other.crypto_param1
                and self.crypto_param2 == other.crypto_param2
            )
        )

    def __str__(self) -> str:
        """Get string representation of the AHAB SRK object.

        Provides a formatted string containing the parent class information along with
        the cryptographic parameters (param1 and param2) in a human-readable format.

        :return: Formatted string representation of the AHAB SRK object.
        """
        return super().__str__() + (
            f"  Param 1 value:      {bytes_to_print(self.crypto_param1)})\n"
            f"  Param 2 value:      {bytes_to_print(self.crypto_param2)})\n"
        )

    @property
    def crypto_param1(self) -> bytes:
        """Get the first crypto parameter from the crypto parameters buffer.

        Extracts the first cryptographic parameter based on the key size configuration.
        The length of the extracted parameter is determined by the first element of the
        KEY_SIZES tuple for the current key size.

        :return: First crypto parameter as bytes.
        """
        return self.crypto_params[: self.KEY_SIZES[self.key_size][0]]

    @property
    def crypto_param2(self) -> bytes:
        """Get the second crypto parameter from the key data.

        Extracts the second portion of crypto parameters based on the key size configuration.
        The split point is determined by the first element of the KEY_SIZES tuple for the
        current key size.

        :return: Second crypto parameter as bytes.
        """
        return self.crypto_params[self.KEY_SIZES[self.key_size][0] :]

    def verify(self, name: str) -> Verifier:
        """Verify AHAB SRK object data integrity.

        Validates the cryptographic parameters and attempts to restore the public key
        from the stored parameters. Checks parameter lengths against expected key sizes
        and verifies that the public key can be successfully reconstructed.

        :param name: Name identifier for the verification process.
        :return: Verifier object containing all validation results and records.
        """

        def verify_param_lengths() -> None:
            """Verify cryptographic parameter lengths against expected key sizes.

            Validates that crypto_param1 and crypto_param2 have the correct lengths
            according to the key sizes specification. Records verification results
            for each parameter, including success status with hex representation
            or error details for missing or incorrectly sized parameters.

            :raises SPSDKError: If verification fails due to invalid parameter lengths.
            """
            key_sizes = self.key_sizes
            if self.crypto_param1 is None:
                ret.add_record("Crypto parameter 1", VerifierResult.ERROR, "Not exists")

            elif len(self.crypto_param1) != key_sizes[0]:
                ret.add_record(
                    "Crypto parameter 1",
                    VerifierResult.ERROR,
                    f"Invalid length: {len(self.crypto_param1)} != {key_sizes[0]}",
                )
            else:
                ret.add_record(
                    "Crypto parameter 1", VerifierResult.SUCCEEDED, self.crypto_param1.hex()
                )

            if self.crypto_param2 is None:
                ret.add_record("Crypto parameter 2", VerifierResult.ERROR, "Not exists")
            elif len(self.crypto_param2) != key_sizes[1]:
                ret.add_record(
                    "Crypto parameter 2",
                    VerifierResult.ERROR,
                    f"Invalid length: {len(self.crypto_param2)} != {key_sizes[1]}",
                )
            else:
                ret.add_record(
                    "Crypto parameter 2", VerifierResult.SUCCEEDED, self.crypto_param2.hex()
                )

        ret = super().verify(name)
        verify_param_lengths()

        try:
            public_key = self.get_public_key()
            ret.add_record("Restore public key", VerifierResult.SUCCEEDED, str(public_key))
        except SPSDKError as exc:
            ret.add_record("Restore public key", VerifierResult.WARNING, str(exc.description))

        return ret

    def get_public_key(self) -> PublicKey:
        """Recreate the SRK public key from stored cryptographic parameters.

        The method reconstructs a public key object based on the signing algorithm and
        cryptographic parameters stored in the SRK. Supports RSA, RSA-PSS, ECDSA, and
        SM2 key types.

        :raises SPSDKUnsupportedOperation: Unsupported public key type or algorithm.
        :return: Recreated public key object corresponding to the SRK parameters.
        """
        par1 = int.from_bytes(self.crypto_param1, Endianness.BIG.value)
        par2 = int.from_bytes(self.crypto_param2, Endianness.BIG.value)

        if self.signing_algorithm in [
            AHABSignAlgorithm.RSA,
            AHABSignAlgorithm.RSA_PSS,
        ]:
            # RSA Key to store
            return PublicKeyRsa.recreate(modulus=par1, exponent=par2)

        if self.signing_algorithm == AHABSignAlgorithm.ECDSA:
            # ECDSA Key to store
            curve = get_key_by_val(self.ECC_KEY_TYPE, self.key_size)
            return PublicKeyEcc.recreate(par1, par2, curve=curve)

        if self.signing_algorithm == AHABSignAlgorithm.SM2 and IS_OSCCA_SUPPORTED:
            return PublicKeySM2.recreate(self.crypto_param1 + self.crypto_param2)

        raise SPSDKUnsupportedOperation("Unsupported public key type")


class SRKRecordV2(SRKRecordBase):
    """SRK (Super Root Key) record Version 2 for AHAB container SRK table.

    This class manages SRK records that hold cryptographic information for RSA, ECDSA, and Dilithium
    signing algorithms used in AHAB (Advanced High Assurance Boot) containers. It handles the binary
    format representation and validation of SRK data including algorithm parameters, key sizes, and
    cryptographic hashes.

    :cvar CRYPTO_PARAMS_LEN: Length of cryptographic parameters section (64 bytes).
    :cvar DIFF_ATTRIBUTES_OBJECTS: List of attributes used for object comparison.
    SRK Record V2 Binary Format::

        +-----+---------------------------------------------------------------+
        |Off  |    Byte 3    |    Byte 2      |    Byte 1    |     Byte 0     |
        +-----+---------------------------------------------------------------+
        |0x00 |    Tag       |         Length of SRK         | Signing Algo   |
        +-----+---------------------------------------------------------------+
        |0x04 |    Hash Algo | Key Size/Curve |    Not Used  |   SRK Flags    |
        +-----+---------------------------------------------------------------+
        |0x08 | RSA modulus len / ECDSA X len | RSA exponent len / ECDSA Y len|
        |     |                Dilithium Raw keys length                      |
        +-----+---------------------------------------------------------------+
        |0x0C |           Hash of public Key (SRK data) 512 Bits              |
        |0x4B |                                                               |
        +-----+---------------------------------------------------------------+

    """

    CRYPTO_PARAMS_LEN = 64
    DIFF_ATTRIBUTES_OBJECTS: ClassVar[list[str]] = ["srk_data"]

    def __init__(
        self,
        src_key: PublicKey | None = None,
        signing_algorithm: SpsdkEnum = AHABSignAlgorithm.RSA_PSS,
        hash_type: SpsdkEnum = AHABSignHashAlgorithm.SHA256,
        key_size: int = 0,
        srk_flags: int = 0,
        crypto_params: bytes = b"",
        legacy_rsa_exponent_size: bool = False,
        chip_config: AhabChipConfig | None = None,
    ):
        """Initialize AHAB SRK record with cryptographic parameters.

        Creates a new SRK (Super Root Key) record instance for AHAB (Advanced High Assurance Boot)
        with specified cryptographic algorithms and key material.

        :param src_key: Source public key used to create the SRKRecord.
        :param signing_algorithm: Signing algorithm type for the SRK record.
        :param hash_type: Hash algorithm type for the SRK record.
        :param key_size: Size of the cryptographic key or curve in bits.
        :param srk_flags: Configuration flags for the SRK record.
        :param crypto_params: Cryptographic parameters - RSA modulus (big endian), ECDSA X coordinate
            (big endian), or hash of SRK data.
        :param legacy_rsa_exponent_size: Whether to use legacy RSA exponent size format.
        """
        super().__init__(
            src_key,
            signing_algorithm,
            hash_type,
            key_size,
            srk_flags,
            crypto_params,
            legacy_rsa_exponent_size,
            chip_config=chip_config,
        )
        self.srk_data: SRKData | None = None

    def __eq__(self, other: object) -> bool:
        """Check equality between two AHAB SRK objects.

        Compares this AHAB SRK instance with another object for equality. The comparison
        includes both the parent class attributes and the crypto_params specific to this class.

        :param other: Object to compare with this AHAB SRK instance.
        :return: True if objects are equal, False otherwise.
        """
        return bool(
            isinstance(other, type(self))
            and super().__eq__(other)
            and self.crypto_params == other.crypto_params
        )

    def __str__(self) -> str:
        """Return string representation of the SRK table entry.

        Provides a formatted string containing the parent class information and the
        SRK data hash in hexadecimal format.

        :return: Formatted string representation of the SRK table entry.
        """
        return super().__str__() + f"  SRK Data Hash:      {bytes_to_print(self.crypto_params)}\n"

    @property
    def srk_data_hash(self) -> bytes:
        """Get SRK Data Hash value.

        Returns the cryptographic parameters that represent the SRK (Super Root Key) data hash
        used in AHAB container authentication.

        :return: SRK data hash as bytes.
        """
        return self.crypto_params

    @classmethod
    def _crypto_params_length(cls, parameter_lengths: bytes) -> int:
        """Decode crypto parameters length from parameter lengths data.

        This method returns a fixed length value for SRK record version 2, which uses
        a fixed 512-bit hash for the SRK Data container.

        :param parameter_lengths: Raw bytes containing parameter length information.
        :return: Length of crypto parameters in bytes.
        """
        # In case of SRK record version 2 the is fixed value of SRK Data container HASH of 512 bits
        return cls.CRYPTO_PARAMS_LEN

    def compute_srk_data_hash(self, srk_data: "SRKData") -> bytes:
        """Compute Hash of SRK data.

        The method computes a hash of the provided SRK data block using the configured hash
        algorithm and extends the result to 512 bits with padding.

        :param srk_data: SRK data block to compute hash from.
        :return: Hash extended to 512 bits of SRK Data.
        """
        return extend_block(
            get_hash(
                data=srk_data.export(),
                algorithm=EnumHashAlgorithm.from_label(self.hash_algorithm.label),
            ),
            length=self.CRYPTO_PARAMS_LEN,
            padding=RESERVED,
        )

    def update_fields(self) -> None:
        """Update all fields dependent on input values.

        This method updates the SRK (Super Root Key) data fields and computes
        the hash of the SRK data if crypto parameters are not already set.
        It ensures all dependent fields are properly synchronized.

        :raises SPSDKError: If SRK data update fails or hash computation encounters an error.
        """
        # Compute hash block if empty
        if self.srk_data:
            self.srk_data.update_fields()
            if not self.crypto_params:
                self.crypto_params = self.compute_srk_data_hash(self.srk_data)

        super().update_fields()

    def verify(self, name: str) -> Verifier:
        """Verify SRK (Super Root Key) object data integrity and cryptographic parameters.

        Performs comprehensive validation of the SRK data including hash verification,
        cryptographic parameter length checks, and public key restoration attempts.
        The verification covers both RSA and non-RSA key types with appropriate
        parameter validation for each algorithm type.

        :param name: Name identifier for the verification context
        :return: Verifier object containing all validation results and records
        """

        def verify_param_lengths() -> None:
            """Verify cryptographic parameter lengths for SRK data.

            Validates that the cryptographic parameters in the SRK data have the correct lengths
            based on the signing algorithm. For RSA algorithms, validates modulus and exponent
            sizes. For other algorithms, validates fixed-size parameters according to the
            algorithm specifications.

            :raises AssertionError: If srk_data is not an instance of SRKData.
            """
            assert isinstance(self.srk_data, SRKData)
            key_sizes = self.key_sizes

            if self.signing_algorithm in [
                AHABSignAlgorithm.RSA,
                AHABSignAlgorithm.RSA_PSS,
            ]:
                # For RSA keys, use actual sizes
                modulus_size = key_sizes[0]
                crypto_param1 = self.srk_data.data[:modulus_size]
                crypto_param2 = self.srk_data.data[modulus_size:]

                if len(crypto_param1) != modulus_size:
                    ret.add_record(
                        "SRK Data Crypto parameter 1",
                        VerifierResult.ERROR,
                        f"Invalid length: {len(crypto_param1)} != {modulus_size}",
                    )
                else:
                    ret.add_record(
                        "SRK Data Crypto parameter 1",
                        VerifierResult.SUCCEEDED,
                        bytes_to_print(crypto_param1),
                    )

                if crypto_param2:
                    # For RSA keys, get the actual exponent
                    actual_e_size = len(crypto_param2)
                    ret.add_record_range(
                        "Crypto parameter 2", min_val=1, max_val=65535, value=actual_e_size
                    )
                else:
                    ret.add_record(
                        "SRK Data Crypto parameter 2", VerifierResult.ERROR, "Not exists"
                    )
            else:
                # For non-RSA keys, use fixed sizes
                crypto_param1 = self.srk_data.data[: key_sizes[0]]
                crypto_param2 = self.srk_data.data[key_sizes[0] :]

                if crypto_param1 is None:
                    ret.add_record(
                        "SRK Data Crypto parameter 1", VerifierResult.ERROR, "Not exists"
                    )
                elif len(crypto_param1) != key_sizes[0]:
                    ret.add_record(
                        "SRK Data Crypto parameter 1",
                        VerifierResult.ERROR,
                        f"Invalid length: {len(crypto_param1)} != {key_sizes[0]}",
                    )
                else:
                    ret.add_record(
                        "SRK Data Crypto parameter 1",
                        VerifierResult.SUCCEEDED,
                        bytes_to_print(crypto_param1),
                    )

                if key_sizes[1]:
                    if crypto_param2 is None:
                        ret.add_record(
                            "SRK Data Crypto parameter 2", VerifierResult.ERROR, "Not exists"
                        )
                    elif len(crypto_param2) != key_sizes[1]:
                        ret.add_record(
                            "SRK Data Crypto parameter 2",
                            VerifierResult.ERROR,
                            f"Invalid length: {len(crypto_param2)} != {key_sizes[1]}",
                        )
                    else:
                        ret.add_record(
                            "SRK Data Crypto parameter 2",
                            VerifierResult.SUCCEEDED,
                            bytes_to_print(crypto_param2),
                        )

        ret = self._verify(name)
        ret.add_record_range(
            "SRK Data Hash Length",
            len(self.crypto_params),
            self.CRYPTO_PARAMS_LEN,
            self.CRYPTO_PARAMS_LEN,
        )
        if self.srk_data:
            verify_param_lengths()
            ret.add_record(
                "SRK Data Hash",
                self.srk_data_hash == self.compute_srk_data_hash(self.srk_data),
                self.srk_data_hash.hex(),
            )
            try:
                public_key = self.get_public_key()
                ret.add_record("Restore public key", VerifierResult.SUCCEEDED, str(public_key))
            except SPSDKUnsupportedOperation as exc:
                ret.add_record("Restore public key", VerifierResult.WARNING, str(exc.description))
            except SPSDKError as exc:
                ret.add_record("Restore public key", VerifierResult.ERROR, str(exc.description))

        return ret

    @classmethod
    def create_from_key(
        cls,
        public_key: PublicKey,
        srk_flags: int = 0,
        srk_id: int = 0,
        hash_algorithm: SpsdkEnum | None = None,
        legacy_rsa_exponent_size: bool = False,
        chip_config: AhabChipConfig | None = None,
    ) -> Self:
        """Create instance from key data.

        Creates an AHAB SRK (Super Root Key) instance from a provided public key with
        configurable signing and hash algorithms based on the key type.

        :param public_key: Loaded public key (RSA, ECC, SM2, Dilithium, or ML-DSA).
        :param srk_flags: SRK flags for key configuration, defaults to 0.
        :param srk_id: Index of key in SRK table, defaults to 0.
        :param hash_algorithm: Optional hash algorithm to use, if None default will be selected
            based on key type.
        :param legacy_rsa_exponent_size: Use legacy 4-byte RSA exponent size for backward
            compatibility, defaults to False.
        :param chip_config: Optional chip configuration for device-specific enumerations.
        :raises SPSDKValueError: Unsupported key size or unsupported public key type.
        :raises SPSDKUnsupportedOperation: Unsupported key type or operation.
        :return: New instance of the class configured with the provided key data.
        """
        if hasattr(public_key, "ca"):
            srk_flags |= cls.FLAGS_CA_MASK

        params = cls._get_key_parameters(public_key, hash_algorithm, chip_config)

        ret = cls(
            src_key=public_key,
            signing_algorithm=params["signing_algorithm"],
            hash_type=params["hash_type"],
            key_size=params["key_size"],
            srk_flags=srk_flags,
            legacy_rsa_exponent_size=legacy_rsa_exponent_size,
            chip_config=chip_config,
        )
        ret.srk_data = SRKData.create_from_key(
            public_key=public_key, srk_id=srk_id, legacy_rsa_exponent_size=legacy_rsa_exponent_size
        )

        return ret

    @classmethod
    def _get_key_parameters(
        cls,
        public_key: PublicKey,
        hash_algorithm: SpsdkEnum | None,
        chip_config: AhabChipConfig | None,
    ) -> KeyParameters:
        """Get key parameters based on public key type.

        :param public_key: Public key to extract parameters from.
        :param hash_algorithm: Optional hash algorithm override.
        :param chip_config: Optional chip configuration.
        :return: Dictionary with signing_algorithm, hash_type, and key_size.
        :raises SPSDKValueError: Unsupported public key type.
        :raises SPSDKUnsupportedOperation: Unsupported key operation.
        """
        if isinstance(public_key, PublicKeyRsa):
            return cls._get_rsa_parameters(public_key, hash_algorithm, chip_config)

        if isinstance(public_key, PublicKeyEcc):
            return cls._get_ecc_parameters(public_key, hash_algorithm, chip_config)

        if IS_OSCCA_SUPPORTED and isinstance(public_key, PublicKeySM2):
            return cls._get_sm2_parameters(hash_algorithm, chip_config)

        if IS_DILITHIUM_SUPPORTED and isinstance(public_key, PublicKeyDilithium):
            return cls._get_dilithium_parameters(public_key, hash_algorithm, chip_config)

        if isinstance(public_key, PublicKeyMLDSA):
            return cls._get_mldsa_parameters(public_key, hash_algorithm, chip_config)

        if IS_LMS_SUPPORTED and isinstance(public_key, PublicKeyLMS):
            return cls._get_lms_parameters(public_key, hash_algorithm, chip_config)

        # Build detailed error message
        error_parts = [f"Unsupported public key type: {type(public_key).__name__}"]
        error_parts.append("Supported key types:")
        error_parts.append("  - RSA (2048, 3072, 4096 bits)")
        error_parts.append("  - ECC (secp256r1, secp384r1, secp521r1)")

        if IS_OSCCA_SUPPORTED:
            error_parts.append("  - SM2")
        else:
            error_parts.append("  - SM2 (install 'gmssl' to enable)")

        if IS_DILITHIUM_SUPPORTED:
            error_parts.append("  - Dilithium (level 3, 5)")
        else:
            error_parts.append("  - Dilithium (install 'spsdk-pqc' to enable)")
        error_parts.append("  - ML-DSA (level 3, 5)")

        raise SPSDKValueError("\n".join(error_parts))

    @classmethod
    def _get_rsa_parameters(
        cls,
        public_key: PublicKeyRsa,
        hash_algorithm: SpsdkEnum | None,
        chip_config: AhabChipConfig | None,
    ) -> KeyParameters:
        """Get RSA key parameters.

        :param public_key: RSA public key.
        :param hash_algorithm: Optional hash algorithm override.
        :param chip_config: Optional chip configuration.
        :return: Dictionary with signing_algorithm, hash_type, and key_size.
        """
        sig_enum = get_signature_algorithm_enum(chip_config)
        hash_enum = get_hash_algorithm_enum(chip_config)

        return KeyParameters(
            signing_algorithm=sig_enum.from_label("RSA_PSS"),
            hash_type=(
                hash_algorithm if hash_algorithm is not None else hash_enum.from_label("SHA256")
            ),
            key_size=cls.RSA_KEY_TYPE[public_key.key_size],
        )

    @classmethod
    def _get_ecc_parameters(
        cls,
        public_key: PublicKeyEcc,
        hash_algorithm: SpsdkEnum | None,
        chip_config: AhabChipConfig | None,
    ) -> KeyParameters:
        """Get ECC key parameters.

        :param public_key: ECC public key.
        :param hash_algorithm: Optional hash algorithm override.
        :param chip_config: Optional chip configuration.
        :return: Dictionary with signing_algorithm, hash_type, and key_size.
        :raises SPSDKValueError: Unsupported ECC key size.
        """
        hash_enum = get_hash_algorithm_enum(chip_config)

        if public_key.key_size not in [256, 384, 521]:
            raise SPSDKValueError(f"Unsupported ECC key for AHAB container: {public_key.key_size}")

        _ecc_hash_label = {256: "SHA256", 384: "SHA384", 521: "SHA512"}
        hash_type = (
            hash_algorithm
            if hash_algorithm is not None
            else hash_enum.from_label(_ecc_hash_label[public_key.key_size])
        )

        return KeyParameters(
            signing_algorithm=AHABSignAlgorithm.ECDSA,
            hash_type=hash_type,
            key_size=cls.ECC_KEY_TYPE[public_key.curve],
        )

    @classmethod
    def _get_sm2_parameters(
        cls,
        hash_algorithm: SpsdkEnum | None,
        chip_config: AhabChipConfig | None,
    ) -> KeyParameters:
        """Get SM2 key parameters.

        :param hash_algorithm: Optional hash algorithm override.
        :param chip_config: Optional chip configuration.
        :return: Dictionary with signing_algorithm, hash_type, and key_size.
        """
        sig_enum = get_signature_algorithm_enum(chip_config)
        hash_enum = get_hash_algorithm_enum(chip_config)

        return KeyParameters(
            signing_algorithm=sig_enum.from_label("SM2"),
            hash_type=(
                hash_algorithm if hash_algorithm is not None else hash_enum.from_label("SM3")
            ),
            key_size=cls.SM2_KEY_TYPE,
        )

    @classmethod
    def _get_dilithium_parameters(
        cls,
        public_key: PublicKeyDilithium,
        hash_algorithm: SpsdkEnum | None,
        chip_config: AhabChipConfig | None,
    ) -> KeyParameters:
        """Get Dilithium key parameters.

        :param public_key: Dilithium public key.
        :param hash_algorithm: Optional hash algorithm override.
        :param chip_config: Optional chip configuration.
        :return: Dictionary with signing_algorithm, hash_type, and key_size.
        """
        hash_enum = get_hash_algorithm_enum(chip_config)

        _dilithium_hash_label = {3: "SHA384", 5: "SHA512"}
        hash_type = (
            hash_algorithm
            if hash_algorithm is not None
            else hash_enum.from_label(_dilithium_hash_label[public_key.level])
        )

        return KeyParameters(
            signing_algorithm=AHABSignAlgorithm.DILITHIUM,
            hash_type=hash_type,
            key_size=cls.DILITHIUM_KEY_TYPE[public_key.level],
        )

    @classmethod
    def _get_mldsa_parameters(
        cls,
        public_key: PublicKeyMLDSA,
        hash_algorithm: SpsdkEnum | None,
        chip_config: AhabChipConfig | None,
    ) -> KeyParameters:
        """Get ML-DSA key parameters.

        :param public_key: ML-DSA public key.
        :param hash_algorithm: Optional hash algorithm override.
        :param chip_config: Optional chip configuration.
        :return: Dictionary with signing_algorithm, hash_type, and key_size.
        :raises SPSDKUnsupportedOperation: Unsupported ML-DSA key level.
        """
        hash_enum = get_hash_algorithm_enum(chip_config)

        try:
            key_size = cls.DILITHIUM_KEY_TYPE[public_key.level]
        except KeyError as exc:
            raise SPSDKUnsupportedOperation(
                f"Unsupported ML-DSA key level: {public_key.level}"
            ) from exc

        _dilithium_hash_label = {3: "SHA384", 5: "SHA512"}
        hash_type = (
            hash_algorithm
            if hash_algorithm is not None
            else hash_enum.from_label(_dilithium_hash_label[public_key.level])
        )

        return KeyParameters(
            signing_algorithm=AHABSignAlgorithm.ML_DSA,
            hash_type=hash_type,
            key_size=key_size,
        )

    @classmethod
    def _get_lms_parameters(
        cls,
        public_key: PublicKeyLMS,
        hash_algorithm: SpsdkEnum | None,
        chip_config: AhabChipConfig | None,
    ) -> KeyParameters:
        """Get LMS key parameters.

        :param public_key: LMS public key.
        :param hash_algorithm: Optional hash algorithm override.
        :param chip_config: Optional chip configuration.
        :return: Dictionary with signing_algorithm, hash_type, and key_size.
        """
        hash_enum = get_hash_algorithm_enum(chip_config)

        return KeyParameters(
            signing_algorithm=AHABSignAlgorithm.LMS,
            hash_type=(
                hash_algorithm if hash_algorithm is not None else hash_enum.from_label("SHA256")
            ),
            key_size=cls.LMS_KEY_TYPE[public_key.params.hash_length],
        )

    def get_public_key(self) -> PublicKey:
        """Recreate the SRK public key from stored SRK data.

        The method reconstructs a public key object based on the signing algorithm and key size.
        Supports RSA, RSA-PSS, ECDSA, SM2, Dilithium, and ML-DSA algorithms when available.

        :raises SPSDKError: Missing SRK data required for key recreation.
        :raises SPSDKUnsupportedOperation: Unsupported public key algorithm type.
        :return: Reconstructed public key object matching the signing algorithm.
        """
        if self.srk_data is None:
            raise SPSDKError("Cannot recreate public key due missing SRK Data")

        sig_enum = get_signature_algorithm_enum(self.chip_config)
        rsa_algos = []
        for label in ["RSA", "RSA_PSS"]:
            if label in sig_enum.labels():
                rsa_algos.append(sig_enum.from_label(label))

        if self.signing_algorithm in rsa_algos:
            # For RSA keys, we need to use the actual key sizes, not the default
            modulus_size = self.KEY_SIZES[self.key_size][0]
            crypto_param1 = self.srk_data.data[:modulus_size]
            crypto_param2 = self.srk_data.data[modulus_size:]

            par1 = int.from_bytes(crypto_param1, Endianness.BIG.value)
            par2 = int.from_bytes(crypto_param2, Endianness.BIG.value)

            return PublicKeyRsa.recreate(modulus=par1, exponent=par2)

        # For non-RSA keys, use the fixed sizes from KEY_SIZES
        crypto_param1 = self.srk_data.data[: self.KEY_SIZES[self.key_size][0]]
        crypto_param2 = self.srk_data.data[self.KEY_SIZES[self.key_size][0] :]
        par1 = int.from_bytes(crypto_param1, Endianness.BIG.value)
        par2 = int.from_bytes(crypto_param2, Endianness.BIG.value)

        if "ECDSA" in sig_enum.labels() and self.signing_algorithm == sig_enum.from_label("ECDSA"):
            # ECDSA Key to store
            curve = get_key_by_val(self.ECC_KEY_TYPE, self.key_size)
            return PublicKeyEcc.recreate(par1, par2, curve=curve)

        if (
            IS_OSCCA_SUPPORTED
            and "SM2" in sig_enum.labels()
            and self.signing_algorithm == sig_enum.from_label("SM2")
        ):
            return PublicKeySM2.recreate(self.srk_data.data)

        if (
            IS_DILITHIUM_SUPPORTED
            and "DILITHIUM" in sig_enum.labels()
            and self.signing_algorithm == sig_enum.from_label("DILITHIUM")
        ):
            return PublicKeyDilithium.parse(self.srk_data.data)
        if "ML-DSA" in sig_enum.labels() and self.signing_algorithm == sig_enum.from_label(
            "ML-DSA"
        ):
            return PublicKeyMLDSA.parse(self.srk_data.data)
        if (
            IS_LMS_SUPPORTED
            and "LMS" in sig_enum.labels()
            and self.signing_algorithm == sig_enum.from_label("LMS")
        ):
            return PublicKeyLMS.parse(self.srk_data.data)

        # Build and raise detailed error message
        raise SPSDKUnsupportedOperation(self._build_unsupported_algorithm_error(sig_enum))

    def _build_unsupported_algorithm_error(self, sig_enum: type[SpsdkEnum]) -> str:
        """Build detailed error message for unsupported algorithm.

        :param sig_enum: Signature algorithm enumeration.
        :return: Formatted error message with supported algorithms.
        """
        algo_str = str(self.signing_algorithm)
        error_parts = [f"Unsupported public key algorithm: {algo_str}"]
        if "UNKNOWN" in algo_str and self.version in (0xD1, 0xD2, 0xD3):
            error_parts.append(
                f"  Algorithm tag 0x{self.version:02X} looks like a PQC algorithm. "
                "The device database may be missing PQC signature_algorithms. "
                "Also ensure 'spsdk-pqc' is installed."
            )
        error_parts.append("Supported algorithms:")

        # Show what's actually available based on sig_enum
        if "RSA" in sig_enum.labels() or "RSA_PSS" in sig_enum.labels():
            error_parts.append("  - RSA/RSA-PSS")
        if "ECDSA" in sig_enum.labels():
            error_parts.append("  - ECDSA")

        if IS_OSCCA_SUPPORTED:
            if "SM2" in sig_enum.labels():
                error_parts.append("  - SM2")
        else:
            error_parts.append("  - SM2 (install 'gmssl' to enable)")

        if IS_DILITHIUM_SUPPORTED:
            if "DILITHIUM" in sig_enum.labels():
                error_parts.append("  - Dilithium")
        else:
            error_parts.append("  - Dilithium (install 'spsdk-pqc' to enable)")
        if "ML-DSA" in sig_enum.labels():
            error_parts.append("  - ML-DSA")

        return "\n".join(error_parts)


class SRKData(HeaderContainer):
    """SPSDK SRK (Super Root Key) data container for AHAB image format.

    This class represents SRK data as part of the SRK table in AHAB containers,
    supporting RSA, ECDSA, and Dilithium signing algorithms. It manages the
    binary structure and key data according to AHAB specification.
    SRK Data Binary Format::

        +-----+---------------------------------------------------------------+
        |Off  |    Byte 3    |    Byte 2      |    Byte 1    |     Byte 0     |
        +-----+---------------------------------------------------------------+
        |0x00 |    Tag       |      Length of SRK Data       |   Version      |
        +-----+---------------------------------------------------------------+
        |0x04 |                 Not Used                     |  SRK Record #  |
        +-----+---------------------------------------------------------------+
        |0x08 | Key data: Format depends on key type                          |
        |     | RSA modulus (big endian), RSA exponent (big endian)           |
        |     | ECDSA X (big endian), ECDSA Y (big endian)                    |
        |...  | Dilithium Raw key (Big endian)                                |
        +-----+---------------------------------------------------------------+

    :cvar TAG: AHAB tag identifier for SRK data.
    :cvar VERSION: Version number for SRK data format.
    """

    TAG = AHABTags.SRK_DATA
    VERSION = 0
    DIFF_ATTRIBUTES_VALUES: ClassVar[list[str]] = ["srk_id", "data"]

    def __init__(self, srk_id: int, src_key: PublicKey | None = None, data: bytes = b""):
        """Initialize AHAB SRK Data object.

        Creates a new SRK (Super Root Key) Data object for AHAB container with specified
        parameters and cryptographic key data.

        :param srk_id: Index of SRK record in SRK table to identify SRK Data
        :param src_key: Optional source public key used to create the SRKData
        :param data: RSA modulus (big endian) or ECDSA X (big endian) or Dilithium raw data
        """
        super().__init__(
            tag=self.TAG,
            length=-1,
            version=self.VERSION,
        )
        self.srk_id = srk_id
        self.src_key = src_key
        self.data = data

    def __eq__(self, other: object) -> bool:
        """Check equality of two SRKData objects.

        Compares this SRKData instance with another object for equality by checking
        the parent class equality, data content, and SRK ID.

        :param other: Object to compare with this SRKData instance.
        :return: True if objects are equal SRKData instances with same data and SRK ID, False otherwise.
        """
        if isinstance(other, SRKData):
            return super().__eq__(other) and self.data == other.data and self.srk_id == other.srk_id
        return False

    def __len__(self) -> int:
        """Get the total length of the SRK table including data.

        Calculates the combined length of the parent class and the associated data.

        :return: Total length in bytes of the SRK table and its data.
        """
        return super().__len__() + len(self.data)

    def __repr__(self) -> str:
        """Return string representation of AHAB SRK Data object.

        :return: String containing AHAB SRK Data information with key ID.
        """
        return f"AHAB SRK Data, key ID: {self.srk_id}"

    def __str__(self) -> str:
        """Get string representation of AHAB SRK data.

        Provides a formatted string containing the SRK ID, data length, and hexadecimal
        representation of the SRK data for debugging and display purposes.

        :return: Formatted string representation of the AHAB SRK data.
        """
        return (
            "AHAB SRK Data:\n"
            f"  SRK ID:             {self.srk_id}\n"
            f"  Data length:        {len(self.data)}\n"
            f"  Data:               {self.data.hex()}\n"
        )

    @classmethod
    def format(cls) -> str:
        """Get format of binary representation.

        Returns the format string used for binary packing/unpacking of the SRK structure,
        including the parent format plus additional fields for reserved bytes and SRK ID.

        :return: Format string for struct packing/unpacking.
        """
        return super().format() + UINT16 + UINT8 + UINT8  # Reserved - Reserved - SRK ID

    def update_fields(self) -> None:
        """Update all fields dependent on input values.

        This method automatically calculates and sets the length field if it's not
        already set (i.e., if length is less than or equal to 0). The length is
        determined by calculating the total size of the object.
        """
        if self.length <= 0:
            self.length = len(self)

    def export(self) -> bytes:
        """Export one SRK data.

        The crypto parameters (X/Y for ECDSA or modulus/exponent for RSA or Raw data for Dilithium) are kept in
        big endian form.

        :return: Bytes representing container content.
        """
        return (
            pack(
                self.format(),
                self.version,
                self.length,
                self.tag,
                self.srk_id,
                RESERVED,
                RESERVED,
            )
            + self.data
        )

    def verify(self, name: str) -> Verifier:
        """Verify AHAB SRK object data integrity and structure.

        Performs comprehensive verification of the SRK (Super Root Key) object including
        header validation, SRK ID range checking, and data presence verification.

        :param name: Name identifier for the verification process.
        :return: Verifier object containing all validation results and records.
        """
        ret = Verifier(name, description="")
        ret.add_child(self.verify_parsed_header())
        ret.add_child(self.verify_header())
        ret.add_record_range("SRK ID", self.srk_id, min_val=0, max_val=3)
        if self.data is None:
            ret.add_record("Data", VerifierResult.ERROR, "Not exists")
        else:
            ret.add_record("Data", VerifierResult.SUCCEEDED, self.data.hex())

        return ret

    @classmethod
    def create_from_key(
        cls, public_key: PublicKey, srk_id: int, legacy_rsa_exponent_size: bool = False
    ) -> Self:
        """Create instance from public key.

        Supports RSA, ECC, SM2, Dilithium, and ML-DSA public keys. For RSA keys,
        allows legacy 4-byte exponent size for backward compatibility.

        :param public_key: Loaded public key (RSA, ECC, SM2, Dilithium, or ML-DSA).
        :param srk_id: SRK Identification number (0-3).
        :param legacy_rsa_exponent_size: Use legacy 4-byte RSA exponent size for backward
            compatibility.
        :raises SPSDKValueError: Unsupported key type or invalid key parameters.
        :return: New SRK record instance created from the public key.
        """
        if isinstance(public_key, PublicKeyRsa):
            par_n: int = public_key.public_numbers.n
            par_e: int = public_key.public_numbers.e
            key_size = SRKRecordV2.RSA_KEY_TYPE[public_key.key_size]
            if legacy_rsa_exponent_size:
                actual_e_size = 4
                logger.info("Using legacy 4-byte RSA exponent size for SRK data")
            else:
                actual_e_size = math.ceil(par_e.bit_length() / 8)
            data = par_n.to_bytes(
                length=SRKRecordV2.KEY_SIZES[key_size][0], byteorder=Endianness.BIG.value
            ) + par_e.to_bytes(length=actual_e_size, byteorder=Endianness.BIG.value)
            return cls(src_key=public_key, srk_id=srk_id, data=data)

        if isinstance(public_key, PublicKeyEcc):
            par_x: int = public_key.x
            par_y: int = public_key.y
            key_size = SRKRecordV2.ECC_KEY_TYPE[public_key.curve]

            if public_key.key_size not in [256, 384, 521]:
                raise SPSDKValueError(
                    f"Unsupported ECC key for AHAB container: {public_key.key_size}"
                )
            data = par_x.to_bytes(
                length=SRKRecordV2.KEY_SIZES[key_size][0], byteorder=Endianness.BIG.value
            ) + par_y.to_bytes(
                length=SRKRecordV2.KEY_SIZES[key_size][1], byteorder=Endianness.BIG.value
            )
            return cls(src_key=public_key, srk_id=srk_id, data=data)

        if isinstance(public_key, PublicKeySM2):
            data = value_to_bytes(
                "0x" + public_key.public_numbers[:64], byte_cnt=32
            ) + value_to_bytes("0x" + public_key.public_numbers[64:], byte_cnt=32)
            if len(data) != 64:
                raise SPSDKValueError("Invalid length of the SM2 key")

            return cls(src_key=public_key, srk_id=srk_id, data=data)

        if isinstance(public_key, (PublicKeyDilithium, PublicKeyMLDSA)):
            data = public_key.public_numbers
            return cls(src_key=public_key, srk_id=srk_id, data=data)

        if isinstance(public_key, PublicKeyLMS):
            data = public_key.public_numbers
            return cls(src_key=public_key, srk_id=srk_id, data=data)

        raise SPSDKValueError(f"Unsupported public key for SRK data: {type(public_key)}")

    @classmethod
    def parse(cls, data: bytes) -> Self:
        """Parse input binary chunk to the container object.

        The method validates the container header, extracts SRK ID and data from the binary
        chunk, and reconstructs the SRK record object with parsed header information.

        :param data: Binary data with SRK record block to parse.
        :raises SPSDKLengthError: Invalid length of SRK record data block.
        :return: SRK record recreated from the binary data.
        """
        cls.check_container_head(data).validate()
        _, container_length, _, srk_id, _, _ = unpack(  # version  # tag  # Reserved  # Reserved
            cls.format(), data[: cls.fixed_length()]
        )

        data_length = container_length - cls.fixed_length()
        data = data[cls.fixed_length() : cls.fixed_length() + data_length]

        srk_rec = cls(src_key=None, srk_id=srk_id, data=data)
        srk_rec.length = container_length
        srk_rec._parsed_header = HeaderContainerData.parse(binary=data)
        return srk_rec


class SRKTable(HeaderContainerInverted):
    """SRK (Super Root Key) table container for AHAB signature blocks.

    This class manages a collection of SRK records that form the Super Root Key table
    used in AHAB (Advanced High Assurance Boot) containers for secure boot operations.
    The table contains up to 4 SRK records and provides functionality for key management,
    hash computation, and binary serialization.
    SRK Table Binary Format::

        +-----+---------------------------------------------------------------+
        |Off  |    Byte 3    |    Byte 2      |    Byte 1    |     Byte 0     |
        +-----+---------------------------------------------------------------+
        |0x00 |   Version    |         Length of SRK Table   |      Tag       |
        +-----+---------------------------------------------------------------+
        |0x04 |    SRK Record 1                                               |
        +-----+---------------------------------------------------------------+
        |...  |    SRK Record 2                                               |
        +-----+---------------------------------------------------------------+
        |...  |    SRK Record 3                                               |
        +-----+---------------------------------------------------------------+
        |...  |    SRK Record 4                                               |
        +-----+---------------------------------------------------------------+

    :cvar TAG: AHAB tag identifier for SRK table.
    :cvar VERSION: SRK table format version.
    :cvar SRK_HASH_ALGORITHM: Hash algorithm used for SRK computations.
    :cvar SRK_RECORDS_CNT: Maximum number of SRK records in table.
    """

    TAG = AHABTags.SRK_TABLE
    VERSION = 0x42
    SRK_HASH_ALGORITHM = EnumHashAlgorithm.SHA256
    SRK_RECORDS_CNT = 4
    SRK_RECORD = SRKRecord
    DIFF_ATTRIBUTES_OBJECTS: ClassVar[list[str]] = ["srk_records"]

    def __init__(self, srk_records: Sequence[SRKRecordBase] | None = None) -> None:
        """Initialize SRK Table with optional SRK records.

        Creates a new SRK Table instance with the specified SRK records or an empty list if none provided.

        :param srk_records: Optional sequence of SRK Record objects to initialize the table with.
        """
        super().__init__(tag=self.TAG, length=-1, version=self.VERSION)
        self.srk_records: list[SRKRecordBase] = list(srk_records) if srk_records else []
        # Store chip_config for use in add_record
        self._chip_config: AhabChipConfig | None = None

    def __repr__(self) -> str:
        """Return string representation of AHAB SRK Table.

        :return: String with basic information about AHAB SRK Table including count of SRK records.
        """
        return f"AHAB SRK TABLE, keys count: {len(self.srk_records)}"

    @staticmethod
    def _get_record_name(record: SRKRecordBase) -> str:
        """Get a human-readable name of the SRK record key for reporting purposes.

        :param record: SRK record.
        :return: Key name, or signing algorithm label if the key size is not valid for the
            signing algorithm (e.g. in a corrupted parsed SRK record).
        """
        try:
            return record.get_key_name()
        except SPSDKError:
            return record.signing_algorithm.label

    def _unify_default_hash_algorithm(self) -> None:
        """Use the same hash algorithm in all SRK records created with the default hash.

        The default hash algorithm depends on the key type and size (e.g. SHA256 for P-256 and
        SHA384 for P-384), but the ROM requires the same hash algorithm in all SRK records of
        the table. When mixed keys get different defaults, the default hash algorithm of the
        first SRK record is used for the whole table.
        """
        if len({record.hash_algorithm.tag for record in self.srk_records}) <= 1:
            return
        hash_algorithm = self.srk_records[0].hash_algorithm
        logger.info(
            "The SRK keys have different default hash algorithms, using "
            f"{hash_algorithm.label} of the first SRK key for the whole SRK table. "
            "Set 'hash_algorithm' of the SRK table to use another one."
        )
        for record in self.srk_records:
            record.hash_algorithm = hash_algorithm

    def __str__(self) -> str:
        """Get string representation of AHAB SRK table.

        Provides a formatted string containing the SRK table information including the number
        of keys, total length, and computed SRK hash value.

        :return: Formatted string representation of the SRK table.
        """
        return (
            "AHAB SRK table:\n"
            f"  Keys count:         {len(self.srk_records)}\n"
            f"  Length:             {self.length}\n"
            f"SRK table HASH:       {self.compute_srk_hash().hex()}"
        )

    def clear(self) -> None:
        """Clear the SRK Table Object.

        Removes all SRK records from the table and resets the length to -1,
        effectively returning the object to its initial empty state.
        """
        self.srk_records.clear()
        self.length = -1

    def add_record(
        self,
        public_key: PublicKey,
        srk_flags: int = 0,
        srk_id: int = 0,
        hash_algorithm: AHABSignHashAlgorithm | None = None,
        legacy_rsa_exponent_size: bool = False,
    ) -> None:
        """Add SRK table record.

        Creates a new SRK (Super Root Key) record from the provided public key and adds it to the SRK table.

        :param public_key: Loaded public key to be added to the SRK table.
        :param srk_flags: SRK flags for the key, defaults to 0.
        :param srk_id: Index of the key in SRK table, defaults to 0.
        :param hash_algorithm: Optional hash algorithm to use for the key.
        :param legacy_rsa_exponent_size: Use legacy 4-byte RSA exponent size for backward compatibility,
            defaults to False.
        """
        self.srk_records.append(
            self.SRK_RECORD.create_from_key(
                public_key=public_key,
                srk_flags=srk_flags,
                srk_id=srk_id,
                hash_algorithm=hash_algorithm,
                legacy_rsa_exponent_size=legacy_rsa_exponent_size,
                chip_config=self._chip_config,
            )
        )

    def __eq__(self, other: object) -> bool:
        """Compare SRK Table objects for equality.

        Compares this SRK Table with another object by checking both the parent class
        equality and SRK records equality.

        :param other: Object to compare with this SRK Table.
        :return: True if objects are equal, False otherwise.
        """
        return bool(
            isinstance(other, SRKTable)
            and super().__eq__(other)
            and self.srk_records == other.srk_records
        )

    def __bool__(self) -> bool:
        """Check if SRK table contains any records.

        :return: True if SRK table has records, False otherwise.
        """
        return bool(len(self.srk_records))

    def __len__(self) -> int:
        """Get the total length of the SRK table including all records.

        Calculates the combined length of the base SRK table structure and all
        contained SRK records.

        :return: Total length in bytes of the SRK table with all records.
        """
        records_len = 0
        for record in self.srk_records:
            records_len += len(record)
        return super().__len__() + records_len

    @property
    def allow_key_mix(self) -> bool:
        """Return whether mixed SRK key types are allowed for this table."""
        if self._chip_config:
            return self._chip_config.allow_key_mix
        for record in self.srk_records:
            if record.chip_config:
                return record.chip_config.allow_key_mix
        return False

    @property
    def srk_count(self) -> int:
        """Get count of used signatures in container.

        :return: Number of used signatures in the container.
        """
        return 1

    def update_fields(self) -> None:
        """Update all fields dependent on input values.

        This method iterates through all SRK records and updates their fields,
        then recalculates the length if it's not already set.
        """
        for rec in self.srk_records:
            rec.update_fields()
        if self.length <= 0:
            self.length = len(self)

    def compute_srk_hash(self, srk_id: int = 0) -> bytes:
        """Compute SHA256 hash of all SRK records.

        The method generates a SHA256 hash over the exported SRK table data using the
        configured hash algorithm.

        :param srk_id: ID of SRK table in case of using multiple signatures, defaults to 0.
        :return: SHA256 hash computed over SRK records.
        """
        return get_hash(data=self.export(), algorithm=self.SRK_HASH_ALGORITHM)

    def get_source_keys(self) -> list[PublicKey]:
        """Get source public keys from SRK records.

        Retrieves public keys either from the src_key field if available, or recreates
        them from the SRK record data when src_key is not present.

        :return: List of public keys extracted from SRK records.
        """
        ret = []
        for srk in self.srk_records:
            if srk.src_key:
                # return src key if available
                ret.append(srk.src_key)
            else:
                # recreate the key
                ret.append(srk.get_public_key())
        return ret

    def export(self) -> bytes:
        """Export SRK table data as bytes.

        The method serializes the SRK (Super Root Key) table including its header
        and all SRK records into a binary format suitable for AHAB container.

        :return: Bytes representation of SRK table.
        """
        data = pack(self.format(), self.tag, self.length, self.version)

        for srk_record in self.srk_records:
            data += srk_record.export()

        return data

    def verify(self) -> Verifier:
        """Verify SRK table data integrity and consistency.

        Performs comprehensive validation of the SRK (Super Root Key) table including header
        verification, record count validation, individual SRK record verification, and
        consistency checks across all records to ensure they have matching algorithms,
        key sizes, and flags unless the chip configuration allows mixed key types.

        :return: Verifier object containing detailed verification results and any errors found.
        """

        def verify_count_of_records() -> None:
            """Verify the count of SRK records matches the expected number.

            Validates that the SRK records exist and that the number of records matches
            the required SRK_RECORDS_CNT. Adds verification results to the ret object
            indicating success, error for missing records, or error for count mismatch.
            """
            if self.srk_records is None:
                ret.add_record("Count", VerifierResult.ERROR, "Not exists records")
            elif len(self.srk_records) != self.SRK_RECORDS_CNT:
                ret.add_record(
                    "Count",
                    VerifierResult.ERROR,
                    f"Invalid {len(self.srk_records)} != {self.SRK_RECORDS_CNT}",
                )
            else:
                ret.add_record("Count", VerifierResult.SUCCEEDED, self.SRK_RECORDS_CNT)

        ret = Verifier("SRK table", description="")
        ret.add_child(self.verify_parsed_header())
        ret.add_child(self.verify_header())
        verify_count_of_records()

        # Validate individual SRK records
        for i, srk_rec in enumerate(self.srk_records):
            ret.add_child(srk_rec.verify(f"SRK record[{i}]"))

        srk_records_info: dict[str, list[int]] = {
            "Signing algorithm": [record.version for record in self.srk_records],
            "Hash algorithm": [record.hash_algorithm for record in self.srk_records],
            "Key Size": [record.key_size for record in self.srk_records],
            "Length": [record.length for record in self.srk_records],
            "Flags": [record.srk_flags for record in self.srk_records],
        }
        if self.allow_key_mix:
            ret.add_record(
                "Key mix",
                VerifierResult.SUCCEEDED,
                "Mixed SRK key types are allowed for this device",
            )
            del srk_records_info["Signing algorithm"]
            # The hash algorithm must stay the same even for mixed keys, the ROM uses
            # the single hash algorithm for all SRK records in the table.
            del srk_records_info["Key Size"]
            # Record length depends on the key type and size
            del srk_records_info["Length"]

        for message, values in srk_records_info.items():
            if len(set(values)) == 1:
                ret.add_record(message, VerifierResult.SUCCEEDED, "Is same in all SRK records")
            else:
                error_msg = "Is not same in all SRK records"
                if message == "Hash algorithm":
                    used_hashes = ", ".join(
                        f"[{ix}] {self._get_record_name(record)}: {record.hash_algorithm.label}"
                        for ix, record in enumerate(self.srk_records)
                    )
                    error_msg += (
                        f" ({used_hashes}). All SRK records must use the same hash algorithm,"
                        " set the 'hash_algorithm' of the SRK table."
                    )
                ret.add_record(message, VerifierResult.ERROR, error_msg)

        ret.add_record_bytes("SRK Hash", self.compute_srk_hash())

        return ret

    @classmethod
    def parse(
        cls,
        data: bytes,
        chip_config: AhabChipConfig | None = None,
    ) -> Self:
        """Parse input binary chunk to the container object.

        The method validates the container header, calculates SRK record sizes, and reconstructs
        the SRK table with all its records from the binary data.

        :param data: Binary data with SRK table block to parse.
        :param chip_config: Optional chip configuration for device-specific enumerations.
        :raises SPSDKLengthError: Invalid length of SRK table data block.
        :return: Object recreated from the binary data.
        """
        cls.check_container_head(data).validate()
        srk_rec_offset = cls.fixed_length()
        _, container_length, _ = unpack(cls.format(), data[:srk_rec_offset])
        if ((container_length - srk_rec_offset) % cls.SRK_RECORDS_CNT) != 0:
            raise SPSDKLengthError("SRK table: Invalid length of SRK records data.")
        srk_rec_size = math.ceil((container_length - srk_rec_offset) / cls.SRK_RECORDS_CNT)

        # try to parse records
        srk_records = []
        for _ in range(cls.SRK_RECORDS_CNT):
            srk_record = cls.SRK_RECORD.parse(data[srk_rec_offset:], chip_config)
            srk_rec_offset += srk_rec_size
            srk_records.append(srk_record)

        srk_table = cls(srk_records=srk_records)
        srk_table._chip_config = chip_config
        srk_table.length = container_length
        srk_table._parsed_header = HeaderContainerData.parse(binary=data, inverted=True)
        return srk_table

    @classmethod
    def pre_parse_verify(cls, data: bytes) -> Verifier:
        """Pre-parse and verify AHAB SRK table block structure.

        This method performs initial validation of the SRK table block including container
        header verification, length alignment checks, and pre-parsing of individual SRK records
        to ensure the binary data structure is valid before full parsing.

        :param data: Binary data containing the SRK table block to pre-parse and verify.
        :return: Verifier object containing validation results and any detected errors.
        """
        ret = cls.check_container_head(data)
        if ret.has_errors:
            return ret
        srk_rec_offset = SRKTable.fixed_length()
        _, container_length, _ = unpack(SRKTable.format(), data[:srk_rec_offset])
        ret.add_record(
            "SRK Table length alignment",
            ((container_length - srk_rec_offset) % SRKTable.SRK_RECORDS_CNT) == 0,
        )
        if ret.has_errors:
            return ret
        srk_rec_size = math.ceil((container_length - srk_rec_offset) / SRKTable.SRK_RECORDS_CNT)

        # try to pre-parse records
        for _ in range(SRKTable.SRK_RECORDS_CNT):
            ret.add_child(cls.SRK_RECORD.check_container_head(data[srk_rec_offset:]))
            srk_rec_offset += srk_rec_size
        return ret

    def get_config(self, data_path: str, index: int) -> Config:
        """Create configuration of the AHAB Image SRK Table.

        The method generates a configuration dictionary containing SRK records and exports
        public keys to PEM files in the specified data path.

        :param data_path: Path to store the data files of configuration.
        :param index: Container Index.
        :return: Configuration dictionary with flag_ca and srk_array fields.
        """
        ret_cfg = Config()
        cfg_srk_records = []

        ret_cfg["flag_ca"] = bool(self.srk_records[0].srk_flags & self.SRK_RECORD.FLAGS_CA_MASK)

        for ix_srk, srk in enumerate(self.srk_records):
            filename = f"container{index}_srk_public_key{ix_srk}_{srk.get_key_name()}.pem"
            public_key = srk.get_public_key()
            write_file(
                data=public_key.export(public_key.RECOMMENDED_ENCODING),
                path=os.path.join(data_path, filename),
                mode="wb",
            )
            cfg_srk_records.append(filename)

        ret_cfg["srk_array"] = cfg_srk_records
        return ret_cfg

    @classmethod
    def _check_srk_array_count(cls, srk_count: int) -> None:
        """Check that the configured SRK array has exactly the required number of keys.

        The SRK table always holds a fixed number of SRK records and the SRK hash is computed
        over all of them, so a different count would produce a malformed SRK table.

        :param srk_count: Count of SRK keys in the configuration.
        :raises SPSDKValueError: The count of SRK keys doesn't match the required count.
        """
        if srk_count != cls.SRK_RECORDS_CNT:
            raise SPSDKValueError(
                f"Invalid count of SRK keys in 'srk_array': {srk_count}. "
                f"The SRK table requires exactly {cls.SRK_RECORDS_CNT} SRK keys."
            )

    @classmethod
    def load_from_config(cls, config: Config, chip_config: AhabChipConfig | None = None) -> Self:
        """Load SRK table from configuration.

        Creates an SRK (Super Root Key) table object from the provided configuration
        containing public keys and their associated flags and algorithms.

        :param config: Configuration object containing SRK array and optional settings.
        :param chip_config: Optional chip configuration for device-specific enumerations.
        :raises SPSDKValueError: Invalid count of SRK keys in configuration.
        :return: SRK Table object with loaded public keys and configurations.
        """
        srk_table = cls()
        srk_table._chip_config = chip_config  # Store chip_config for add_record

        flags = 0
        flag_ca = config.get("flag_ca", False)
        if flag_ca:
            flags |= cls.SRK_RECORD.FLAGS_CA_MASK

        # Get hash algorithm if specified
        hash_algorithm = None
        hash_algo_str = config.get("hash_algorithm")
        if hash_algo_str and hash_algo_str != "default":
            hash_enum = get_hash_algorithm_enum(chip_config)
            hash_algorithm = hash_enum.from_label(hash_algo_str)

        # Get the legacy RSA exponent size option from config
        legacy_rsa_exponent_size = config.get("rsa_exponent_legacy_size", False)

        srk_list = config.get_list("srk_array")
        cls._check_srk_array_count(len(srk_list))
        for srk_key in srk_list:
            assert isinstance(srk_key, str)
            srk_key_path = find_file(srk_key, search_paths=config.search_paths)
            pub_key = extract_public_key(
                srk_key_path, expected_public_key_type=_get_expected_public_key_type(config)
            )
            if hasattr(pub_key, "ca"):
                flags |= cls.SRK_RECORD.FLAGS_CA_MASK
            srk_table.add_record(
                pub_key,
                srk_flags=flags,
                hash_algorithm=cast(AHABSignHashAlgorithm, hash_algorithm),
                legacy_rsa_exponent_size=legacy_rsa_exponent_size,
            )
        if hash_algorithm is None:
            srk_table._unify_default_hash_algorithm()
        return srk_table


class SRKTableV2(SRKTable):
    """SRK (Super Root Key) Table Version 2 for AHAB containers.

    This class represents an enhanced SRK table that supports Post-Quantum Cryptography (PQC)
    keys and is designed to be part of SRK table arrays in AHAB (Advanced High Assurance Boot)
    containers. It extends the base SRK table functionality with version 2 capabilities.
    SRK Table Structure::

        +-----+---------------------------------------------------------------+
        |Off  |    Byte 3    |    Byte 2      |    Byte 1    |     Byte 0     |
        +-----+---------------------------------------------------------------+
        |0x00 |   Version    |         Length of SRK Table   |      Tag       |
        +-----+---------------------------------------------------------------+
        |0x04 |    SRK Record 1                                               |
        +-----+---------------------------------------------------------------+
        |...  |    SRK Record 2                                               |
        +-----+---------------------------------------------------------------+
        |...  |    SRK Record 3                                               |
        +-----+---------------------------------------------------------------+
        |...  |    SRK Record 4                                               |
        +-----+---------------------------------------------------------------+

    :cvar VERSION: SRK table version identifier (0x43).
    :cvar SRK_RECORD: Type alias for SRK record version 2.
    :cvar SRK_HASH_ALGORITHM: Default hash algorithm (SHA512).
    """

    VERSION = 0x43
    SRK_RECORD: TypeAlias = SRKRecordV2
    SRK_HASH_ALGORITHM = EnumHashAlgorithm.SHA512

    @classmethod
    def load_from_config(cls, config: Config, chip_config: AhabChipConfig | None = None) -> Self:
        """Create SRK Table from configuration data.

        Processes the configuration to build an SRK (Super Root Key) Table with public keys
        and associated metadata for AHAB container authentication.

        :param config: Configuration object containing SRK table settings including
                       srk_array, flags, hash algorithm, and RSA exponent options.
        :param chip_config: Optional chip configuration for device-specific enumerations.
        :raises SPSDKValueError: Invalid count of SRK keys in configuration.
        :return: Configured SRK Table object with loaded public keys and records.
        """
        srk_table = cls()
        srk_table._chip_config = chip_config  # Store chip_config for add_record

        flags = 0
        flag_ca = config.get("flag_ca", False)
        if flag_ca:
            flags |= cls.SRK_RECORD.FLAGS_CA_MASK

        # Get hash algorithm if specified
        hash_algorithm = None
        hash_algo_str = config.get("hash_algorithm")
        if hash_algo_str and hash_algo_str != "default":
            # Use chip_config enumerations if available
            if chip_config:
                hash_algorithm = chip_config.hash_algorithms.from_label(hash_algo_str)
            else:
                hash_algorithm = AHABSignHashAlgorithm.from_label(hash_algo_str)

        # Get the legacy RSA exponent size option from config
        legacy_rsa_exponent_size = config.get("rsa_exponent_legacy_size", False)

        srk_list = config.get_list("srk_array")
        cls._check_srk_array_count(len(srk_list))
        for ix, srk_key in enumerate(srk_list):
            assert isinstance(srk_key, str)
            srk_key_path = find_file(srk_key, search_paths=config.search_paths)
            pub_key = extract_public_key(
                srk_key_path, expected_public_key_type=_get_expected_public_key_type(config)
            )
            if hasattr(pub_key, "ca"):
                flags |= cls.SRK_RECORD.FLAGS_CA_MASK
            srk_table.add_record(
                pub_key,
                srk_flags=flags,
                srk_id=ix,
                hash_algorithm=cast(AHABSignHashAlgorithm, hash_algorithm),
                legacy_rsa_exponent_size=legacy_rsa_exponent_size,
            )
            cast(SRKRecordV2, srk_table.srk_records[ix]).srk_data = SRKData.create_from_key(
                pub_key, ix, legacy_rsa_exponent_size=legacy_rsa_exponent_size
            )
        if hash_algorithm is None:
            srk_table._unify_default_hash_algorithm()
        return srk_table

    def get_config(self, data_path: str, index: int, srk_table_index: int = 0) -> Config:
        """Create configuration of the AHAB Image SRK Table.

        The method generates a configuration dictionary containing SRK records and exports
        public keys to PEM files in the specified data path directory structure.

        :param data_path: Path to store the data files of configuration.
        :param index: Container Index.
        :param srk_table_index: SRK table index, default is 0.
        :return: Configuration dictionary with flag_ca and srk_array entries.
        """
        ret_cfg = Config()
        cfg_srk_records = []

        ret_cfg["flag_ca"] = bool(self.srk_records[0].srk_flags & self.SRK_RECORD.FLAGS_CA_MASK)

        for ix_srk, srk in enumerate(self.srk_records):
            cfg_val = "Cannot re-create due missing SRK_DATA container."
            assert isinstance(srk, SRKRecordV2)
            if srk.srk_data:
                cfg_val = f"container{index}_srk_public_key{ix_srk}_{srk.get_key_name()}.pem"
                public_key = srk.get_public_key()
                write_file(
                    data=public_key.export(public_key.RECOMMENDED_ENCODING),
                    path=os.path.join(data_path, f"SRK_{srk_table_index}", cfg_val),
                    mode="wb",
                )
                cfg_val = f"SRK_{srk_table_index}/" + cfg_val
            cfg_srk_records.append(cfg_val)

        ret_cfg["srk_array"] = cfg_srk_records
        return ret_cfg


class SRKTableArray(HeaderContainer):
    """AHAB SRK Table Array container for secure boot authentication.

    Manages a collection of Super Root Key (SRK) tables used in AHAB container
    signature blocks for device authentication and secure boot processes.
    SRK Table Structure::

        +-----+---------------------------------------------------------------+
        |Off  |    Byte 3    |    Byte 2      |    Byte 1    |     Byte 0     |
        +-----+---------------------------------------------------------------+
        |0x00 |    Tag       |         Length of SRK Table   |     Version    |
        +-----+---------------------------------------------------------------+
        |0x00 |                   Reserved                   | # of SRK Tables|
        +-----+---------------------------------------------------------------+
        |0x04 |    SRK Table 0                                                |
        +-----+---------------------------------------------------------------+
        |...  |    SRK Data 0                                                 |
        +-----+---------------------------------------------------------------+
        |...  |    SRK Table 1 (Optional)                                     |
        +-----+---------------------------------------------------------------+
        |...  |    SRK Data 1 (Optional)                                      |
        +-----+---------------------------------------------------------------+

    :cvar TAG: AHAB tag identifier for SRK table array.
    :cvar VERSION: SRK table array format version.
    :cvar SRK_TABLE_MIN_CNT: Minimum required number of SRK tables.
    :cvar SRK_TABLE_MAX_CNT: Maximum allowed number of SRK tables.
    """

    TAG = AHABTags.SRK_TABLE_ARRAY
    VERSION = 0x00
    SRK_TABLE_MIN_CNT = 1
    SRK_TABLE_MAX_CNT = 2
    DIFF_ATTRIBUTES_OBJECTS: ClassVar[list[str]] = ["_srk_tables"]

    def __init__(
        self, chip_config: AhabChipContainerConfig, srk_tables: list[SRKTableV2] | None = None
    ) -> None:
        """Initialize AHAB SRK (Super Root Key) container.

        Creates a new AHAB SRK container with the specified chip configuration and optional
        SRK tables for secure boot authentication.

        :param chip_config: AHAB container chip configuration.
        :param srk_tables: List of SRK Tables V2 objects, defaults to empty list if None.
        """
        super().__init__(tag=self.TAG, length=-1, version=self.VERSION)
        self._srk_tables: list[SRKTableV2] = srk_tables or []
        self.chip_config = chip_config

    def __repr__(self) -> str:
        """Return string representation of AHAB SRK Array.

        Provides a human-readable string showing the number of SRK tables contained
        in this AHAB SRK Array instance.

        :return: String representation showing the count of SRK tables.
        """
        return f"AHAB SRK ARRAY, tables count: {len(self._srk_tables)}"

    def __str__(self) -> str:
        """Get string representation of AHAB SRK table array.

        Provides a formatted string containing information about the SRK tables count,
        total length, and computed hash values for each SRK table in the array.

        :return: Formatted string representation of the AHAB SRK table array.
        """
        ret = (
            "AHAB SRK table array:\n"
            f"  SRK tables count:   {len(self._srk_tables)}\n"
            f"  Length:             {self.length}\n"
            f"SRK_0 table HASH:       {self.compute_srk_hash(0).hex()}"
        )
        if len(self._srk_tables) > 1:
            ret += f"\nSRK_1 table HASH:       {self.compute_srk_hash(1).hex()}"

        return ret

    def __eq__(self, other: object) -> bool:
        """Compare SRK Table array objects for equality.

        Compares this SRK Table array object with another object to determine if they are equal.
        The comparison checks both the parent class equality and the SRK tables content.

        :param other: Object to compare with this SRK Table array.
        :return: True if objects are equal, False otherwise.
        """
        return bool(
            isinstance(other, SRKTableArray)
            and super().__eq__(other)
            and self._srk_tables == other._srk_tables
        )

    def __bool__(self) -> bool:
        """Check if the SRK (Super Root Key) table has any entries.

        :return: True if SRK table contains at least one key, False otherwise.
        """
        return bool(self.srk_count)

    def __len__(self) -> int:
        """Get the total length of the SRK container including all SRK tables and records.

        The method calculates the combined length of the base container plus all SRK tables
        and their associated SRK record data for the configured SRK ID.

        :return: Total length in bytes of the SRK container with all tables and records.
        """
        tables_len = 0
        for table in self._srk_tables:
            tables_len += len(table)
            tables_len += len(
                cast(
                    SRKRecordV2, table.srk_records[self.chip_config.used_srk_id]
                ).srk_data  # type: ignore
            )

        return super().__len__() + tables_len

    @classmethod
    def format(cls) -> str:
        """Get format string for binary representation of SRK table.

        This method returns the format string used for packing/unpacking the binary
        data structure, extending the parent class format with additional fields.

        :return: Format string for struct packing/unpacking operations.
        """
        return super().format() + UINT8 + UINT16 + UINT8

    @property
    def srk_count(self) -> int:
        """Get count of SRK tables in container.

        :return: Number of SRK tables currently stored in the container.
        """
        return len(self._srk_tables)

    def update_fields(self) -> None:
        """Update all fields dependent on input values.

        This method iterates through all SRK tables and updates their fields,
        then recalculates the length if it's not already set.
        """
        for rec in self._srk_tables:
            rec.update_fields()
        if self.length <= 0:
            self.length = len(self)

    def compute_srk_hash(self, srk_id: int = 0) -> bytes:
        """Compute SHA512 hash of the specified SRK table.

        The method calculates SHA512 hash over the exported data of the SRK table
        identified by the given SRK ID.

        :param srk_id: ID of SRK table in case of using multiple signatures, defaults to 0.
        :raises SPSDKValueError: The SRK ID is out of range.
        :return: SHA512 hash computed over SRK table data.
        """
        if srk_id >= len(self._srk_tables):
            raise SPSDKValueError(f"The SRK ID({srk_id}) is out of range.")
        data = self._srk_tables[srk_id].export()
        return get_hash(data=data, algorithm=EnumHashAlgorithm.SHA512)

    def export(self) -> bytes:
        """Export SRK table array to bytes.

        The method serializes the SRK table array structure including header information
        and all contained SRK tables with their corresponding SRK data records.

        :return: Bytes representation of SRK table array structure.
        """
        data = pack(
            self.format(),
            self.version,
            self.length,
            self.tag,
            len(self._srk_tables),
            RESERVED,
            RESERVED,
        )

        for srk_table in self._srk_tables:
            data += srk_table.export()
            srk_record = cast(SRKRecordV2, srk_table.srk_records[self.chip_config.used_srk_id])
            assert isinstance(srk_record.srk_data, SRKData)
            data += srk_record.srk_data.export()

        return data

    def verify(self) -> Verifier:
        """Verify SRK table array data.

        Performs comprehensive verification of the SRK (Super Root Key) table array including
        header validation, table count checks, and individual SRK table verification.

        :return: Verifier object containing verification results and any found issues.
        """
        ret = Verifier("SRK table", description="")
        ret.add_child(self.verify_parsed_header())
        ret.add_child(self.verify_header())
        ret.add_record_range(
            "Tables count", len(self._srk_tables), self.SRK_TABLE_MIN_CNT, self.SRK_TABLE_MAX_CNT
        )

        # Validate individual SRK tables
        for i, srk_table in enumerate(self._srk_tables):
            ret.add_child(srk_table.verify(), prefix_name=f"SRK table[{i}] ")
            if i == self.chip_config.used_srk_id:
                srk_record = cast(SRKRecordV2, srk_table.srk_records[i])
                ret.add_record(f"SRK Data{i} exists", bool(srk_record.srk_data))

        return ret

    # pylint: disable=arguments-differ
    @classmethod
    def parse(cls, data: bytes, chip_config: AhabChipContainerConfig) -> Self:  # type: ignore[override]
        """Parse input binary chunk to the container object.

        The method validates the container header, extracts SRK tables and their associated data,
        and reconstructs the SRKTableArray object with proper relationships between tables and records.

        :param data: Binary data with SRK table array block to parse.
        :param chip_config: AHAB container chip configuration.
        :return: Object recreated from the binary data.
        """
        SRKTableArray.check_container_head(data).validate()
        srk_tab_arr_header_size = SRKTableArray.fixed_length()
        _, container_length, _, tables_cnt, _, _ = unpack(
            cls.format(), data[:srk_tab_arr_header_size]
        )

        # try to parse tables and data
        header_offset = srk_tab_arr_header_size
        srk_tables: list[SRKTableV2] = []
        for i in range(tables_cnt):
            # Check the SRK table header
            srk_tables.append(SRKTableV2.parse(data[header_offset:], chip_config.base))
            header_offset += len(srk_tables[i])
            srk_data = SRKData.parse(data[header_offset:])
            srk_record = cast(SRKRecordV2, srk_tables[i].srk_records[srk_data.srk_id])
            srk_record.srk_data = srk_data
            header_offset += len(srk_data)

        srk_table_array = cls(chip_config=chip_config, srk_tables=srk_tables)
        srk_table_array.length = container_length
        srk_table_array._parsed_header = HeaderContainerData.parse(binary=data)
        return srk_table_array

    @classmethod
    def pre_parse_verify(cls, data: bytes) -> Verifier:
        """Pre-parse and verify AHAB SRK table array block.

        Validates the structure and integrity of an AHAB SRK table array block by checking
        the container header, parsing individual SRK tables, and verifying associated SRK data.

        :param data: Binary data containing the SRK table block to pre-parse and verify.
        :return: Verifier object containing validation results and any detected errors.
        """
        ret = cls.check_container_head(data)
        if ret.has_errors:
            return ret
        srk_tab_arr_header_size = cls.fixed_length()
        _, _, _, _, _, tables_cnt = unpack(cls.format(), data[:srk_tab_arr_header_size])
        header_offset = srk_tab_arr_header_size
        for _ in range(tables_cnt):
            # Check the SRK table header
            ret.add_child(SRKTableV2.pre_parse_verify(data[header_offset:]))
            if ret.has_errors:
                return ret
            _, srk_table_length, _ = SRKTableV2.parse_head(data[header_offset:])
            header_offset += srk_table_length
            # Check the SRK table header
            srk_data_tag, srk_data_length, srk_data_version = SRKData.parse_head(
                data[header_offset:]
            )
            ret.add_child(SRKData._verify_header(srk_data_tag, srk_data_length, srk_data_version))
            if ret.has_errors:
                return ret
            header_offset += srk_data_length

        return ret

    def get_config(self, data_path: str, index: int) -> Config:
        """Create configuration of the AHAB Image SRK Table.

        The method generates configuration data for SRK (Super Root Key) tables,
        handling up to two SRK tables if present in the AHAB image.

        :param data_path: Path to store the data files of configuration.
        :param index: Container Index.
        :return: Configuration dictionary containing SRK table configuration data.
        """
        ret_cfg = Config()

        if len(self._srk_tables) > 0:
            ret_cfg = self._srk_tables[0].get_config(data_path, index, 0)
        if len(self._srk_tables) > 1:
            ret_cfg["srk_table_#2"] = self._srk_tables[1].get_config(data_path, index, 1)

        return ret_cfg

    @classmethod
    def load_from_config(cls, config: Config, chip_config: AhabChipContainerConfig) -> Self:
        """Load SRK table array from configuration.

        Creates an SRK table array object from the provided configuration, supporting
        up to two SRK tables if specified in the configuration.

        :param config: Configuration object containing SRK table settings.
        :param chip_config: AHAB container chip configuration.
        :return: SRK Table array object.
        """
        srk_table_array: list[SRKTableV2] = []
        expected_public_key_types = cast(
            Sequence[type[PublicKey] | None],
            getattr(config, _EXPECTED_PUBLIC_KEY_TYPES_ATTR, []),
        )

        # Pass chip_config.base to SRKTableV2
        srk_table_array.append(
            SRKTableV2.load_from_config(
                _clone_config_with_expected_public_key_type(
                    config,
                    expected_public_key_types[0] if len(expected_public_key_types) > 0 else None,
                ),
                chip_config=chip_config.base,
            )
        )

        if "srk_table_#2" in config:
            sub_config = config.get_config("srk_table_#2")
            srk_table_array.append(
                SRKTableV2.load_from_config(
                    _clone_config_with_expected_public_key_type(
                        sub_config,
                        (
                            expected_public_key_types[1]
                            if len(expected_public_key_types) > 1
                            else None
                        ),
                    ),
                    chip_config=chip_config.base,
                )
            )

        return cls(chip_config=chip_config, srk_tables=srk_table_array)
