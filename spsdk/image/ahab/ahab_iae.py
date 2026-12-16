#!/usr/bin/env python
#
# Copyright 2021-2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""SPSDK AHAB Image Array Entry implementation.

This module provides classes for handling image array entries within AHAB containers,
supporting various image types, encryption, and hash verification for NXP secure boot.
"""

import logging
import os
from struct import pack, unpack
from typing import Any, TypeVar, cast

from typing_extensions import Self

from spsdk import __version__ as version
from spsdk.crypto.hash import EnumHashAlgorithm, get_hash
from spsdk.exceptions import SPSDKError, SPSDKValueError
from spsdk.image.ahab.ahab_abstract_interfaces import Container, HeaderContainerData
from spsdk.image.ahab.ahab_data import (
    RESERVED,
    AhabChipConfig,
    AhabChipContainerConfig,
    AhabMetadataType,
    AHABSignHashAlgorithm,
    AHABTags,
    AhabTargetMemory,
    load_images_types,
)
from spsdk.utils.binary_image import BinaryImage
from spsdk.utils.config import Config
from spsdk.utils.database import DatabaseManager, Features
from spsdk.utils.family import FamilyRevision, get_db
from spsdk.utils.misc import (
    INT32,
    UINT32,
    UINT64,
    align,
    align_block,
    clean_up_file_name,
    extend_block,
    split_data,
    value_to_bool,
    value_to_int,
    write_file,
)
from spsdk.utils.spsdk_enum import SpsdkSoftEnum
from spsdk.utils.verifier import Verifier, VerifierResult

logger = logging.getLogger(__name__)


def load_binary_data_from_file(file_path: str) -> bytes:
    """Load binary data from file.

    :param file_path: Path to the binary file to load.
    :return: Binary data read from the file.
    :raises SPSDKError: If file cannot be read.
    """
    image = BinaryImage.load_binary_image(file_path)
    if image.offset != 0:
        logger.warning(
            f"Image loaded from {file_path} has non-zero offset {image.offset}. "
            "Setting offset to 0."
        )
        image.offset = 0
    return image.export()


def load_gap_fill_binary(config: Config, gap_after_image: int) -> tuple[str | None, bytes]:
    """Load optional binary data used to prefill ``gap_after_image``.

    :param config: Image entry configuration.
    :param gap_after_image: Reserved gap size in bytes.
    :raises SPSDKValueError: If file is used without a gap or if the file does not fit.
    :return: Tuple with resolved input file path and file content.
    """
    if "gap_after_image_file" not in config:
        return None, b""

    if gap_after_image <= 0:
        raise SPSDKValueError(
            "The 'gap_after_image_file' option requires a non-zero 'gap_after_image'."
        )

    gap_file = config.get_input_file_name("gap_after_image_file")
    gap_binary = load_binary_data_from_file(gap_file)
    if len(gap_binary) > gap_after_image:
        raise SPSDKValueError(
            f"The 'gap_after_image_file' size ({len(gap_binary)} B) exceeds "
            f"'gap_after_image' ({gap_after_image} B)."
        )
    return gap_file, gap_binary


class ImageArrayEntry(Container):
    """AHAB Image Array Entry representation.

    An image array entry contains information about a firmware/software component within
    the AHAB container, including its location, size, load address, entry point, and security
    attributes like hash and encryption status.
    Image Array Entry content structure::

        +-----+---------------------------------------------------------------+
        |Off  |    Byte 3    |    Byte 2    |      Byte 1    |     Byte 0     |
        +-----+---------------------------------------------------------------+
        |0x00 |                        Image Offset                           |
        +-----+---------------------------------------------------------------+
        |0x04 |                        Image Size                             |
        +-----+---------------------------------------------------------------+
        |0x08 |                                                               |
        |-----+                        Load Address (64 bits)                 |
        |0x0C |                                                               |
        +-----+---------------------------------------------------------------+
        |0x10 |                                                               |
        |-----+                        Entry Point (64 bits)                  |
        |0x14 |                                                               |
        +-----+---------------------------------------------------------------+
        |0x18 |                        Flags                                  |
        +-----+---------------------------------------------------------------+
        |0x1C |                        Image meta data                        |
        +-----+---------------------------------------------------------------+
        |0x20 |                                                               |
        |-----+                        Hash (512 bits)                        |
        |.... |                                                               |
        +-----+---------------------------------------------------------------+
        |0x60 |                        IV (256 bits)                          |
        +-----+---------------------------------------------------------------+

    """

    IMAGE_OFFSET_LEN = 4
    IMAGE_SIZE_LEN = 4
    LOAD_ADDRESS_LEN = 8
    ENTRY_POINT_ADDRESS_LEN = 8
    FLAGS_LEN = 4
    IMAGE_META_DATA_LEN = 4
    HASH_LEN = 64
    IV_LEN = 32
    FLAGS_TYPE_OFFSET = 0
    FLAGS_TYPE_SIZE = 4
    FLAGS_CORE_ID_OFFSET = 4
    FLAGS_CORE_ID_SIZE = 4
    FLAGS_HASH_OFFSET = 8
    FLAGS_HASH_SIZE = 3
    FLAGS_IS_ENCRYPTED_OFFSET = 11
    FLAGS_IS_ENCRYPTED_SIZE = 1
    FLAGS_IMAGE_DESCRIPTOR_OFFSET = 13  # New: Image descriptor flag at bit 13
    FLAGS_IMAGE_DESCRIPTOR_SIZE = 1
    FLAGS_BOOT_FLAGS_OFFSET = 16
    FLAGS_BOOT_FLAGS_SIZE = 15
    # Metadata for SCFW
    METADATA_START_CPU_ID_OFFSET = 0
    METADATA_START_CPU_ID_SIZE = 10
    METADATA_MU_CPU_ID_OFFSET = 10
    METADATA_MU_CPU_ID_SIZE = 10
    METADATA_START_PARTITION_ID_OFFSET = 20
    METADATA_START_PARTITION_ID_SIZE = 8
    # Metadata for SM
    METADATA_SM_CPU_ID_OFFSET = 0
    METADATA_SM_CPU_ID_SIZE = 8
    METADATA_SM_MSEL_OFFSET = 16
    METADATA_SM_MSEL_SIZE = 8
    METADATA_SM_FLAGS_OFFSET = 24
    METADATA_SM_FLAGS_SIZE = 8

    FLAGS_HASH_ALGORITHM_TYPE: type[AHABSignHashAlgorithm] = AHABSignHashAlgorithm
    # Container version, used to select the supported image hash algorithms
    CONTAINER_VERSION = 1

    def __init__(
        self,
        chip_config: AhabChipContainerConfig,
        image: bytes | None = None,
        image_offset: int = 0,
        load_address: int = 0,
        entry_point: int = 0,
        flags: int = 0,
        image_meta_data: int = 0,
        image_hash: bytes | None = None,
        image_iv: bytes | None = None,
        already_encrypted_image: bool = False,
        image_name: str | None = None,
        gap_after_image: int = 0,
        gap_after_image_binary: bytes | None = None,
        gap_after_image_file: str | None = None,
        image_size_alignment: int = 1,
        iae_header_position: int | None = None,
        align_next_to: int = 0,
    ) -> None:
        """Initialize an Image Array Entry object.

        Creates an AHAB Image Array Entry with specified configuration parameters for secure boot
        container. Handles image data, addressing, encryption settings, and metadata configuration.

        :param chip_config: Ahab container chip configuration providing target-specific parameters
        :param image: Binary image data, defaults to None
        :param image_offset: Offset in bytes from start of container to beginning of image,
            defaults to 0
        :param load_address: Address where the image will be loaded in memory (absolute address
            in system memory map), defaults to 0
        :param entry_point: Entry point of image (absolute address), only valid for executable
            image types, defaults to 0
        :param flags: Configuration flags controlling image type, core ID, hash type, and
            encryption status, defaults to 0
        :param image_meta_data: Image metadata containing CPU and partition information,
            defaults to 0
        :param image_hash: SHA hash of image (512 bits) in big endian, left-aligned and padded
            for smaller hashes, defaults to None
        :param image_iv: SHA256 of plain text image (256 bits) in big endian used for encryption,
            defaults to None
        :param already_encrypted_image: Whether the input image is already encrypted,
            defaults to False
        :param image_name: Optional name/identifier for the image, defaults to None
        :param gap_after_image: Size of gap (in bytes) to add after the image in container,
            defaults to 0
        :param gap_after_image_binary: Optional binary data written at the beginning of the gap.
        :param gap_after_image_file: Optional source file path for the gap prefill data.
        :param image_size_alignment: Optional override for standard image size alignment,
            defaults to None
        :param iae_header_position: Optional explicit position index for this entry in the
            IAE header table. When set, the container export will emit the IAE table entries
            sorted by this value rather than by list order. The list order still controls
            data-offset assignment. If None the natural list index is used.
        :param align_next_to: If non-zero, the offset of the image that follows this one will
            be aligned up to this boundary (in bytes). Use this instead of a fixed
            gap_after_image when you want the next image to land on a power-of-two boundary
            regardless of where this image ends.
        """
        self._image_offset = 0
        self.chip_config = chip_config
        self.flags = flags
        self.image_size_alignment = image_size_alignment
        self.plain_image = b""
        self.encrypted_image = b""
        self.already_encrypted_image = already_encrypted_image

        self.image_offset = image_offset
        self.load_address = load_address
        self.entry_point = entry_point
        self.image_meta_data = image_meta_data
        self.image_hash = image_hash
        self.image_name = image_name or repr(self)
        self.image = image if image else b""
        self.image_size = self._get_valid_size(self.image)

        self.image_iv = image_iv or (
            get_hash(self.plain_image, algorithm=EnumHashAlgorithm.SHA256)
            if self.flags_is_encrypted
            else bytes(self.IV_LEN)
        )
        self.gap_after_image = gap_after_image
        self.gap_after_image_binary = gap_after_image_binary or b""
        self.gap_after_image_file = gap_after_image_file
        self.iae_header_position: int | None = iae_header_position
        self.align_next_to: int = align_next_to

    @property
    def image_offset(self) -> int:
        """Get the absolute image offset within the container.

        :return: Image offset in bytes relative to the start of the container.
        """
        return self._image_offset + self.chip_config.container_offset

    @image_offset.setter
    def image_offset(self, offset: int) -> None:
        """Set the image offset.

        The method adjusts the provided absolute offset by subtracting the container offset
        from the chip configuration to calculate the relative image offset.

        :param offset: Absolute image offset to set (will be adjusted for container_offset).
        """
        self._image_offset = offset - self.chip_config.container_offset

    def __eq__(self, other: object) -> bool:
        """Compare two ImageArrayEntry objects for equality.

        Two entries are considered equal if all their attributes match including image offset,
        size, load address, entry point, flags, metadata, hash, and IV.

        :param other: Object to compare with this ImageArrayEntry instance.
        :return: True if objects are equal, False otherwise.
        """
        return isinstance(other, type(self)) and (  # pylint: disable=too-many-boolean-expressions
            self._image_offset == other._image_offset
            and self.image_size == other.image_size
            and self.load_address == other.load_address
            and self.entry_point == other.entry_point
            and self.flags == other.flags
            and self.image_meta_data == other.image_meta_data
            and self.image_hash == other.image_hash
            and self.image_iv == other.image_iv
        )

    def __repr__(self) -> str:
        """Get string representation of the object.

        :return: String representation with load address in hexadecimal format.
        """
        return f"AHAB Image Array Entry, load address({hex(self.load_address)})"

    def __str__(self) -> str:
        """Get detailed string representation of the AHAB Image Array Entry.

        Returns a formatted multi-line string containing all relevant attributes including
        image size, offset, entry point, load address, flags, metadata, hash, IV, and
        various decoded flag values.

        :return: Formatted string with all AHAB Image Array Entry attributes.
        """
        ret = (
            "AHAB Image Array Entry:\n"
            f"  Image size:             {self.image_size}B\n"
            f"  Image offset in table:  {hex(self._image_offset)}\n"
            f"  Entry point:            {hex(self.entry_point)}\n"
            f"  Load address:           {hex(self.load_address)}\n"
            f"  Flags:                  {hex(self.flags)}\n"
            f"  Meta data:              {hex(self.image_meta_data)}\n"
            f"  Hash type:              {self.get_hash_from_flags(self.flags)}\n"
            f"  Image hash:             {self.image_hash.hex() if self.image_hash else 'Not available'})\n"
            f"  Image IV:               {self.image_iv.hex()}\n"
            f"  Image type:             {self.flags_image_type_name}\n"
            f"  Core ID:                {self.flags_core_id_name}\n"
            f"  Is encrypted:           {self.flags_is_encrypted}\n"
            f"  Boot flags:             {self.flags_boot_flags}\n"
            f"  Start CPU ID:           {self.metadata_start_cpu_id}\n"
        )
        if self.image_size_alignment:
            ret += f"  Image size alignment:   {self.image_size_alignment}\n"
        return ret

    @property
    def image(self) -> bytes:
        """Get the image data for this Image array entry.

        The class determines by flags whether encrypted or plain data should be returned.

        :raises SPSDKError: When image is flagged as encrypted but not actually encrypted yet.
        :return: Image bytes (encrypted or plain based on flags).
        """
        # if self.flags_is_encrypted and not self.already_encrypted_image:
        #     raise SPSDKError("Image is NOT encrypted, yet.")

        if self.flags_is_encrypted and self.already_encrypted_image:
            return self.encrypted_image
        return self.plain_image

    @image.setter
    def image(self, data: bytes) -> None:
        """Set the image data for this Image array entry.

        The class decides based on flags whether to store encrypted or plain data. The image data
        is aligned to minimal SD card block size for unlocked containers or to the configured
        container image size alignment for locked containers.

        :param data: Binary image data to set.
        """
        image_len = len(data)
        valid_size = self._get_valid_size(data)
        if image_len != valid_size:
            logger.info(
                f"Image ({self.image_name}) size {image_len} bytes adjusted to {valid_size} bytes"
            )
            data = extend_block(data, valid_size, padding=RESERVED)

        self.plain_image = data if not self.already_encrypted_image else b""
        self.encrypted_image = data if self.already_encrypted_image else b""

    @classmethod
    def format(cls, signed_offset: bool = False) -> str:
        """Get the format string for binary representation.

        The method constructs a struct format string that defines the binary layout
        of the image authentication entry, including image offset, size, load address,
        entry point, flags, metadata, hash, and input vector fields.

        :param signed_offset: Whether the image offset should be treated as signed
        :return: Format string for struct pack/unpack operations
        """
        offset_format = INT32 if signed_offset else UINT32
        return (
            super().format()  # endianness from base class
            + offset_format  # Image Offset
            + UINT32  # Image Size
            + UINT64  # Load Address
            + UINT64  # Entry Point
            + UINT32  # Flags
            + UINT32  # Image Meta Data
            + "64s"  # HASH
            + "32s"  # Input Vector
        )

    def update_fields(self) -> None:
        """Update the image fields in container based on the provided image.

        Recalculates image size, updates hash if not provided, and sets the IV for encrypted images.
        The hash is calculated based on the algorithm defined in the flags, and the IV is generated
        using SHA256 for encrypted images that don't already have an IV set.
        """
        self.image_size = self._get_valid_size(self.image)
        if not self.image_hash:
            algorithm = self.get_hash_from_flags(self.flags)
            self.image_hash = extend_block(
                get_hash(
                    extend_block(self.image, self.image_size),
                    algorithm=EnumHashAlgorithm.from_label(algorithm.label),
                ),
                self.HASH_LEN,
                padding=0,
            )
        # Check if the image IV is not set (all zeros) and the image is encrypted
        if self.image_iv.count(0) == len(self.image_iv) and self.flags_is_encrypted:
            self.image_iv = get_hash(self.plain_image, algorithm=EnumHashAlgorithm.SHA256)

    @staticmethod
    def create_meta(start_cpu_id: int = 0, mu_cpu_id: int = 0, start_partition_id: int = 0) -> int:
        """Create a meta data field by combining CPU and partition IDs.

        The meta data is constructed by placing each ID in its proper bit position:
        - start_cpu_id: bits 0-9
        - mu_cpu_id: bits 10-19
        - start_partition_id: bits 20-27

        :param start_cpu_id: ID of CPU to start, defaults to 0.
        :param mu_cpu_id: ID of Message Unit (MU) for the selected CPU to start, defaults to 0.
        :param start_partition_id: ID of partition to start, defaults to 0.
        :return: Combined image meta data field as a 32-bit integer.
        """
        meta_data = start_cpu_id
        meta_data |= mu_cpu_id << 10
        meta_data |= start_partition_id << 20
        return meta_data

    @staticmethod
    def create_meta_sm(start_cpu_id: int = 0, msel: int = 0, flags: int = 0) -> int:
        """Create a meta data field for System Manager (i.MX9).

        The meta data is constructed differently based on the CPU:
        - For all cores except CM33_0: only bits 7:0 contain CPU ID, all other bits are 0
        - For CM33_0 (cpu_id=0):
            - bits 7:0: CPU ID
            - bits 23:16: mSel value
            - bits 31:24: flags

        CPU IDs for i.MX95:
            - 0: CM33 (SM)
            - 1: CM7
            - 2-7: CA55 cores 0-5
            - 8: CA55 platform

        CPU IDs for i.MX943:
            - 0: CM33 (SM)
            - 1: CM7_0
            - 2-5: CA55 cores 0-3
            - 6: CA55 platform
            - 7: M7P_1
            - 8: M33 Sync

        CPU IDs for i.MX952:
            - 0: CM33 (SM)
            - 1: CM7
            - 2-5: CA55 cores 0-3
            - 8: CA55 platform

        :param start_cpu_id: CPU ID (bits 7:0), defaults to 0.
        :param msel: mSel value (bits 23:16), only used for CM33_0, defaults to 0.
        :param flags: Flags value (bits 31:24), only used for CM33_0, defaults to 0.
        :return: Combined image meta data field as a 32-bit integer.
        :raises SPSDKValueError: If any parameter is out of valid range.
        """
        # Validate input parameters
        if start_cpu_id < 0 or start_cpu_id > ((1 << ImageArrayEntry.METADATA_SM_CPU_ID_SIZE) - 1):
            raise SPSDKValueError(
                f"cpu_id must be between 0 and {(1 << ImageArrayEntry.METADATA_SM_CPU_ID_SIZE) - 1}"
            )
        if msel < 0 or msel > ((1 << ImageArrayEntry.METADATA_SM_MSEL_SIZE) - 1):
            raise SPSDKValueError(
                f"msel must be between 0 and {(1 << ImageArrayEntry.METADATA_SM_MSEL_SIZE) - 1}"
            )
        if flags < 0 or flags > ((1 << ImageArrayEntry.METADATA_SM_FLAGS_SIZE) - 1):
            raise SPSDKValueError(
                f"flags must be between 0 and {(1 << ImageArrayEntry.METADATA_SM_FLAGS_SIZE) - 1}"
            )

        # Start with CPU ID in bits 7:0
        meta_data = start_cpu_id << ImageArrayEntry.METADATA_SM_CPU_ID_OFFSET

        if start_cpu_id == 0:
            # For CM33_0 (cpu_id=0), add mSel and flags
            meta_data |= msel << ImageArrayEntry.METADATA_SM_MSEL_OFFSET
            meta_data |= flags << ImageArrayEntry.METADATA_SM_FLAGS_OFFSET

        return meta_data

    @classmethod
    def create_flags(
        cls,
        image_type: int,
        core_id: int,
        hash_type: AHABSignHashAlgorithm,
        is_encrypted: bool = False,
        boot_flags: int = 0,
        is_image_descriptor: bool = False,
    ) -> int:
        """Create flags field by combining multiple configuration settings.

        The flags field is constructed by placing each value in its proper bit position:
        - image_type: bits 0-3
        - core_id: bits 4-7
        - hash_type: bits 8-10 (or 8-11 in v2)
        - is_encrypted: bit 11 (or 12 in v2)
        - is_image_descriptor: bit 13
        - boot_flags: bits 16-30

        :param image_type: Type of image (executable, data, etc.).
        :param core_id: Target processor core ID.
        :param hash_type: Hash algorithm used (SHA256, SHA384, etc.).
        :param is_encrypted: Whether the image is encrypted, defaults to False.
        :param boot_flags: Boot flags controlling the SCFW boot, defaults to 0.
        :param is_image_descriptor: Whether this is an image descriptor, defaults to False.
        :return: Combined flags field as a 32-bit integer.
        """
        flags_data = image_type
        flags_data |= core_id << cls.FLAGS_CORE_ID_OFFSET
        flags_data |= hash_type << cls.FLAGS_HASH_OFFSET
        flags_data |= 1 << cls.FLAGS_IS_ENCRYPTED_OFFSET if is_encrypted else 0
        flags_data |= 1 << cls.FLAGS_IMAGE_DESCRIPTOR_OFFSET if is_image_descriptor else 0
        flags_data |= boot_flags << cls.FLAGS_BOOT_FLAGS_OFFSET

        return flags_data

    @classmethod
    def get_supported_hash_types(
        cls, chip_config: AhabChipConfig | AhabChipContainerConfig
    ) -> list[AHABSignHashAlgorithm]:
        """Get image hash algorithms supported by the device for this container version.

        :param chip_config: AHAB chip configuration.
        :return: List of supported image hash algorithms.
        """
        base = chip_config.base if isinstance(chip_config, AhabChipContainerConfig) else chip_config
        return base.image_hash_algorithms[cls.CONTAINER_VERSION]

    @classmethod
    def get_hash_type(
        cls, chip_config: AhabChipContainerConfig, hash_type: str
    ) -> AHABSignHashAlgorithm:
        """Get image hash algorithm from its configuration label.

        :param chip_config: Container chip configuration.
        :param hash_type: Hash type label from configuration.
        :raises SPSDKValueError: The hash type is not supported by the device or container version.
        :return: Image hash algorithm.
        """
        supported = cls.get_supported_hash_types(chip_config)
        for algorithm in supported:
            if algorithm.label.lower() == hash_type.lower():
                return algorithm
        raise SPSDKValueError(
            f"The image hash type '{hash_type.lower()}' is not supported by "
            f"{chip_config.base.family} in container version {cls.CONTAINER_VERSION}. "
            f"Supported hash types: {', '.join(algo.label.lower() for algo in supported)}"
        )

    def _is_hash_type_known(self) -> bool:
        """Check whether the hash type in image flags is a known hash algorithm.

        :return: True if the hash type value is a known hash algorithm.
        """
        hash_val = (self.flags >> self.FLAGS_HASH_OFFSET) & ((1 << self.FLAGS_HASH_SIZE) - 1)
        if hash_val not in self.FLAGS_HASH_ALGORITHM_TYPE.tags():
            return False
        label = self.FLAGS_HASH_ALGORITHM_TYPE.from_tag(hash_val).label.lower()
        return label in [lbl.lower() for lbl in self.chip_config.base.hash_algorithms.labels()]

    def get_hash_from_flags(self, flags: int) -> AHABSignHashAlgorithm:
        """Extract the hash algorithm from the flags field.

        Extracts the hash type bits from the flags and converts them to the
        corresponding EnumHashAlgorithm value.

        :param flags: Value of flags field.
        :return: Corresponding hash algorithm enum.
        """
        hash_val = (flags >> self.FLAGS_HASH_OFFSET) & ((1 << self.FLAGS_HASH_SIZE) - 1)
        return cast(
            AHABSignHashAlgorithm,
            self.chip_config.base.hash_algorithms.from_label(
                self.FLAGS_HASH_ALGORITHM_TYPE.from_tag(hash_val).label.lower()
            ),
        )

    @staticmethod
    def get_image_types(chip_config: AhabChipContainerConfig, core_id: int) -> type[SpsdkSoftEnum]:
        """Get the appropriate image type enumeration based on core ID.

        Different core IDs may support different image types. This method
        determines the correct image type group from the mapping in the chip
        configuration.

        :param chip_config: Container chip configuration.
        :param core_id: Core ID to get image types for.
        :return: Enumeration of image types supported by the specified core.
        """
        image_type_group = "application"
        for k, v in chip_config.base.image_types_mapping.items():
            if core_id in v:
                image_type_group = k
        return chip_config.base.image_types[image_type_group]

    @property
    def flags_image_type(self) -> SpsdkSoftEnum:
        """Get the image type from the flags field.

        Extracts the image type bits from the flags and converts them to the
        corresponding image type enum value.

        :return: Image type as an enum value.
        """
        return self.get_image_types(self.chip_config, self.flags_core_id).from_tag(
            (self.flags >> self.FLAGS_TYPE_OFFSET) & ((1 << self.FLAGS_TYPE_SIZE) - 1)
        )

    @property
    def flags_image_type_name(self) -> str:
        """Get the image type name from the flags field.

        Convenience property that returns the string label of the image type.

        :return: Image type name as a string.
        """
        return self.flags_image_type.label

    @property
    def flags_core_id(self) -> SpsdkSoftEnum:
        """Get the core ID from the flags field.

        Extracts the core ID bits from the flags and converts them to the
        corresponding core ID enum value.

        :return: Core ID as an enum value.
        """
        return self.chip_config.base.core_ids.from_tag(
            (self.flags >> self.FLAGS_CORE_ID_OFFSET) & ((1 << self.FLAGS_CORE_ID_SIZE) - 1)
        )

    @property
    def flags_core_id_name(self) -> str:
        """Get the core ID name from the flags field.

        Convenience property that returns the string label of the core ID.

        :return: Core ID name as a string.
        """
        return self.flags_core_id.label

    @property
    def flags_is_encrypted(self) -> bool:
        """Get encryption status from flags field.

        Extracts the encryption bit from the flags field to determine if the image
        is marked as encrypted.

        :return: True if the image is flagged as encrypted, False otherwise.
        """
        return bool(
            (self.flags >> self.FLAGS_IS_ENCRYPTED_OFFSET)
            & ((1 << self.FLAGS_IS_ENCRYPTED_SIZE) - 1)
        )

    @property
    def flags_boot_flags(self) -> int:
        """Get the boot flags from the flags field.

        Extracts the boot flags bits from the flags field using bitwise operations.
        These flags control System Controller Firmware (SCFW) boot behavior.

        :return: Boot flags as an integer value.
        """
        return (self.flags >> self.FLAGS_BOOT_FLAGS_OFFSET) & (
            (1 << self.FLAGS_BOOT_FLAGS_SIZE) - 1
        )

    @property
    def flags_is_image_descriptor(self) -> bool:
        """Get the image descriptor status from the flags field.

        Extracts the image descriptor bit from the flags to determine if this entry
        represents an image descriptor.

        :return: True if this is flagged as an image descriptor, False otherwise.
        """
        return bool(
            (self.flags >> self.FLAGS_IMAGE_DESCRIPTOR_OFFSET)
            & ((1 << self.FLAGS_IMAGE_DESCRIPTOR_SIZE) - 1)
        )

    # SCFW metadata
    @property
    def metadata_start_cpu_id(self) -> int:
        """Get the start CPU ID from the metadata field.

        Extracts the CPU ID bits from the metadata. This identifies which CPU
        should start executing the image.

        :return: Start CPU ID as an integer.
        """
        return (self.image_meta_data >> self.METADATA_START_CPU_ID_OFFSET) & (
            (1 << self.METADATA_START_CPU_ID_SIZE) - 1
        )

    @property
    def metadata_mu_cpu_id(self) -> int:
        """Get the Message Unit (MU) CPU ID from the metadata field.

        Extracts the MU CPU ID bits from the metadata. This identifies the Message Unit
        for the selected CPU to start.

        :return: MU CPU ID as an integer.
        """
        return (self.image_meta_data >> self.METADATA_MU_CPU_ID_OFFSET) & (
            (1 << self.METADATA_MU_CPU_ID_SIZE) - 1
        )

    @property
    def metadata_start_partition_id(self) -> int:
        """Get the start partition ID from the metadata field.

        Extracts the partition ID bits from the metadata. This identifies which
        partition should be started.

        :return: Start partition ID as an integer.
        """
        return (self.image_meta_data >> self.METADATA_START_PARTITION_ID_OFFSET) & (
            (1 << self.METADATA_START_PARTITION_ID_SIZE) - 1
        )

    # SM metadata
    @property
    def metadata_sm_cpu_id(self) -> int:
        """Get the SM CPU ID from the metadata field (i.MX9).

        Extracts the CPU ID bits from the metadata for System Manager.
        This identifies which CPU should start executing the image.

        :return: SM CPU ID as an integer (bits 7:0).
        """
        return (self.image_meta_data >> self.METADATA_SM_CPU_ID_OFFSET) & (
            (1 << self.METADATA_SM_CPU_ID_SIZE) - 1
        )

    @property
    def metadata_sm_msel(self) -> int:
        """Get the SM mSel value from the metadata field (i.MX9).

        Extracts the mSel bits from the metadata for System Manager.
        This value is only valid for CM33_0 (cpu_id=0).

        :return: SM mSel value as an integer (bits 23:16).
        """
        return (self.image_meta_data >> self.METADATA_SM_MSEL_OFFSET) & (
            (1 << self.METADATA_SM_MSEL_SIZE) - 1
        )

    @property
    def metadata_sm_flags(self) -> int:
        """Get the SM flags from the metadata field (i.MX9).

        Extracts the flags bits from the metadata for System Manager.
        This value is only valid for CM33_0 (cpu_id=0).

        :return: SM flags value as an integer (bits 31:24).
        """
        return (self.image_meta_data >> self.METADATA_SM_FLAGS_OFFSET) & (
            (1 << self.METADATA_SM_FLAGS_SIZE) - 1
        )

    def export(self) -> bytes:
        """Export the image array entry into bytes in little-endian format.

        Packs all fields of the image array entry into a binary representation.
        The hash and IV values maintain their big-endian form as required by the
        AHAB container format.
        Note: For hash values shorter than 512 bits, they are left-aligned and
        padded with zeros due to the '64s' format specifier.

        :return: Bytes representing the image array entry content.
        """
        # hash: fixed at 512 bits, left aligned and padded with zeros for hash below 512 bits.
        # In case the hash is shorter, the pack() (in little endian mode) should grant, that the
        # hash is left aligned and padded with zeros due to the '64s' formatter.
        # iv: fixed at 256 bits.
        data = pack(
            self.format(self.chip_config.base.iae_has_signed_offsets),
            self._image_offset,
            self.image_size,
            self.load_address,
            self.entry_point,
            self.flags,
            self.image_meta_data,
            self.image_hash,
            self.image_iv,
        )

        return data

    def verify(self) -> Verifier:
        """Verify the integrity and validity of the image array entry.

        Performs comprehensive verification of all aspects of the image array entry:
        1. Validates the image size and content
        2. Checks offsets, load address, and entry point
        3. Verifies all flag fields (image type, core ID, hash algorithm)
        4. Validates metadata fields
        5. Verifies image hash matches the calculated hash of the image
        The verification is hierarchical, with sub-verifiers for flags and metadata.

        :return: Verifier object containing detailed verification results.
        """

        def verify_image() -> None:
            """Verify the image content and size.

            Checks if the image exists, has correct size, and validates special
            cases like zero-length images for v2x_dummy.

            :raises SPSDKError: When image validation fails with critical errors.
            """
            if self.image is None:
                ret.add_record("Image", VerifierResult.ERROR, "Doesn't exists")
            elif self._get_valid_size(self.image) != self.image_size:
                ret.add_record(
                    "Image",
                    VerifierResult.ERROR,
                    f"Invalid length: {self._get_valid_size(self.image)}B != {self.image_size}B",
                )
            elif self.image_size == 0 and self.flags_image_type_name not in (
                "v2x_dummy",
                "oei_ddr",
            ):
                ret.add_record(
                    "Image",
                    VerifierResult.WARNING,
                    "Zero image length is typically used for V2X dummy or OEI DDR dummy entries.",
                )
            else:
                ret.add_record("Image", VerifierResult.SUCCEEDED)

        def verify_offset() -> None:
            """Verify the image offset within the container.

            Performs validation checks on the image offset:
                - Checks the offset range
                - Handles signed/unsigned offset configurations
                - Logs verification results
            """
            ver_offset = Verifier("Offset in container")
            ver_offset.add_record_bit_range("Range", self._image_offset)
            if not self.chip_config.base.iae_has_signed_offsets:
                ver_offset.add_record(
                    "Signed offset",
                    VerifierResult.SUCCEEDED if self._image_offset >= 0 else VerifierResult.ERROR,
                    f"Offset value: {self._image_offset}",
                )
            ret.add_child(ver_offset)

        def verify_flags() -> None:
            """Verify the flags field and its component parts.

            Creates a sub-verifier to validate image type, core ID, hash algorithm, boot flags,
            and encryption status. The verification results are added as child records to the
            parent verifier.
            """
            ver_flags = Verifier("Flags")
            ver_flags.add_record_bit_range("Range", self.flags)
            ver_flags.add_record_enum(
                "Image type",
                self.flags_image_type,
                self.get_image_types(self.chip_config, self.flags_core_id),
            )
            ver_flags.add_record_enum("Core Id", self.flags_core_id, self.chip_config.base.core_ids)
            hash_val = (self.flags >> self.FLAGS_HASH_OFFSET) & ((1 << self.FLAGS_HASH_SIZE) - 1)
            supported_hashes = self.get_supported_hash_types(self.chip_config)
            hash_algo = next((algo for algo in supported_hashes if algo.tag == hash_val), None)
            if hash_algo is None:
                ver_flags.add_record(
                    "Hash algorithm",
                    VerifierResult.ERROR,
                    f"Hash algorithm {hash_val} is not supported by {self.chip_config.base.family} "
                    f"in container version {self.CONTAINER_VERSION}. Supported hash types: "
                    f"{', '.join(algo.label.lower() for algo in supported_hashes)}",
                )
            else:
                ver_flags.add_record("Hash algorithm", VerifierResult.SUCCEEDED, hash_algo.label)
            ver_flags.add_record("Boot flags", VerifierResult.SUCCEEDED, self.flags_boot_flags)
            ver_flags.add_record("Is encrypted", VerifierResult.SUCCEEDED, self.flags_is_encrypted)
            ver_flags.add_record(
                "Is image descriptor", VerifierResult.SUCCEEDED, self.flags_is_image_descriptor
            )
            ret.add_child(ver_flags)

        def verify_metadata() -> None:
            """Verify the metadata field and its component parts.

            Creates a sub-verifier to validate start partition ID, MU CPU ID, and start CPU ID.
            The verification results are added as child records to the parent verifier.
            """
            ver_metadata = Verifier("Metadata")
            ver_metadata.add_record_bit_range("Range", self.image_meta_data)
            ver_metadata.add_record(
                "Start partition Id", VerifierResult.SUCCEEDED, self.metadata_start_partition_id
            )
            ver_metadata.add_record("MU CPU Id", VerifierResult.SUCCEEDED, self.metadata_mu_cpu_id)
            ver_metadata.add_record(
                "Start CPU Id", VerifierResult.SUCCEEDED, self.metadata_start_cpu_id
            )
            ret.add_child(ver_metadata)

        def verify_hash_format() -> None:
            """Verify the image hash value.

            Validates the image hash by checking its existence, length, and correctness against
            the calculated hash. Handles special cases like empty hashes which may be allowed
            based on chip configuration settings.

            :raises SPSDKError: When hash validation fails due to missing hash, invalid length,
                or hash mismatch.
            """
            if self.image_hash is None:
                ret.add_record("Image hash", VerifierResult.ERROR, "Doesn't exists")
            elif not any(self.image_hash):
                result = VerifierResult.ERROR
                if self.chip_config.base.allow_empty_hash:
                    result = VerifierResult.WARNING
                ret.add_record("Image hash", result, "All zeros")
            elif len(self.image_hash) != self.HASH_LEN:
                ret.add_record(
                    "Image hash",
                    VerifierResult.ERROR,
                    f"Invalid length ({self.image_hash.hex()}B), it MUST be {self.HASH_LEN}",
                )
            elif not self._is_hash_type_known():
                ret.add_record(
                    "Image hash", VerifierResult.ERROR, "Unknown hash algorithm in image flags"
                )
            else:
                image_hash_cmp = extend_block(
                    get_hash(
                        extend_block(self.image, self.image_size),
                        algorithm=EnumHashAlgorithm.from_label(
                            self.get_hash_from_flags(self.flags).label
                        ),
                    ),
                    self.HASH_LEN,
                    padding=0,
                )
                ret.add_record(
                    "Image hash", self.image_hash == image_hash_cmp, self.image_hash.hex()
                )

        def verify_iv() -> None:
            """Verify the image hash value.

            Validates the image hash by checking its existence, length, and correctness against
            the calculated hash. Handles special cases like empty hashes which may be allowed
            based on chip configuration settings.

            :raises SPSDKError: When hash validation fails due to missing hash, invalid length,
                or hash mismatch.
            """
            if self.image_iv is None:
                ret.add_record("Image IV", VerifierResult.ERROR, "Doesn't exists")
            elif not any(self.image_iv) and self.flags_is_encrypted:
                ret.add_record(
                    "Image IV", VerifierResult.ERROR, "All zeros, but the image is encrypted"
                )
            elif any(self.image_iv) and not self.flags_is_encrypted:
                ret.add_record(
                    "Image IV", VerifierResult.WARNING, "Not zeros, but the image is NOT encrypted"
                )
            elif len(self.image_iv) != self.IV_LEN:
                ret.add_record(
                    "Image IV",
                    VerifierResult.ERROR,
                    f"Invalid length ({self.image_iv.hex()}B), it MUST be {self.IV_LEN}",
                )
            else:
                ret.add_record("Image IV", VerifierResult.SUCCEEDED, self.image_iv.hex())

        ret = Verifier(name=repr(self), description="")
        verify_image()
        verify_offset()
        ret.add_record_bit_range("Image Size [B]", self.image_size)
        ret.add_record_bit_range("Load address", self.load_address, 64)
        ret.add_record_bit_range("Entry point", self.entry_point, 64)
        verify_flags()
        verify_metadata()
        verify_hash_format()
        verify_iv()

        return ret

    @classmethod
    def parse(cls, data: bytes, chip_config: AhabChipContainerConfig) -> Self:  # type: ignore # pylint: disable=arguments-differ
        """Parse a binary data chunk into an ImageArrayEntry object.

        Extracts and interprets all fields from the binary representation of an
        image array entry according to the AHAB container format. The offset
        handling is adjusted based on the AHAB image start as required for
        non-XIP containers.

        :param data: Binary data containing the Image Array Entry block to parse.
        :param chip_config: AHAB container chip configuration.
        :raises SPSDKLengthError: If the input data has invalid length.
        :raises SPSDKValueError: If the hash is invalid for the image.
        :return: New ImageArrayEntry object initialized from the binary data.
        """
        # Validate the input length and format
        cls._check_fixed_input_length(data).validate()

        # Unpack the binary data into individual fields
        (
            image_offset,
            image_size,
            load_address,
            entry_point,
            flags,
            image_meta_data,
            image_hash,
            image_iv,
        ) = unpack(cls.format(chip_config.base.iae_has_signed_offsets), data[: cls.fixed_length()])
        # Create the image array entry with the parsed values
        iae = cls(
            chip_config=chip_config,
            image_offset=0,  # Will be set explicitly below
            image=None,  # Only parsing header, not the actual image
            load_address=load_address,
            entry_point=entry_point,
            flags=flags,
            image_meta_data=image_meta_data,
            image_hash=image_hash,
            image_iv=image_iv,
            already_encrypted_image=bool(
                (flags >> cls.FLAGS_IS_ENCRYPTED_OFFSET) & ((1 << cls.FLAGS_IS_ENCRYPTED_SIZE) - 1)
            ),
        )
        # Set fields that need special handling
        iae.image_size = image_size
        iae._image_offset = image_offset

        logger.debug(
            "Parsing Image array Entry:\n"
            f"Image offset: {hex(iae.image_offset)}\n"
            f"Image offset raw: {hex(iae._image_offset)}"
        )

        return iae

    @classmethod
    def load_from_config(cls, chip_config: AhabChipContainerConfig, config: Config) -> Self:
        """Convert configuration options into an AHAB image array entry object.

        Creates a new ImageArrayEntry object based on the provided configuration dictionary.
        The configuration can include various parameters such as image path, offset, load address,
        entry point, image type, core ID, encryption status, etc.

        :param chip_config: Chip-specific container configuration.
        :param config: Configuration dictionary containing ImageArray parameters.
        :return: Fully initialized Container Header Image Array Entry object.
        """
        image_size_alignment = config.get(
            "image_size_alignment", chip_config.base.target_memory.image_size_alignment
        )
        is_encrypted = config.get("is_encrypted", False)
        is_image_descriptor = config.get("is_image_descriptor", False)

        # Determine type of metadata
        # 1. SCFW metadata
        if chip_config.base.metadata_type == AhabMetadataType.SCFW:
            meta_data = cls.create_meta(
                config.get_int("meta_data_start_cpu_id", 0),
                config.get_int("meta_data_mu_cpu_id", 0),
                config.get_int("meta_data_start_partition_id", 0),
            )
        else:
            # 2. SM metadata
            meta_data = cls.create_meta_sm(
                config.get_int("meta_data_start_cpu_id", 0),
                config.get_int("meta_data_msel", 0),
                config.get_int("meta_data_flags", 0),
            )

        image_data = (
            load_binary_data_from_file(config.get_input_file_name("image_path"))
            if "image_path" in config
            else b""
        )
        core_id = chip_config.base.core_ids.from_label(config.get_str("core_id", "Unknown"))
        flags = cls.create_flags(
            image_type=cls.get_image_types(chip_config, core_id).from_label(
                config.get_str("image_type", "executable")
            ),
            core_id=core_id,
            hash_type=cls.get_hash_type(chip_config, config.get_str("hash_type", "sha256")),
            is_encrypted=is_encrypted,
            is_image_descriptor=is_image_descriptor,
            boot_flags=config.get_int("boot_flags", 0),
        )

        # For serial downloader, image offset is always 0
        if (
            chip_config.base.target_memory.memory_type
            == AhabTargetMemory.TARGET_MEMORY_SERIAL_DOWNLOADER
        ):
            user_image_offset = config.get_int("image_offset", 0)
            if user_image_offset != 0:
                logger.warning(
                    f"The 'image_offset' value 0x{user_image_offset:X} is ignored because "
                    "target memory is 'serial_downloader'. The offset is calculated "
                    "automatically to place images without gaps."
                )
            image_offset = 0
        else:
            image_offset = config.get_int("image_offset", 0)

        gap_after_image = config.get_int("gap_after_image", 0)
        gap_after_image_file, gap_after_image_binary = load_gap_fill_binary(
            config=config, gap_after_image=gap_after_image
        )

        return cls(
            chip_config=chip_config,
            image=image_data,
            image_offset=image_offset,
            load_address=config.get_int("load_address", 0),
            entry_point=config.get_int("entry_point", 0),
            flags=flags,
            image_meta_data=meta_data,
            image_iv=None,  # IV data are updated by UpdateFields function
            gap_after_image=gap_after_image,
            gap_after_image_binary=gap_after_image_binary,
            gap_after_image_file=gap_after_image_file,
            image_size_alignment=image_size_alignment,
        )

    def get_config(self, index: int, image_index: int, data_path: str) -> Config:
        """Create a configuration dictionary representing this image array entry.

        Exports the current state of the ImageArrayEntry into a configuration dictionary
        that can be used to recreate the entry. Also writes associated image files to disk.

        :param index: Container index for filename generation.
        :param image_index: Image index within the container for filename generation.
        :param data_path: Directory path where image files should be stored.
        :return: Configuration dictionary with all parameters of this image array entry.
        """
        ret_cfg = Config()
        image_name = None

        # Export plain image if available
        if self.plain_image:
            image_name = clean_up_file_name(
                f"container{index}_image{image_index}_"
                f"{self.flags_image_type_name}_{self.flags_core_id_name}.bin"
            )
            write_file(self.plain_image, os.path.join(data_path, image_name), mode="wb")

        # Export encrypted image if available
        if self.encrypted_image:
            image_name_encrypted = clean_up_file_name(
                f"container{index}_image{image_index}_{self.flags_image_type_name}_encrypted.bin"
            )
            write_file(
                self.encrypted_image, os.path.join(data_path, image_name_encrypted), mode="wb"
            )
            if not image_name:
                image_name = image_name_encrypted

        # Build configuration dictionary with all parameters
        if image_name:
            ret_cfg["image_path"] = image_name
        ret_cfg["image_offset"] = hex(self.image_offset)
        ret_cfg["load_address"] = hex(self.load_address)
        ret_cfg["entry_point"] = hex(self.entry_point)
        ret_cfg["image_type"] = self.flags_image_type_name
        ret_cfg["core_id"] = self.flags_core_id_name
        ret_cfg["is_encrypted"] = bool(self.flags_is_encrypted)
        ret_cfg["is_image_descriptor"] = bool(self.flags_is_image_descriptor)
        ret_cfg["boot_flags"] = self.flags_boot_flags

        if self.chip_config.base.metadata_type == AhabMetadataType.SCFW:
            ret_cfg["meta_data_start_cpu_id"] = self.metadata_start_cpu_id
            ret_cfg["meta_data_mu_cpu_id"] = self.metadata_mu_cpu_id
            ret_cfg["meta_data_start_partition_id"] = self.metadata_start_partition_id
        else:
            ret_cfg["meta_data_start_cpu_id"] = self.metadata_sm_cpu_id
            ret_cfg["meta_data_msel"] = self.metadata_sm_msel
            ret_cfg["meta_data_flags"] = self.metadata_sm_flags
        # Schema enum of 'hash_type' uses lowercase labels (see AHABImage.get_validation_schemas)
        ret_cfg["hash_type"] = self.get_hash_from_flags(self.flags).label.lower()

        if self.gap_after_image:
            ret_cfg["gap_after_image"] = hex(self.gap_after_image)
        if self.gap_after_image_binary:
            gap_file_name = clean_up_file_name(f"container{index}_image{image_index}_gap.bin")
            write_file(
                self.gap_after_image_binary, os.path.join(data_path, gap_file_name), mode="wb"
            )
            ret_cfg["gap_after_image_file"] = gap_file_name

        return ret_cfg

    def get_valid_alignment(self) -> int:
        """Get the valid alignment for AHAB container based on memory target.

        Different image types and memory targets require different alignments.
        For example, ELE images use 4-byte alignment, while other types use
        the greater of 1024 bytes or the target memory's required alignment.

        :return: Required alignment in bytes for this image.
        """
        alignment = self.chip_config.base.target_memory.image_offset_alignment
        return max(alignment, self.chip_config.base.valid_offset_minimal_alignment)

    def _get_image_size_alignment(self) -> int:
        """Determine the appropriate image size alignment based on image type and memory target.

        :return: Image size alignment in bytes
        """
        alignment = 1 if self.chip_config.locked else self.image_size_alignment
        if self.flags_is_encrypted and not self.already_encrypted_image:
            if alignment < 16:
                logger.debug("Adjusting image size alignment to 16 bytes for encryption")
                alignment = 16
            elif alignment % 16 != 0:
                raise SPSDKError(
                    f"Encrypted image must be aligned to 16 bytes, current alignment is {alignment}"
                )

        return alignment

    def _get_valid_size(self, image: bytes | None) -> int:
        """Calculate the valid image size that should be stored in the container.

        Applies appropriate alignment rules based on image type and configured alignment. If a custom
        image_size_alignment is specified, it takes precedence over the default rules.

        :param image: Image data to calculate size for.
        :return: Valid aligned size in bytes (0 if image is None).
        """
        if not image:
            return 0

        return align(len(image), self._get_image_size_alignment())

    def get_valid_offset(self, original_offset: int) -> int:
        """Adjust an offset to comply with AHAB container alignment requirements.

        Ensures that image offsets within the container meet the alignment
        requirements of both the image type and the chip configuration.

        :param original_offset: Original requested offset.
        :return: Adjusted offset that meets alignment requirements.
        """
        return align(original_offset, self.get_valid_alignment())


class ImageArrayEntryV2(ImageArrayEntry):
    """AHAB container image array entry for version 2.

    This class represents an image array entry specifically designed for AHAB container
    version 2, extending the base ImageArrayEntry with enhanced capabilities and
    modified field layouts to support additional hash algorithms and improved security features.

    :cvar FLAGS_HASH_SIZE: Size of hash field in bits (4 bits for V2).
    :cvar FLAGS_IS_ENCRYPTED_OFFSET: Bit offset for encryption flag (relocated to bit 12).
    :cvar FLAGS_HASH_ALGORITHM_TYPE: Hash algorithm enumeration for V2 containers.
    :cvar CONTAINER_VERSION: Container version used to select supported image hash algorithms.
    """

    # The bits for HASH description has been expanded to 4 bits
    FLAGS_HASH_SIZE = 4
    # The encrypted flag has been moved due to hash field expansion
    FLAGS_IS_ENCRYPTED_OFFSET = 12
    # The Container version 2 using more hash algorithms
    FLAGS_HASH_ALGORITHM_TYPE = AHABSignHashAlgorithm
    CONTAINER_VERSION = 2


IAE_TYPE = TypeVar("IAE_TYPE", type[ImageArrayEntry], type[ImageArrayEntryV2])


class ImageArrayEntryTemplates:
    """AHAB Image Array Entry Template Factory.

    This class provides factory methods to create standardized image array entries
    for various types of images in AHAB containers (SPL, U-Boot, ATF, etc.).
    Each template subclass handles specific configuration requirements for different
    image types through predefined settings and database lookups.

    :cvar IMAGE_NAME: Human-readable name of the image type handled by template.
    :cvar KEY: Database key prefix used for retrieving template-specific values.
    :cvar DEFAULT_OFFSET: Default offset value for image placement.
    """

    IMAGE_NAME: str = "None"
    KEY: str = "none"
    DEFAULT_OFFSET: int = 0

    @classmethod
    def _load_value(
        cls,
        database: Features,
        key_name: str,
        config: dict[str, Any] | None = None,
        default: Any | None = None,
    ) -> Any:
        """Load a value from configuration or database.

        Attempts to retrieve a value from the provided configuration dictionary first.
        If not found or if config is None, falls back to retrieving from the database
        using a key formed by combining the template's KEY with the provided key_name.

        :param database: Database containing default values.
        :param key_name: Name of the key to retrieve.
        :param config: Optional configuration dictionary to check first.
        :param default: Default value to return if not found in config or database.
        :return: Retrieved value or the default value.
        """
        if config:
            ret = config.get(key_name)
            if ret is not None:
                return ret
        return database.get_value(DatabaseManager.AHAB, f"{cls.KEY}_{key_name}", default=default)

    @classmethod
    def _load_int(
        cls,
        database: Features,
        key_name: str,
        config: dict[str, Any] | None = None,
        default: int | None = None,
    ) -> int:
        """Load an integer value from configuration or database.

        Uses _load_value to retrieve the raw value and converts it to an integer.

        :param database: Database containing default values.
        :param key_name: Name of the key to retrieve.
        :param config: Optional configuration dictionary to check first.
        :param default: Default value to return if not found.
        :return: Retrieved value as an integer.
        """
        return value_to_int(
            cls._load_value(database=database, key_name=key_name, config=config, default=default)
        )

    @classmethod
    def _load_bool(
        cls,
        database: Features,
        key_name: str,
        config: dict[str, Any] | None = None,
        default: bool | None = None,
    ) -> bool:
        """Load a boolean value from configuration or database.

        Uses _load_value to retrieve the raw value and converts it to a boolean using value_to_bool
        function.

        :param database: Database containing default values.
        :param key_name: Name of the key to retrieve.
        :param config: Optional configuration dictionary to check first.
        :param default: Default value to return if not found.
        :return: Retrieved value as a boolean.
        """
        return value_to_bool(
            cls._load_value(database=database, key_name=key_name, config=config, default=default)
        )

    @classmethod
    def _load_str(
        cls,
        database: Features,
        key_name: str,
        config: dict[str, Any] | None = None,
        default: str | None = None,
    ) -> str:
        """Load a string value from configuration or database.

        Uses _load_value to retrieve the raw value and ensures it's a string.

        :param database: Database containing default values.
        :param key_name: Name of the key to retrieve.
        :param config: Optional configuration dictionary to check first.
        :param default: Default value to return if not found.
        :return: Retrieved value as a string.
        :raises AssertionError: If the retrieved value is not a string.
        """
        ret = cls._load_value(database=database, key_name=key_name, config=config, default=default)
        assert isinstance(ret, str)
        return ret

    @classmethod
    def _load_str_int(
        cls,
        database: Features,
        key_name: str,
        config: dict[str, Any] | None = None,
        default: str | int | None = None,
    ) -> str | int:
        """Load a value that can be either string or integer.

        Uses _load_value to retrieve the raw value and ensures it's either a string or integer.

        :param database: Database containing default values.
        :param key_name: Name of the key to retrieve.
        :param config: Optional configuration dictionary to check first.
        :param default: Default value to return if not found.
        :return: Retrieved value as either a string or integer.
        :raises AssertionError: If the retrieved value is neither a string nor an integer.
        """
        ret = cls._load_value(database=database, key_name=key_name, config=config, default=default)
        assert isinstance(ret, (str, int))
        return ret

    @classmethod
    def _create_image_array_entry(
        cls,
        iae_cls: IAE_TYPE,
        binary: bytes,
        chip_config: AhabChipContainerConfig,
        config: Config,
    ) -> ImageArrayEntry | ImageArrayEntryV2:
        """Create an image array entry from binary data and configuration.

        Builds an ImageArrayEntry (or V2) instance using values from the configuration
        and database, combined with the provided binary image data. The method extracts
        various parameters like load address, entry point, core ID, and image type from
        the database and configuration, then constructs the appropriate image array entry.

        :param iae_cls: ImageArrayEntry class type to instantiate
        :param binary: Binary image data to be included in the entry
        :param chip_config: AHAB chip container configuration object
        :param config: Configuration dictionary with override values
        :raises SPSDKError: When required configuration values are missing or invalid
        :return: Fully initialized image array entry instance
        """
        family = chip_config.base.family
        # get DB for family
        database = get_db(family)
        image_offset = cls._load_int(
            database, "image_offset", config=config, default=cls.DEFAULT_OFFSET
        )
        load_address = cls._load_int(database, "load_address", config=config)
        entry_point = cls._load_int(database, "entry_point", config=config, default=load_address)
        core_id = chip_config.base.core_ids.from_attr(
            cls._load_str(database, "core_id", config=config)
        )
        image_type = iae_cls.get_image_types(chip_config, core_id).from_attr(
            cls._load_str(database, "image_type", config=config, default="executable")
        )
        is_encrypted = cls._load_bool(database, "is_encrypted", config=config, default=False)
        boot_flags = cls._load_int(database, "boot_flags", config=config, default=0)

        hash_type = iae_cls.get_hash_type(
            chip_config, cls._load_str(database, "hash_type", config=config, default="SHA384")
        )
        # Load metadata
        meta_data_start_cpu_id = cls._load_int(
            database, "meta_data_start_cpu_id", config=config, default=0
        )
        if chip_config.base.metadata_type == AhabMetadataType.SCFW:
            # SCFW metadata
            meta_data_mu_cpu_id = cls._load_int(
                database, "meta_data_mu_cpu_id", config=config, default=0
            )
            meta_data_start_partition_id = cls._load_int(
                database, "meta_data_start_partition_id", config=config, default=0
            )

            meta_data = iae_cls.create_meta(
                start_cpu_id=meta_data_start_cpu_id,
                mu_cpu_id=meta_data_mu_cpu_id,
                start_partition_id=meta_data_start_partition_id,
            )
        else:
            # SM metadata
            meta_data_msel = cls._load_int(database, "meta_data_msel", config=config, default=0)
            meta_data_flags = cls._load_int(database, "meta_data_flags", config=config, default=0)
            meta_data = iae_cls.create_meta_sm(
                start_cpu_id=meta_data_start_cpu_id,
                msel=meta_data_msel,
                flags=meta_data_flags,
            )
        flags = iae_cls.create_flags(
            image_type=image_type,
            core_id=core_id,
            hash_type=hash_type,
            is_encrypted=is_encrypted,
            boot_flags=boot_flags,
        )
        gap_after_image = cls._load_int(database, "gap_after_image", config=config, default=0)
        gap_after_image_file, gap_after_image_binary = load_gap_fill_binary(
            config=config, gap_after_image=gap_after_image
        )
        try:
            image_size_alignment = cls._load_int(database, "image_size_alignment", config=config)
        except SPSDKError:
            image_size_alignment = 1  # Default fallback if not specified in database

        return iae_cls(
            chip_config=chip_config,
            image=binary,
            image_offset=image_offset,
            load_address=load_address,
            entry_point=entry_point,
            flags=flags,
            image_meta_data=meta_data,
            image_name=cls.IMAGE_NAME,
            gap_after_image=gap_after_image,
            gap_after_image_binary=gap_after_image_binary,
            gap_after_image_file=gap_after_image_file,
            image_size_alignment=image_size_alignment,
        )

    @classmethod
    def get_default_setting_description(cls, family: FamilyRevision) -> str:
        """Generate a human-readable description of default settings for this template.

        Retrieves default values from the database for the specified family and
        formats them into a text description. This is useful for documentation
        and user guidance about what settings are applied by default.

        :param family: Chip family revision to get settings for.
        :return: Formatted string containing default settings description.
        """

        def get_image_types() -> type[SpsdkSoftEnum]:
            """Determine the appropriate image type enumeration for the core ID.

            Looks up the image type group based on the core ID in the database
            mapping, then retrieves the corresponding enumeration.

            :return: Appropriate image type enumeration class.
            """
            image_type_group = "application"
            db_image_types_mapping = database.get_dict(DatabaseManager.AHAB, "image_types_mapping")
            db_image_types = load_images_types(database)
            for k, v in db_image_types_mapping.items():
                if core_id in v:
                    image_type_group = k
            return db_image_types[image_type_group]

        # Load default settings from database
        database = get_db(family)
        core_ids = SpsdkSoftEnum.create_from_dict(
            "AHABCoreId", database.get_dict(DatabaseManager.AHAB, "core_ids")
        )
        image_offset = cls._load_int(database, "image_offset", default=cls.DEFAULT_OFFSET)
        load_address = cls._load_int(database, "load_address")
        entry_point = cls._load_int(database, "entry_point", default=load_address)
        core_id = core_ids.from_attr(cls._load_str_int(database, "core_id"))
        image_type = get_image_types().from_attr(
            cls._load_str_int(database, "image_type", default="executable")
        )
        is_encrypted = cls._load_bool(database, "is_encrypted", default=False)
        boot_flags = cls._load_int(database, "boot_flags", default=0)
        meta_data_start_cpu_id = cls._load_int(database, "meta_data_start_cpu_id", default=0)
        meta_data_mu_cpu_id = cls._load_int(database, "meta_data_mu_cpu_id", default=0)
        meta_data_start_partition_id = cls._load_int(
            database, "meta_data_start_partition_id", default=0
        )
        hash_type = AHABSignHashAlgorithm.from_attr(
            cls._load_str(database, "hash_type", default="SHA384")
        )

        # Format description, including only non-default values
        ret = "Image array default settings. Can be overridden by definitions that are hidden in the template:\n"
        if image_offset != cls.DEFAULT_OFFSET:
            ret += f"image_offset:                  0x{image_offset:08X}\n"
        ret += f"load_address:                  0x{load_address:016X}\n"
        if entry_point != load_address:
            ret += f"entry_point:                   0x{entry_point:016X}\n"
        if image_type != 0:
            ret += f"image_type:                    {image_type.label}\n"
        if core_id != 0:
            ret += f"core_id:                       {core_id.label}\n"
        if is_encrypted:
            ret += f"is_encrypted:                  {is_encrypted}\n"
        if boot_flags != 0:
            ret += f"boot_flags:                    0x{boot_flags:08X}\n"
        if meta_data_start_cpu_id:
            ret += f"meta_data_start_cpu_id:        {meta_data_start_cpu_id}\n"
        if meta_data_mu_cpu_id:
            ret += f"meta_data_mu_cpu_id:           {meta_data_mu_cpu_id}\n"
        if meta_data_start_partition_id:
            ret += f"meta_data_start_partition_id:  {meta_data_start_partition_id}\n"
        ret += f"hash_type:                     {hash_type.label}"

        return ret

    @classmethod
    def create_image_array_entry(
        cls,
        iae_cls: IAE_TYPE,
        chip_config: AhabChipContainerConfig,
        config: Config,
    ) -> list[ImageArrayEntry | ImageArrayEntryV2]:
        """Create an image array entry using this template.

        This is the base implementation that loads binary data from the
        specified file path (using the template's KEY) and creates a
        single image array entry with appropriate configuration.
        Subclasses may override this method to provide specialized behavior
        for different image types.

        :param iae_cls: ImageArrayEntry class type to instantiate.
        :param chip_config: AHAB container chip configuration.
        :param config: Configuration dictionary with settings.
        :return: List containing a single image array entry.
        """
        return [
            cls._create_image_array_entry(
                iae_cls,
                binary=load_binary_data_from_file(config.get_input_file_name(cls.KEY)),
                chip_config=chip_config,
                config=config,
            )
        ]

    @classmethod
    def create_image_array_entries(
        cls,
        iae_cls: IAE_TYPE,
        chip_config: AhabChipContainerConfig,
        config: list[Config],
    ) -> list[ImageArrayEntry | ImageArrayEntryV2]:
        """Create multiple image array entries from a list of configurations.

        This method processes a list of configuration dictionaries and creates
        image array entries for each one. It handles both direct image_path
        entries and template-based entries (identified by template KEY).
        For each configuration item, it either:
        1. Loads directly using load_from_config if "image_path" is specified
        2. Finds a matching template class and uses create_image_array_entry
        The V2X container of double authentication is placed after the OEI DDR image,
        because it is loaded into DDR.

        :param iae_cls: ImageArrayEntry class type to instantiate.
        :param chip_config: AHAB container chip configuration.
        :param config: List of configuration dictionaries.
        :return: List of image array entries created from all configurations.
        """
        config_loaders = ImageArrayEntryTemplates.__subclasses__()
        image_array: list = []
        deferred_v2x: list = []

        for index, image in enumerate(config):
            hit = False
            # Direct image_path entry
            if "image_path" in image:
                image_array.append(iae_cls.load_from_config(chip_config, image))
                continue

            # Template-based entry
            for iae_template_class in config_loaders:
                if image.get(iae_template_class.KEY):
                    entries = iae_template_class.create_image_array_entry(
                        iae_cls,
                        chip_config,
                        image,
                    )
                    if iae_template_class is IaeDoubleAuthentication and any(
                        img.get(IaeOEIDDR.KEY) for img in config[index + 1 :]
                    ):
                        # The V2X container is loaded into DDR, so it must follow the OEI DDR
                        deferred_v2x = entries[1:]
                        entries = entries[:1]
                    # Header positions of template entries are relative to the template start
                    for entry in entries:
                        if entry.iae_header_position is not None:
                            entry.iae_header_position += len(image_array)
                    image_array.extend(entries)
                    if iae_template_class is IaeOEIDDR:
                        image_array.extend(deferred_v2x)
                        deferred_v2x = []
                    hit = True
                    break

            if not hit:
                logger.error(f"Can't handle {image} configuration record")

        return image_array


class IaeDoubleAuthentication(ImageArrayEntryTemplates):
    """Template for NXP images requiring double authentication by NXP and OEM.

    This template handles special processing for NXP firmware images that need to be
    authenticated both by NXP and the OEM. It extracts ELE firmware and optionally
    V2X firmware from a combined NXP container, enabling OEMs to sign NXP-provided
    firmware components with their own keys while preserving original NXP signatures.

    :cvar IMAGE_NAME: Human-readable name for this template type.
    :cvar KEY: Configuration key identifier for double authentication.
    :cvar CONTAINER_HEADER_SIZE: Size of the container header preceding the image array.
    :cvar CONTAINER_SIZE_V1: Container slot size of version 1 NXP container.
    :cvar CONTAINER_SIZE_V2: Container slot size of version 2 NXP container.
    """

    IMAGE_NAME: str = "Double Authentication for NXP images"
    KEY: str = "double_authentication"
    CONTAINER_HEADER_SIZE = 0x10
    CONTAINER_SIZE_V1 = 0x400
    CONTAINER_SIZE_V2 = 0x4000

    @classmethod
    def create_image_array_entry(
        cls,
        iae_cls: type[ImageArrayEntry],
        chip_config: AhabChipContainerConfig,
        config: Config,
    ) -> list[ImageArrayEntry | ImageArrayEntryV2]:
        """Create image array entries for double-authenticated NXP firmware.

        This specialized implementation:
        1. Loads a combined NXP firmware image
        2. Extracts the ELE firmware container
        3. Optionally extracts the V2X firmware container if present
        4. Creates image array entries for each extracted container
        This enables OEMs to sign NXP-provided firmware components with their own keys while
        preserving the original NXP signatures.

        :param iae_cls: ImageArrayEntry class type to instantiate.
        :param chip_config: AHAB container chip configuration.
        :param config: Configuration dictionary containing input file and settings.
        :raises SPSDKError: If the NXP container is invalid or version mismatch.
        :return: List of image array entries for extracted firmware components.
        """
        ret = []
        # Load the NXP firmware image
        logger.info("Adding Double Authentication NXP firmware image")
        nxp_image = load_binary_data_from_file(config.get_input_file_name(cls.KEY))

        # Process ELE firmware container
        header = HeaderContainerData.parse(nxp_image)
        if header.tag != AHABTags.CONTAINER_HEADER:
            raise SPSDKError("Invalid NXP Container")
        if (header.version == 0 and iae_cls != ImageArrayEntry) or (
            header.version == 2 and iae_cls != ImageArrayEntryV2
        ):
            raise SPSDKError("Invalid NXP container version")

        # Extract ELE firmware, the container slot size depends on ELE container version
        # (i.MX95 may use both V1 and V2 containers)
        if header.version == 2:
            container_size = cls.CONTAINER_SIZE_V2
            v2x_tag = AHABTags.CONTAINER_HEADER_V1_WITH_V2
        else:
            container_size = cls.CONTAINER_SIZE_V1
            v2x_tag = AHABTags.CONTAINER_HEADER
        # Image offsets are relative to the container start, keep the original layout
        ele_iae = iae_cls.parse(nxp_image[cls.CONTAINER_HEADER_SIZE :], chip_config)
        ele_container = (
            nxp_image[:container_size]
            + bytes(ele_iae._image_offset - container_size)
            + nxp_image[ele_iae._image_offset : ele_iae._image_offset + ele_iae.image_size]
        )
        ret.append(
            cls._create_image_array_entry(
                iae_cls=iae_cls,
                binary=ele_container,
                chip_config=chip_config,
                config=cls._get_container_config(chip_config, config, "ele", "ele_as_image"),
            )
        )

        # Process V2X firmware container if present
        # With V2 ELE container the V2X container is V1 container with V2 offsets
        header = HeaderContainerData.parse(nxp_image[container_size:])
        if header.tag == v2x_tag:
            v2xfhp_offset = container_size + cls.CONTAINER_HEADER_SIZE
            v2xfhp_iae = iae_cls.parse(nxp_image[v2xfhp_offset:], chip_config)
            v2xfhs_iae = iae_cls.parse(
                nxp_image[v2xfhp_offset + iae_cls.fixed_length() :], chip_config
            )
            v2xfh_container = nxp_image[
                container_size : container_size
                + max(
                    v2xfhp_iae._image_offset + v2xfhp_iae.image_size,
                    v2xfhs_iae._image_offset + v2xfhs_iae.image_size,
                )
            ]
            ret.append(
                cls._create_image_array_entry(
                    iae_cls=iae_cls,
                    binary=v2xfh_container,
                    chip_config=chip_config,
                    config=cls._get_container_config(chip_config, config, "v2x", "v2x_as_image"),
                )
            )
        return ret

    @classmethod
    def get_default_setting_description(cls, family: FamilyRevision) -> str:
        """Generate a human-readable description of default double authentication settings.

        :param family: Chip family revision to get settings for.
        :return: Formatted string containing default settings description.
        """
        database = get_db(family)
        ele_load_address = cls._load_int(database, "ele_load_address", default=0)
        v2x_load_address = cls._load_int(database, "v2x_load_address", default=0)
        return (
            "Image array default settings. Can be overridden by definitions that are hidden in "
            "the template:\n"
            f"ele_load_address:              0x{ele_load_address:016X}\n"
            f"v2x_load_address:              0x{v2x_load_address:016X}"
        )

    @classmethod
    def _get_container_config(
        cls, chip_config: AhabChipContainerConfig, config: Config, name: str, image_type: str
    ) -> Config:
        """Get image entry configuration for an NXP container embedded as an OEM image.

        With DOUBLE_AUTH_EN fused, ELE verifies that the embedded ELE/V2X container is located
        at the load address of its image entry, so each container needs its own valid address.

        :param chip_config: AHAB container chip configuration.
        :param config: Double authentication image configuration.
        :param name: Embedded container name, "ele" or "v2x".
        :param image_type: Image type of the embedded container.
        :raises SPSDKError: If the load address is not defined or common load address is used.
        :return: Image entry configuration of the embedded container.
        """
        for key in ("load_address", "entry_point"):
            if key in config:
                raise SPSDKError(
                    f"The '{key}' is not supported for double authentication, use "
                    "'ele_load_address' and 'v2x_load_address' instead."
                )
        load_address = cls._load_int(
            get_db(chip_config.base.family), f"{name}_load_address", config=config, default=0
        )
        if not load_address:
            raise SPSDKError(
                f"The {name.upper()} container load address for double authentication is not "
                f"defined, set '{name}_load_address' in the configuration."
            )
        ret = Config(config)
        ret["core_id"] = name if name == "ele" else "v2x-1"
        ret["image_type"] = image_type
        ret["load_address"] = load_address
        ret["entry_point"] = load_address
        return ret


class IaeSPLDDR(ImageArrayEntryTemplates):
    """AHAB Image Array Entry template for U-Boot SPL with DDR tuning images.

    This template creates specialized boot images that combine U-Boot SPL (Secondary
    Program Loader) with LPDDR tuning parameters required for proper memory
    initialization on the target device. It handles loading, aligning, and combining
    multiple DDR tuning binaries according to device-specific requirements.

    :cvar IMAGE_NAME: Human-readable name for this image type.
    :cvar KEY: Configuration key identifier for SPL with DDR images.
    """

    IMAGE_NAME: str = "U-Boot SPL with DDR tunning images"
    KEY: str = "spl_ddr"

    @classmethod
    def create_image_array_entry(
        cls,
        iae_cls: type[ImageArrayEntry],
        chip_config: AhabChipContainerConfig,
        config: Config,
    ) -> list[ImageArrayEntry | ImageArrayEntryV2]:
        """Create image array entry for SPL with DDR tuning parameters.

        This specialized implementation:
        1. Loads four LPDDR tuning binary files (imem_1d, dmem_1d, imem_2d, dmem_2d)
        2. Aligns each binary according to device requirements
        3. Combines them with the SPL binary
        4. Checks if the resulting image fits in the device OCRAM

        :param iae_cls: ImageArrayEntry class type to instantiate.
        :param chip_config: AHAB container chip configuration.
        :param config: Configuration dictionary with file paths.
        :return: List containing a single image array entry for the combined SPL+DDR image.
        :raises SPSDKError: If required files can't be loaded.
        """
        family = chip_config.base.family
        # get DB for family
        database = get_db(family)
        ddr_binary = b""

        # load lpddr binary files
        logger.info("Adding DDR memory areas into SPL image")
        lpddr_imem_1d = load_binary_data_from_file(config.get_input_file_name("lpddr_imem_1d"))
        lpddr_dmem_1d = load_binary_data_from_file(config.get_input_file_name("lpddr_dmem_1d"))
        lpddr_imem_2d = load_binary_data_from_file(config.get_input_file_name("lpddr_imem_2d"))
        lpddr_dmem_2d = load_binary_data_from_file(config.get_input_file_name("lpddr_dmem_2d"))

        ddr_binaries = [lpddr_imem_1d, lpddr_dmem_1d, lpddr_imem_2d, lpddr_dmem_2d]
        alignments = database.get_list(DatabaseManager.AHAB, "ddr_alignments")

        # align the binaries according to device requirements
        for idx, alignment in enumerate(alignments):
            if alignment:
                ddr_binaries[idx] = align_block(ddr_binaries[idx], alignment)

        # merge the ddr binaries
        ddr_binary = b"".join(ddr_binaries)

        # load and align the main SPL binary
        ddr_fw = load_binary_data_from_file(config.get_input_file_name("spl_ddr"))
        ddr_fw_alignment = database.get_value(DatabaseManager.AHAB, "ddr_fw_alignment")

        # merge to final binary
        binary_image = align_block(ddr_fw, ddr_fw_alignment) + ddr_binary

        # Check if binary fits into device OCRAM (non-secure)
        ocram_size = database.device.info.memory_map.get_memory("ocram_ns").size
        if len(binary_image) > ocram_size:
            logger.warning(
                f"The SPL DDR binary is too large for the OCRAM {hex(len(binary_image))} > {hex(ocram_size)}"
            )

        return [
            cls._create_image_array_entry(
                iae_cls=iae_cls, binary=binary_image, chip_config=chip_config, config=config
            )
        ]


class IaeUPower(ImageArrayEntryTemplates):
    """Template for μPower firmware in AHAB containers.

    The μPower (micropower) subsystem is a low-power microcontroller used for
    system power management on certain NXP SoCs. This template handles the
    inclusion of μPower firmware in AHAB containers.

    :cvar IMAGE_NAME: Default image name for μPower firmware.
    :cvar KEY: Configuration key identifier for μPower entries.
    """

    IMAGE_NAME: str = "uPower"
    KEY: str = "upower"


class IaeSPL(ImageArrayEntryTemplates):
    """Template for standalone U-Boot SPL.

    This template handles the inclusion of the U-Boot Secondary Program Loader
    without additional DDR initialization data (unlike IaeSPLDDR). This is used
    when DDR parameters are either not needed or provided through other means.

    :cvar IMAGE_NAME: Human-readable name for the U-Boot SPL image type.
    :cvar KEY: Configuration key identifier for SPL template selection.
    """

    IMAGE_NAME: str = "U-Boot SPL"
    KEY: str = "spl"


class IaeOEIDDR(ImageArrayEntryTemplates):
    """Template for OEI DDR initialization firmware.

    OEI (Optionally Executable Image) DDR handles memory initialization at an early boot stage.
    This template processes the OEI firmware and associated DDR parameters, with optional
    support for QuickBoot functionality.

    :cvar IMAGE_NAME: Display name for OEI DDR image type.
    :cvar KEY: Configuration key identifier for OEI DDR entries.
    :cvar QB_DATA_SIZE: Size of QuickBoot data section in bytes.
    """

    IMAGE_NAME: str = "OEI DDR"
    KEY: str = "oei_ddr"
    QB_DATA_SIZE = 64 * 1024

    @classmethod
    def create_image_array_entry(
        cls,
        iae_cls: type[ImageArrayEntry],
        chip_config: AhabChipContainerConfig,
        config: Config,
    ) -> list[ImageArrayEntry | ImageArrayEntryV2]:
        """Create image array entries for OEI DDR initialization.

        This specialized implementation:
        1. Loads LPDDR IMEM and DMEM binary files
        2. Optionally loads QuickBoot versions if specified
        3. Creates firmware headers with size information
        4. Combines all components into a single binary
        5. Adds a separate QuickBoot data entry if needed

        :param iae_cls: ImageArrayEntry class type to instantiate.
        :param chip_config: AHAB container chip configuration.
        :param config: Configuration dictionary with file paths.
        :return: List of image array entries (main OEI DDR and optional QB data).
        :raises SPSDKError: If required files can't be loaded.
        """

        def create_fw_header(imem: bytes, dmem: bytes) -> bytes:
            """Create firmware header with size information.

            The method creates an 8-byte header by concatenating the sizes of IMEM and DMEM
            data in little-endian format.

            :param imem: IMEM binary data.
            :param dmem: DMEM binary data.
            :return: 8-byte header containing IMEM and DMEM sizes in little-endian format.
            """
            return len(imem).to_bytes(4, "little") + len(dmem).to_bytes(4, "little")

        # load lpddr binary files
        lpddr_imem = load_binary_data_from_file(config.get_input_file_name("lpddr_imem"))
        lpddr_dmem = load_binary_data_from_file(config.get_input_file_name("lpddr_dmem"))

        # Check for QuickBoot configuration
        quick_boot = config.get("lpddr_imem_qb") and config.get("lpddr_dmem_qb")
        if quick_boot:
            lpddr_imem_qb = load_binary_data_from_file(config.get_input_file_name("lpddr_imem_qb"))
            lpddr_dmem_qb = load_binary_data_from_file(config.get_input_file_name("lpddr_dmem_qb"))

        # Prepare the main binary with headers and DDR configuration
        binary_image = align_block(
            load_binary_data_from_file(config.get_input_file_name("oei_ddr")), 4
        )
        # add ddr fw header and data
        binary_image += create_fw_header(lpddr_imem, lpddr_dmem)
        binary_image += lpddr_imem
        binary_image += lpddr_dmem

        # Add QuickBoot data if configured
        if quick_boot:
            # add ddr fw header for quick boot
            binary_image += create_fw_header(lpddr_imem_qb, lpddr_dmem_qb)
            binary_image += lpddr_imem_qb
            binary_image += lpddr_dmem_qb

        ret = [
            cls._create_image_array_entry(
                iae_cls=iae_cls, binary=binary_image, chip_config=chip_config, config=config
            )
        ]

        # Add separate QuickBoot data entry if needed
        if quick_boot:
            db = get_db(chip_config.base.family)
            qb_data_binary: bytes | None = None
            qb_data_gap_binary = b""
            qb_data_gap_file: str | None = None
            qb_data_mandatory = db.get_bool(
                DatabaseManager.AHAB, f"{cls.KEY}_qb_data_mandatory", False
            )
            qb_data_dummy = db.get_bool(DatabaseManager.AHAB, f"{cls.KEY}_qb_data_dummy", False)
            qb_data = config.get("qb_data")

            if qb_data_dummy:
                qb_data_binary = b""
                if qb_data:
                    qb_data_gap_file = config.get_input_file_name("qb_data")
                    qb_data_gap_binary = load_binary_data_from_file(qb_data_gap_file)
                    if len(qb_data_gap_binary) > cls.QB_DATA_SIZE:
                        raise SPSDKValueError(
                            f"The QuickBoot data size ({len(qb_data_gap_binary)} B) exceeds "
                            f"the reserved area ({cls.QB_DATA_SIZE} B)."
                        )
            elif qb_data_mandatory and qb_data is None:
                logger.debug(
                    "Quick boot data are mandatory, but not provided, using 64k blank data"
                )
                # In case QB data are not provided add 64k blank data
                qb_data_binary = bytes(cls.QB_DATA_SIZE)
            elif qb_data:
                qb_data_file = config.get_input_file_name("qb_data")
                qb_data_binary = load_binary_data_from_file(qb_data_file)

            # Create separate QB data entry
            if qb_data_binary is not None:
                meta_data = iae_cls.create_meta()
                image_type = chip_config.base.image_types["application"].from_attr("oei_ddr")

                flags = iae_cls.create_flags(
                    image_type=image_type, core_id=0, hash_type=AHABSignHashAlgorithm.SHA384
                )
                gap_after_image = 0

                qb_iae = iae_cls(
                    chip_config=chip_config,
                    image=qb_data_binary,
                    image_offset=0,
                    load_address=0,
                    entry_point=0,
                    flags=flags,
                    image_meta_data=meta_data,
                    image_name=cls.IMAGE_NAME,
                    gap_after_image=cls.QB_DATA_SIZE if qb_data_dummy else gap_after_image,
                    gap_after_image_binary=qb_data_gap_binary,
                    gap_after_image_file=qb_data_gap_file,
                    image_size_alignment=cls.QB_DATA_SIZE,
                )
                if qb_data_dummy:
                    # For the dummy case the desired layout (matching imx-mkimage) is:
                    #   Container header IAE table (sorted by iae_header_position):
                    #     [0] QB data dummy  – size=0, hash present, load/entry=0
                    #     [1] OEI DDR image  – real binary, hash present
                    #   Binary data region (list / offset-walk order):
                    #     OEI DDR data       – at base offset
                    #     QB data dummy      – zero-size, followed by a 64 KiB reserved gap
                    #                           optionally prefilled by QuickBoot data
                    #
                    # The list stays [OEI, dummy] so offset assignment gives:
                    #   OEI → base offset; dummy → base + OEI_size + gap
                    # iae_header_position overrides the header-table emit order so that
                    # the dummy appears first and OEI second in the signed IAE table.
                    ret[0].iae_header_position = 1  # OEI: second in header
                    qb_iae.iae_header_position = 0  # dummy: first in header
                    ret.append(qb_iae)  # list order: [OEI, dummy] → correct data offsets
                else:
                    ret.append(qb_iae)

        return ret


class IaeOEITCM(ImageArrayEntryTemplates):
    """Template for OEI TCM firmware in AHAB containers.

    OEI (Optionally Executable Image) TCM handles the Tightly Coupled Memory
    configuration at boot time. This template manages the inclusion of
    OEI TCM firmware components within AHAB container structures for secure
    boot operations.

    :cvar IMAGE_NAME: Human-readable name for OEI TCM image type.
    :cvar KEY: Configuration key identifier for OEI TCM entries.
    """

    IMAGE_NAME: str = "OEI TCM"
    KEY: str = "oei_tcm"


class IaeSystemManager(ImageArrayEntryTemplates):
    """AHAB Image Array Entry template for System Manager firmware.

    This class provides a template for including System Manager firmware components
    in AHAB (Advanced High Assurance Boot) containers. The System Manager is a
    firmware component responsible for managing system-level operations on certain
    NXP SoCs.

    :cvar IMAGE_NAME: Human-readable name for the System Manager image type.
    :cvar KEY: Configuration key identifier for System Manager entries.
    """

    IMAGE_NAME: str = "System manager"
    KEY: str = "system_manager"


class IaeCortexM33_2App(ImageArrayEntryTemplates):
    """SPSDK Image Array Entry template for Cortex-M33 core 2 applications.

    This template manages configuration and parameters for applications designed to run on the
    second Cortex-M33 core in multi-core SoC environments. It handles core-specific settings
    including load addresses, core identification, and execution parameters.

    :cvar IMAGE_NAME: Human-readable description of the image type.
    :cvar KEY: Configuration key identifier for this template.
    """

    IMAGE_NAME: str = "Additional Cortex M33 application running on core 2"
    KEY: str = "cortex_m33_2_app"


class IaeCortexM7App(ImageArrayEntryTemplates):
    """SPSDK Image Array Entry template for Cortex-M7 applications.

    This template manages the configuration and parameters for applications designed
    to run on the Cortex-M7 core, including load address, core ID, and other
    core-specific settings within the AHAB image array structure.

    :cvar IMAGE_NAME: Human-readable name for the Cortex-M7 application template.
    :cvar KEY: Configuration key identifier for this template type.
    """

    IMAGE_NAME: str = "Additional Cortex M7 application"
    KEY: str = "cortex_m7_app"


class IaeCortexM7_2App(ImageArrayEntryTemplates):
    """AHAB Image Array Entry template for Cortex-M7 core 2 applications.

    This template manages configuration and parameters for applications designed to run on the
    second Cortex-M7 core in multi-core SoC environments. It handles core-specific settings
    including load addresses, core identification, and execution parameters.

    :cvar IMAGE_NAME: Human-readable description of the image type.
    :cvar KEY: Configuration key identifier for this template.
    """

    IMAGE_NAME: str = "Additional Cortex M7 application running on core 2"
    KEY: str = "cortex_m7_2_app"


class IaeATF(ImageArrayEntryTemplates):
    """SPSDK Image Array Entry template for ARM Trusted Firmware.

    This template manages the configuration and inclusion of ARM Trusted Firmware (ATF)
    components in AHAB containers for secure boot operations on NXP ARMv8-A platforms.
    ATF provides reference implementation of secure software for processor security.

    :cvar IMAGE_NAME: Human-readable name for ATF image type.
    :cvar KEY: Configuration key identifier for ATF entries.
    """

    IMAGE_NAME: str = "ATF - ARM Trusted Firmware"
    KEY: str = "atf"


class IaeKernel(ImageArrayEntryTemplates):
    """AHAB Image Array Entry template for Linux Kernel images.

    This template manages the inclusion and processing of Linux kernel executable
    images (typically Image.bin) in AHAB containers. It handles kernel image
    loading, optional splitting for specific chip revisions with memory constraints,
    and creation of appropriate image array entries for the boot sequence.

    :cvar IMAGE_NAME: Human-readable name for the Linux kernel image type.
    :cvar KEY: Configuration key identifier for kernel image processing.
    """

    IMAGE_NAME: str = "Linux Kernel Image"
    KEY: str = "kernel"

    @classmethod
    def create_image_array_entry(
        cls, iae_cls: IAE_TYPE, chip_config: AhabChipContainerConfig, config: Config
    ) -> list[ImageArrayEntry | ImageArrayEntryV2]:
        """Create image array entries for Linux Kernel Image.

        This specialized implementation checks if the chip revision requires kernel splitting.
        If splitting is not required, delegates to parent implementation. If splitting is
        required, loads the kernel binary and splits it into chunks, creating multiple image
        array entries with sequential load addresses. Each chunk is configured with
        appropriate load and entry point addresses.
        Kernel splitting is necessary on certain chip revisions due to memory layout
        constraints or boot ROM limitations that prevent loading large contiguous kernel
        images.

        :param iae_cls: ImageArrayEntry class type to instantiate.
        :param chip_config: AHAB container chip configuration.
        :param config: Configuration dictionary with file paths.
        :return: List of image array entries (single entry if no splitting, multiple if split).
        :raises SPSDKError: If required files can't be loaded.
        """
        revision = chip_config.base.family.get_real_revision()
        db = get_db(chip_config.base.family)
        revisions_to_split = db.get_list(
            DatabaseManager.AHAB, f"{cls.KEY}_revisions_to_split", default=[]
        )

        if revision not in revisions_to_split:
            return super().create_image_array_entry(iae_cls, chip_config, config)

        chunk_size = db.get_int(DatabaseManager.AHAB, f"{cls.KEY}_chunk_size")
        load_address = db.get_int(DatabaseManager.AHAB, f"{cls.KEY}_load_address")
        logger.debug(f"Kernel needs to be split into chunks of {chunk_size} bytes")
        binary_image = load_binary_data_from_file(config.get_input_file_name(cls.KEY))

        entries = []
        for binary in split_data(binary_image, chunk_size):
            iae = cls._create_image_array_entry(
                iae_cls=iae_cls,
                binary=binary,
                chip_config=chip_config,
                config=config,
            )
            iae.load_address = load_address
            iae.entry_point = load_address
            load_address += chunk_size
            entries.append(iae)
        return entries


class IaeDTB(ImageArrayEntryTemplates):
    """AHAB Image Array Entry template for Device Tree Blob files.

    This template manages the inclusion of Device Tree Blob (DTB) files in AHAB
    containers, providing hardware description information that the Linux kernel
    uses to understand the target device's hardware configuration.

    :cvar IMAGE_NAME: Human-readable name for the DTB image type.
    :cvar KEY: Configuration key identifier for DTB entries.
    """

    IMAGE_NAME: str = "Device Tree Blob"
    KEY: str = "dtb"


class IaeUBoot(ImageArrayEntryTemplates):
    """Template for U-Boot firmware in AHAB containers.

    This class handles the creation of Image Array Entries for U-Boot bootloader
    firmware within AHAB (Advanced High Assurance Boot) containers. It automatically
    appends an SPSDK signature to the U-Boot binary for identification and version
    tracking purposes.

    :cvar IMAGE_NAME: Human-readable name for U-Boot firmware.
    :cvar KEY: Configuration key identifier for U-Boot entries.
    """

    IMAGE_NAME: str = "U-Boot Firmware"
    KEY: str = "uboot"

    @classmethod
    def create_image_array_entry(
        cls,
        iae_cls: type[ImageArrayEntry],
        chip_config: AhabChipContainerConfig,
        config: Config,
    ) -> list[ImageArrayEntry | ImageArrayEntryV2]:
        """Create image array entry for U-Boot firmware.

        This specialized implementation:
        1. Loads the U-Boot binary
        2. Appends an SPSDK signature and padding to the binary
        3. Creates an image array entry with the modified binary
        The SPSDK signature is added for identification purposes and
        includes the SPSDK version used to create the image.

        :param iae_cls: ImageArrayEntry class type to instantiate.
        :param chip_config: AHAB container chip configuration.
        :param config: Configuration dictionary with file paths.
        :return: List containing a single image array entry for U-Boot.
        :raises SPSDKError: If required files can't be loaded.
        """
        binary_image = load_binary_data_from_file(config.get_input_file_name(cls.KEY))
        spsdk_signature = "SPSDK " + version
        return [
            cls._create_image_array_entry(
                iae_cls=iae_cls,
                binary=binary_image + bytes(spsdk_signature, encoding="ascii") + b"\xa0",
                chip_config=chip_config,
                config=config,
            )
        ]


class IaeTEE(ImageArrayEntryTemplates):
    """Template for U-Boot TEE (Trusted Execution Environment) in AHAB containers.

    This class manages the configuration and inclusion of TEE firmware within AHAB
    (Advanced High Assurance Boot) containers. The TEE provides a secure environment
    for executing sensitive code, isolated from the normal operating system and works
    alongside the main U-Boot firmware to provide secure services.

    :cvar IMAGE_NAME: Human-readable name for the TEE image type.
    :cvar KEY: Configuration key identifier for TEE entries.
    """

    IMAGE_NAME: str = "U-Boot TEE - Trusted Execution Environment"
    KEY: str = "tee"


class IaeV2XDummy(ImageArrayEntryTemplates):
    """Template for V2X core dummy image array entry.

    This class manages the creation of dummy V2X (Vehicle-to-Everything) core records
    that are required in certain AHAB boot configurations even when no actual V2X
    firmware is present. The dummy entry ensures proper boot sequence compatibility.

    :cvar IMAGE_NAME: Display name for the V2X dummy record.
    :cvar KEY: Configuration key identifier for V2X dummy entries.
    """

    IMAGE_NAME: str = "V2X core Dummy record"
    KEY: str = "v2x_dummy"

    @classmethod
    def create_image_array_entry(
        cls,
        iae_cls: type[ImageArrayEntry],
        chip_config: AhabChipContainerConfig,
        config: Config,
    ) -> list[ImageArrayEntry | ImageArrayEntryV2]:
        """Create a dummy image array entry for V2X core.

        This specialized implementation:
        1. Checks the configuration setting
        2. Issues a warning that the setting doesn't affect presence in IAE table
        3. Creates an empty (zero-length) image array entry
        The V2X dummy entry is included in the image array table regardless
        of the configuration setting - the presence in configuration merely
        enables it, it doesn't control whether it appears in the table.

        :param iae_cls: ImageArrayEntry class type to instantiate.
        :param chip_config: AHAB container chip configuration.
        :param config: Configuration dictionary.
        :return: List containing a single empty image array entry.
        """
        if not config["v2x_dummy"]:
            logger.warning(
                "The setting of V2X dummy in configuration doesn't affect the presence "
                "in Image Array Entry table, just presence in configuration it enables."
            )
        return [
            cls._create_image_array_entry(
                iae_cls=iae_cls,
                binary=b"",
                chip_config=chip_config,
                config=config,
            )
        ]


class IaeMCU(ImageArrayEntryTemplates):
    """AHAB Image Array Entry template for MCU firmware images.

    This class provides a specialized template for creating MCU firmware entries
    in AHAB (Advanced High Assurance Boot) image arrays, defining the specific
    configuration and metadata required for MCU firmware components.

    :cvar IMAGE_NAME: Human-readable name for MCU firmware images.
    :cvar KEY: Configuration key identifier for MCU entries.
    """

    IMAGE_NAME: str = "MCU Firmware"
    KEY: str = "mcu"


class IaeFcbCopy(ImageArrayEntryTemplates):
    """AHAB Image Array Entry template for FCB copy image.

    This template handles the inclusion of a Flash Configuration Block (FCB) copy
    inside the AHAB container for FlexSPI/XSPI boot targets. The FCB copy image
    (type 0x08) allows ROM to verify FCB integrity during boot, separate from the
    FCB placed at the flash segment offset (0x400) which configures the FlexSPI
    controller.

    Equivalent to imx-mkimage's ``-fcb fcb.bin <load_address>`` option.

    :cvar IMAGE_NAME: Human-readable name for FCB copy image type.
    :cvar KEY: Configuration key identifier for FCB copy entries.
    """

    IMAGE_NAME: str = "FCB Copy Image"
    KEY: str = "fcb_copy"
