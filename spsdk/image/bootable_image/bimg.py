#!/usr/bin/env python
#
# Copyright 2022-2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""SPSDK Bootable Image management utilities.

This module provides functionality for creating, parsing, and manipulating
bootable images across NXP MCU portfolio. It handles bootable image segments
and provides the main BootableImage class for comprehensive image operations.
"""

import logging
import os
from copy import deepcopy
from typing import Any

from typing_extensions import Self

from spsdk.exceptions import SPSDKError, SPSDKKeyError, SPSDKValueError, SPSDKVerificationError
from spsdk.image.ahab.ahab_image import AHABImage
from spsdk.image.bootable_image.segments import (
    BootableImageSegment,
    Segment,
    SegmentKeyBlob,
    SPSDKSegmentNotPresent,
    get_segment_class,
)
from spsdk.image.mem_type import MemoryType
from spsdk.utils.abstract_features import FeatureBaseClass
from spsdk.utils.binary_image import BinaryImage, BinaryPattern
from spsdk.utils.config import Config
from spsdk.utils.database import DatabaseManager, get_common_data_file_path, get_schema_file
from spsdk.utils.family import FamilyRevision, get_db, update_validation_schema_family
from spsdk.utils.misc import align, load_text, value_to_int, write_file
from spsdk.utils.schema_validator import CommentedConfig
from spsdk.utils.verifier import Verifier, VerifierResult

logger = logging.getLogger(__name__)


def _add_alt_name_to_schema(schema: Any, field_name: str, alt_names: str | list[str]) -> bool:
    """Recursively search schema and append alternative filename notes to a field description.

    :param schema: Schema dict or list to search.
    :param field_name: Name of the image field to annotate (e.g., ``spl``, ``uboot``).
    :param alt_names: Board-specific Yocto machine filename(s) to mention as alternatives.
        Can be a single string or a list of strings.
    :return: True if the field was found and annotated, False otherwise.
    """
    if isinstance(schema, dict):
        if "properties" in schema and field_name in schema["properties"]:
            prop = schema["properties"][field_name]
            if isinstance(prop, dict) and "description" in prop:
                names = [alt_names] if isinstance(alt_names, str) else alt_names
                if len(names) == 1:
                    prop[
                        "description"
                    ] += f"\nAlternatively, use the board-specific Yocto machine name: {names[0]}"
                else:
                    names_str = ", ".join(names)
                    prop[
                        "description"
                    ] += f"\nAlternatively, use one of the board-specific Yocto machine names: {names_str}"
            return True
        for value in schema.values():
            if _add_alt_name_to_schema(value, field_name, alt_names):
                return True
    elif isinstance(schema, list):
        for item in schema:
            if _add_alt_name_to_schema(item, field_name, alt_names):
                return True
    return False


class BootableImage(FeatureBaseClass):
    """Bootable Image representation for NXP MCU devices.

    This class manages the creation and manipulation of bootable images that can be
    programmed to various memory types on NXP MCU devices. It handles image segments,
    memory layout, and provides functionality for exporting complete bootable images.

    :cvar FEATURE: Database feature identifier for bootable image support.
    """

    FEATURE = DatabaseManager.BOOTABLE_IMAGE

    def __init__(
        self,
        family: FamilyRevision,
        mem_type: MemoryType,
        init_offset: BootableImageSegment | int = 0,
    ) -> None:
        """Bootable Image constructor.

        Initialize a new bootable image instance for the specified chip family and memory type.

        :param family: Chip family and revision information.
        :param mem_type: Target memory type for the bootable image.
        :param init_offset: Initial offset for the image, either as segment or integer value.
        :raises SPSDKValueError: When the specified memory type is not supported for the given family.
        """
        if mem_type not in self.get_supported_memory_types(family):
            raise SPSDKValueError(f"Unsupported memory type: {mem_type.label}")
        self.family = family
        self.mem_type = mem_type
        bimg_descr: dict[str, Any] = self.get_memory_type_config(family, mem_type)
        self.image_pattern = bimg_descr.get("image_pattern", "zeros")
        self._segments: list[Segment] = self._get_segments(family, mem_type)
        self._init_offset: int = 0
        self.set_init_offset(init_offset)
        self.parsed_binary_size = 0
        # Data found between the segments of the parsed binary as (offset, data) pairs
        self._gaps: list[tuple[int, bytes]] = []

    @property
    def segments(self) -> list[Segment]:
        """Get list of segments that are currently present in the bootable image.

        This method filters the internal segments list to return only those segments
        that have the is_present flag set to True, indicating they contain actual data
        and are part of the bootable image.

        :return: List of segments that are present in the bootable image.
        """
        return [seg for seg in self._segments if seg.is_present]

    @property
    def _encryption_segment(self) -> SegmentKeyBlob | None:
        """Get the configured encryption engine, even if its table is excluded.

        :return: Keyblob segment with an encryption configuration, or None.
        """
        return next(
            (
                segment
                for segment in self._segments
                if isinstance(segment, SegmentKeyBlob) and segment.encryption is not None
            ),
            None,
        )

    def post_export(self, output_path: str) -> list[str]:
        """Perform post export operations on all segments.

        Iterates through all segments in the bootable image and calls their post_export
        method if available, collecting any generated files.

        :param output_path: Directory path where post-export files should be created.
        :return: List of file paths created during post-export operations.
        """
        files = []
        for segment in self.segments:
            if hasattr(segment, "post_export"):
                files.extend(segment.post_export(output_path))

        return files

    def set_init_offset(self, init_offset: BootableImageSegment | int) -> None:
        """Set init offset by name of segment or length.

        The method allows setting the initialization offset either by providing a direct
        integer value or by specifying a bootable image segment. When a segment is provided,
        the method uses its full image offset as the init offset value.

        :param init_offset: Either an integer offset value or a BootableImageSegment object
                           whose offset will be used.
        :raises SPSDKError: When the specified segment does not exist in the image.
        """
        if isinstance(init_offset, BootableImageSegment):
            segment = next((seg for seg in self._segments if seg.NAME == init_offset), None)
            if segment is None:
                raise SPSDKError(f"Segment with name {init_offset.label} does not exist.")
            self.init_offset = segment.full_image_offset
        else:
            self.init_offset = init_offset

    def get_segment(self, segment: str | BootableImageSegment) -> Segment:
        """Get bootable segment by its name or Enum class.

        :param segment: Name of segment as string or BootableImageSegment enum value.
        :raises SPSDKError: When the specified segment is not present in the bootable image.
        :return: The requested segment object.
        """
        name = segment if isinstance(segment, str) else segment.label
        for seg in self.segments:
            if seg.NAME == name:
                return seg
        raise SPSDKError(f"The segment {segment} is not present in this Bootable image: {self!s}")

    @property
    def init_offset(self) -> int:
        """Get initial offset compared to "full" bootable image.

        Only segments after this offset are considered.

        :return: Initial offset value.
        """
        return self._init_offset

    @init_offset.setter
    def init_offset(self, offset: int) -> None:
        """Set the initial offset for the bootable image.

        This method validates and sets the initial offset, finding the closest upper segment
        offset if needed. When offset is 0, the entire image is used. For non-zero offsets,
        it finds the nearest segment boundary at or above the specified offset.

        :param offset: The initial offset value in bytes, must be non-negative.
        :raises SPSDKValueError: If offset is negative or exceeds the last segment start.
        """
        if offset < 0:
            raise SPSDKValueError("Offset cannot be a negative number.")
        # In case the init offset is 0, return the whole image
        if offset == 0:
            self._init_offset = 0
        else:
            # Find the closest upper offset; skip dynamic segments (full_image_offset < 0)
            # whose position is not yet resolved and must not influence the min() result.
            upper_offsets = [
                seg.full_image_offset for seg in self._segments if seg.full_image_offset >= offset
            ]
            if not upper_offsets:
                raise SPSDKValueError(
                    f"The given offset {offset} must be lower or equal to the start of last segment of the image."
                )
            self._init_offset = min(upper_offsets)
        self._update_segments()

    def _update_segments(self) -> None:
        """Update segment indexes based on initialization offset.

        This method iterates through all segments and recalculates their offsets relative to the
        initialization offset. Segments are marked as excluded if their new offset becomes negative
        while their full image offset was non-negative, indicating they fall outside the valid
        range after offset adjustment.
        """
        for segment in self._segments:
            full_offset = segment.full_image_offset
            new_offset = full_offset - self.init_offset
            segment.excluded = new_offset < 0 <= full_offset

    def get_segment_offset(self, segment: Segment) -> int:
        """Get segment offset within the bootable image.

        Calculates the absolute offset of a segment within the bootable image. For segments
        with static offsets, returns the predefined value. For segments with dynamic offsets,
        computes the position based on previous segments and alignment requirements.

        :param segment: Segment object to get its offset from.
        :raises SPSDKError: If segment is excluded from image or offset cannot be computed.
        :return: Absolute offset of the segment within the bootable image.
        """

        def _get_segment_offset(segments: list[Segment], segment: Segment) -> int:
            """Get the offset of a segment within the bootable image.

            Calculates either the static offset if already defined, or dynamically computes
            the offset based on the previous segment's position and alignment requirements.

            :param segments: List of all segments in the bootable image.
            :param segment: Target segment to get the offset for.
            :raises SPSDKError: When dynamic offset calculation fails due to missing previous
                segment or segment not found in the list.
            :return: Absolute offset of the segment in bytes.
            """
            if segment.full_image_offset >= 0:
                return segment.full_image_offset

            # It should be dynamically computed
            prev_seg: Segment | None = None
            for seg in segments:
                if seg == segment:
                    if prev_seg is None:
                        raise SPSDKError(
                            "Cannot get dynamically offset of segment because"
                            " there is no any previous segment with static offset."
                        )
                    assert isinstance(prev_seg, Segment)  # oh dear mypy...
                    return align(
                        _get_segment_offset(segments, prev_seg) + len(prev_seg),
                        segment.OFFSET_ALIGNMENT,
                    )
                prev_seg = seg
            raise SPSDKError("Cannot get dynamically offset of segment.")

        if segment.excluded:
            raise SPSDKError(
                f"The segment '{segment.NAME}' is not present in this Bootable image: {self!s}."
            )
        return _get_segment_offset(self._segments, segment) - self._init_offset

    def __len__(self) -> int:
        """Calculate the total length of the output binary.

        The length is determined by finding the offset of the last segment plus
        the length of that segment, representing the total size of the binary
        when all segments are included.

        :return: Total length of the output binary in bytes.
        """
        segments = self.segments
        if not segments:
            raise SPSDKError("Cannot calculate length of empty bootable image.")

        keyblob = self._encryption_segment
        size = 0
        for segment in segments:
            segment_offset = self.get_segment_offset(segment)
            segment_size = len(segment)
            if keyblob is not None and not segment.BOOT_HEADER:
                segment_size = keyblob.encrypted_size(
                    segment_size, segment_offset + self.init_offset
                )
            size = max(size, segment_offset + segment_size)
        return size

    def header_len(self, full: bool = True) -> int:
        """Get the length of the bootable image header.

        Calculates the total size of the bootable image header area by finding the first
        non-boot header segment and returning its offset position relative to the init_offset.
        The header area includes all boot header segments (e.g., FCB, IVT, boot data) that
        appear before the application code/data segments. The returned size represents the
        boundary between header segments and application segments.

        :param full: Get complete size of header, otherwise just used in bootable image header size.
        :raises SPSDKError: When unable to determine the size of bootable image header.
        :return: Length of the bootable image header in bytes, relative to init_offset.
        """
        ret = 0
        for segment in self._segments:
            if not segment.BOOT_HEADER:
                ret = self.get_segment_offset(segment)

        if not full:
            # Decrement the initial offset
            ret -= self.init_offset
        if ret < 0:
            raise SPSDKError(
                "Cannot compute bootable image header size (initial offset is bigger than header)"
            )
        return ret

    @property
    def bootable_header_only(self) -> bool:
        """Check if the image contains only bootable image header.

        The method verifies whether the bootable image consists solely of the header
        without any application data by examining if all segments are either non-boot
        header segments with zero length or boot header segments.

        :return: True if image contains only bootable header, False otherwise.
        """
        return all(x.BOOT_HEADER or len(x) == 0 for x in self.segments)

    def _filter_dek_map_for_segment(
        self,
        dek_map: dict[str | int | None, dict[int | None, str]] | None,
        seg_ix: int,
        segment: Segment,
    ) -> dict[int | None, str] | None:
        """Filter DEK map to include only keys relevant to the current segment.

        Extracts DEKs that apply to the specified segment, including:
        - Global DEK (None key)
        - Segment-specific DEK by index
        - Segment-specific DEK by name

        :param dek_map: Full DEK mapping from all segments
        :param seg_ix: Current segment index
        :param segment: Current segment object
        :return: Filtered DEK map for the segment, or None if no DEKs apply
        """
        if not dek_map:
            return None

        segment_dek_map: dict[int | None, str] = {}

        # Include global DEK (None key)
        if None in dek_map and None in dek_map[None]:
            segment_dek_map[None] = dek_map[None][None]

        # Include segment-specific DEK by index
        if seg_ix in dek_map:
            segment_dek_map.update(dek_map[seg_ix])

        # Include segment-specific DEK by name
        if "_" + segment.NAME.label in dek_map:
            segment_dek_map.update(dek_map["_" + segment.NAME.label])

        # If no DEKs found for this segment, return None
        return segment_dek_map if segment_dek_map else None

    def _parse(
        self,
        binary: bytes,
        dek_map: dict[str | int | None, dict[int | None, str]] | None = None,
    ) -> None:
        """Parse binary data into bootable image segments.

        Iterates through all non-excluded segments and attempts to parse the binary data
        at their respective offsets. Handles both fixed and variable offset segments,
        with proper alignment and error handling for missing or invalid segments.

        :param binary: Binary data to parse into segments.
        :param dek_map: Optional dictionary mapping segment identifier to container DEK map.
                        {None: {None: dek}} for simple format (applies to all)
                        {seg_id: {None: dek}} for segment-specific
                        {seg_id: {cnt_id: dek}} for container-specific
        :raises SPSDKError: When input binary is insufficient for required boot header segments
                        or when segment parsing fails.
        """
        segment_ranges: list[tuple[int, int]] = []
        try:
            prev_offset = prev_size = 0
            for seg_ix, segment in enumerate([seg for seg in self._segments if not seg.excluded]):
                offset = self.get_segment_offset(segment)
                # cover the case with variable offset
                if segment.full_image_offset < 0:
                    start_offset = align(prev_offset + prev_size, segment.OFFSET_ALIGNMENT)
                    if start_offset >= len(binary):
                        continue
                    offset = start_offset + segment.find_segment_offset(binary[start_offset:])
                if len(binary) <= offset and segment.BOOT_HEADER:
                    raise SPSDKError("Insufficient length of input binary.")
                logger.debug(f"Trying to parse segment {segment.NAME} at offset 0x{offset:08X}.")

                # Filter DEK map for current segment
                segment_dek_map = self._filter_dek_map_for_segment(dek_map, seg_ix, segment)

                try:
                    segment.parse_binary(binary[offset:], dek_map=segment_dek_map)
                    # set the actual offset, when segments are not contiguous
                    if segment.full_image_offset < 0 and start_offset != offset:
                        segment.full_image_offset = offset
                except SPSDKSegmentNotPresent:
                    segment.clear()
                    continue
                prev_offset = offset
                prev_size = len(segment)
                segment_ranges.append((offset, prev_size))
        except SPSDKError as e:
            logger.debug(f"Parsing of the segment '{segment.NAME}' failed: {e}")
            raise
        self.parsed_binary_size = len(binary)
        self._restore_gaps(binary, segment_ranges)

    def _restore_gaps(self, binary: bytes, segment_ranges: list[tuple[int, int]]) -> None:
        """Store the content of the gaps between the parsed segments.

        The segments describe only their own data, so the content stored between two segments
        would be replaced by the image pattern on the next export. That data may still be required
        by ROM, for example the FCB area of i.MX 94 FlexSPI NOR images extends behind the FCB
        segment and it is authenticated against a copy stored in the AHAB container. The gaps
        that contain anything else than the image pattern are stored and placed back on export.
        The data behind the last segment is not known, so it is left untouched.

        :param binary: Binary data the bootable image has been parsed from.
        :param segment_ranges: List of (offset, size) pairs of the parsed segments.
        """
        self._gaps = []
        pattern = BinaryPattern(self.image_pattern)
        covered_end = 0
        for offset, size in sorted(segment_ranges):
            if offset > covered_end:
                gap = binary[covered_end:offset]
                if gap != pattern.get_block(len(gap)):
                    logger.debug(
                        f"Keeping {len(gap)} bytes of data stored between segments at offset "
                        f"0x{covered_end:08X}."
                    )
                    self._gaps.append((covered_end, gap))
            covered_end = max(covered_end, offset + size)

    def _add_gaps(self, bin_image: BinaryImage) -> None:
        """Add the data stored between the parsed segments into the binary image.

        The gap is dropped when it collides with the current layout of the segments, because
        a segment has been changed after parsing and its data takes precedence.

        :param bin_image: Binary image of the bootable image with the segments already added.
        """
        for offset, data in self._gaps:
            end = offset + len(data)
            if (bin_image.size and end > bin_image.size) or any(
                sub.offset < end and offset < sub.offset + len(sub) for sub in bin_image.sub_images
            ):
                logger.warning(
                    f"The data stored between segments at offset 0x{offset:08X} "
                    f"({len(data)} bytes) overlaps an updated segment and it has been dropped."
                )
                continue
            bin_image.add_image(
                BinaryImage(
                    name="Data between segments",
                    size=len(data),
                    offset=offset,
                    binary=data,
                    description="Data stored between segments of the parsed image",
                )
            )

    @classmethod
    def _try_parse_exact_match(
        cls,
        binary: bytes,
        family: FamilyRevision,
        memory_type: MemoryType,
        no_errors: bool,
        dek_map: dict[str | int | None, dict[int | None, str]] | None,
        parse_errors: list[str] | None,
    ) -> Self | None:
        """Try to parse binary data as an exact match for the given memory type.

        :param binary: Binary data of the bootable image to parse.
        :param family: Target chip family and revision for parsing.
        :param memory_type: Memory type to attempt parsing with.
        :param no_errors: When True, validates parsed images and rejects any with errors.
        :param dek_map: Optional dictionary mapping segment identifier to container DEK map.
        :param parse_errors: Optional output list that collects the reasons why the
                             memory type has been rejected.
        :return: Parsed bootable image instance, or None when parsing failed or was empty.
        """
        logger.debug(
            f"Parsing the image for memory type '{memory_type.description}' finding the exact match"
        )
        try:
            bimg = cls(family, memory_type)
            bimg._parse(binary, dek_map=dek_map)
            if len(bimg.segments) == 0:
                return None
            if no_errors:
                bimg.verify().validate()
            return bimg
        except SPSDKError as e:
            logger.debug(str(e))
            if parse_errors is not None:
                parse_errors.append(f"Memory type '{memory_type.description}': {e!s}")
            return None

    @classmethod
    def _try_parse_incomplete_image(
        cls,
        binary: bytes,
        family: FamilyRevision,
        memory_type: MemoryType,
        init_offset: int,
        no_errors: bool,
        dek_map: dict[str | int | None, dict[int | None, str]] | None,
        parse_errors: list[str] | None,
    ) -> Self | None:
        """Try to parse binary data with a moved initial segment offset.

        :param binary: Binary data of the bootable image to parse.
        :param family: Target chip family and revision for parsing.
        :param memory_type: Memory type to attempt parsing with.
        :param init_offset: Initial segment offset to use for parsing.
        :param no_errors: When True, validates parsed images and rejects any with errors.
        :param dek_map: Optional dictionary mapping segment identifier to container DEK map.
        :param parse_errors: Optional output list that collects the reasons why the
                             memory type/offset combination has been rejected.
        :return: Parsed bootable image instance, or None when parsing failed or was empty.
        """
        logger.debug(
            f"Parsing the image for memory type '{memory_type.description}' "
            f"with init offset 0x{init_offset:08X}"
        )
        try:
            bimg = cls(family, memory_type, init_offset)
            bimg._parse(binary, dek_map=dek_map)
            if len(bimg.segments) == 0:
                return None
            if no_errors:
                bimg.verify().validate()
            return bimg
        except SPSDKError as e:
            logger.debug(str(e))
            if parse_errors is not None:
                parse_errors.append(
                    f"Memory type '{memory_type.description}' "
                    f"(init offset 0x{init_offset:08X}): {e!s}"
                )
            return None

    @classmethod
    def _get_identified_offsets(
        cls, binary: bytes, family: FamilyRevision, mem_type: MemoryType
    ) -> list[int]:
        """Get offsets of segments that have been unambiguously identified in the binary.

        Some segments (e.g. FCB) are recognized by a unique identifier like a magic tag.
        When such a segment is successfully parsed at the position defined by the memory
        type layout, it is a strong proof that the binary really uses that layout, because
        the identifier cannot match by chance.

        :param binary: Binary data of the bootable image to inspect.
        :param family: Target chip family and revision for parsing.
        :param mem_type: Memory type whose segment layout is used for the inspection.
        :return: List of offsets where the uniquely identified segments have been found.
        """
        ret: list[int] = []
        for segment in cls._get_segments(family, mem_type):
            if not segment.UNIQUE_IDENTIFIER:
                continue
            offset = segment.full_image_offset
            if offset < 0 or offset >= len(binary):
                continue
            try:
                segment.parse_binary(binary[offset:])
            except SPSDKError:
                continue
            logger.debug(
                f"The segment {segment.NAME} has been identified at offset 0x{offset:08X}."
            )
            ret.append(offset)
        return ret

    @classmethod
    def _parse_incomplete_images(
        cls,
        binary: bytes,
        family: FamilyRevision,
        mem_types: list[MemoryType],
        no_errors: bool,
        dek_map: dict[str | int | None, dict[int | None, str]] | None,
        parse_errors: list[str] | None,
    ) -> list[Self]:
        """Try to parse binary data with moving initial offset across all memory types.

        :param binary: Binary data of the bootable image to parse.
        :param family: Target chip family and revision for parsing.
        :param mem_types: Memory types to attempt parsing with.
        :param no_errors: When True, validates parsed images and rejects any with errors.
        :param dek_map: Optional dictionary mapping segment identifier to container DEK map.
        :param parse_errors: Optional output list that collects the reasons why the
                             individual attempts have been rejected.
        :return: List of successfully parsed bootable image instances.
        """
        logger.debug("The exact match has not been found")
        bimg_instances: list[Self] = []
        for memory_type in mem_types:
            segments = cls._get_segments(family, memory_type)
            init_offsets = [seg.full_image_offset for seg in segments if seg.INIT_SEGMENT]
            identified_offsets = cls._get_identified_offsets(binary, family, memory_type)
            for init_offset in init_offsets:
                if any(init_offset > identified for identified in identified_offsets):
                    # Moving the initial offset behind an unambiguously identified segment would
                    # silently hide that segment inside another one. The binary does start with
                    # the full bootable image header, so such an interpretation is always wrong.
                    logger.debug(
                        f"Skipping the init offset 0x{init_offset:08X} of memory type "
                        f"'{memory_type.description}' because it would hide an already "
                        "identified segment."
                    )
                    continue
                bimg = cls._try_parse_incomplete_image(
                    binary, family, memory_type, init_offset, no_errors, dek_map, parse_errors
                )
                if bimg is not None:
                    bimg_instances.append(bimg)
        return bimg_instances

    @classmethod
    def _parse_all(
        cls,
        binary: bytes,
        family: FamilyRevision | None = None,
        mem_type: MemoryType | None = None,
        no_errors: bool = True,
        dek_map: dict[str | int | None, dict[int | None, str]] | None = None,
        parse_errors: list[str] | None = None,
    ) -> list[Self]:
        """Parse binary data into bootable image objects.

        Attempts to parse the provided binary data into bootable image instances by trying
        different memory types and initial offsets. First tries exact matches, then attempts
        parsing with various initial segment offsets if no exact match is found.

        :param binary: Binary data of the bootable image to parse.
        :param family: Target chip family and revision for parsing.
        :param mem_type: Specific memory type to use, if None tries all supported types.
        :param no_errors: When True, validates parsed images and rejects any with errors.
        :param dek_map: Optional dictionary mapping segment identifier to container DEK map.
                        {None: {None: dek}} for simple format (applies to all)
                        {seg_id: {None: dek}} for segment-specific
                        {seg_id: {cnt_id: dek}} for container-specific
        :param parse_errors: Optional output list that collects the reasons why the
                             individual memory types have been rejected. It allows the
                             caller to report the root cause instead of a generic message.
        :raises SPSDKValueError: When family parameter is not specified.
        :return: List of successfully parsed bootable image instances.
        """
        if not family:
            raise SPSDKValueError("Family attribute must be specified.")
        mem_types = [mem_type] if mem_type else cls.get_supported_memory_types(family)
        mem_types_str = ",".join(
            [(mem_type.description or mem_type.label) for mem_type in mem_types]
        )
        logger.debug(f"Parsing of bootable image for memory type(s): {mem_types_str}")
        bimg_instances: list[Self] = []
        # first try to find the exact match as it is a full bootable image
        for memory_type in mem_types:
            bimg = cls._try_parse_exact_match(
                binary, family, memory_type, no_errors, dek_map, parse_errors
            )
            if bimg is not None:
                bimg_instances.append(bimg)

        # try to parse bootable image with moving initial offset
        do_parse_incomplete_images = not bimg_instances
        if bimg_instances:
            succeeded_validation = any(not bimg.verify().has_errors for bimg in bimg_instances)
            do_parse_incomplete_images = not succeeded_validation and not no_errors

        if do_parse_incomplete_images:
            bimg_instances.extend(
                cls._parse_incomplete_images(
                    binary, family, mem_types, no_errors, dek_map, parse_errors
                )
            )

        return bimg_instances

    @classmethod
    def parse(
        cls,
        binary: bytes,
        family: FamilyRevision | None = None,
        mem_type: MemoryType | None = None,
        dek_map: dict[str | int | None, dict[int | None, str]] | None = None,
    ) -> Self:
        """Parse binary data into a bootable image object.

        The method attempts to parse the provided binary data using all possible memory types.
        If multiple memory types are detected, a warning is logged and the most relevant one is
        used, see :meth:`_relevance`.

        :param binary: Binary data of the bootable image to parse.
        :param family: Target chip family revision, auto-detected if not specified.
        :param mem_type: Specific memory type to use, auto-detected if not specified.
        :param dek_map: Optional dictionary mapping segment identifier to container DEK map.
                        {None: {None: dek}} for simple format (applies to all)
                        {seg_id: {None: dek}} for segment-specific
                        {seg_id: {cnt_id: dek}} for container-specific
        :raises SPSDKError: When binary parsing fails for all memory types.
        :return: Parsed bootable image object.
        """
        parse_errors: list[str] = []
        bimg_instances = cls._parse_all(
            binary=binary,
            family=family,
            mem_type=mem_type,
            dek_map=dek_map,
            parse_errors=parse_errors,
        )

        if not bimg_instances:
            msg = "The image parsing failed. The image is not matching any of memory types."
            if parse_errors:
                # Report the collected root causes, otherwise the user has no clue why the
                # image has been rejected (e.g. a failed signature verification).
                msg += "\nThe following issues have been detected:\n" + "\n".join(
                    f" - {error}" for error in parse_errors
                )
            else:
                msg += " To get more accurate info try to run verify command or enable debug log."
            raise SPSDKError(msg)
        if len(bimg_instances) > 1:
            mem_types_str = ", ".join(f'"{img.mem_type.description}"' for img in bimg_instances)
            # The sort is stable, so the order of the database applies to equally relevant ones
            bimg_instances.sort(key=lambda img: img._relevance(len(binary)), reverse=True)
            logger.warning(
                f"Multiple possible memory types detected: {mem_types_str}. "
                f'The "{bimg_instances[0].mem_type.description}" memory type will be used. '
                "Specify the memory type explicitly if this is not intended."
            )
        return bimg_instances[0]

    def _relevance(self, binary_size: int) -> tuple[int, int]:
        """Get the relevance of the parsed bootable image to choose between memory types.

        A parsed segment with a unique identifier (e.g. FCB tag) proves the memory type layout,
        so such images are preferred. Then the image describing the larger part of the input
        binary is preferred, as the other layouts drop or misinterpret part of the input data.

        :param binary_size: Size of the parsed input binary.
        :return: Tuple of the identified segments count and the size of covered input data.
        """
        identified = sum(1 for seg in self.segments if seg.UNIQUE_IDENTIFIER and not seg.not_parsed)
        return identified, min(len(self), binary_size)

    def __repr__(self) -> str:
        """Get text short representation of the BootableImage.

        :return: String representation containing family and memory type information.
        """
        return f"BootableImage, family:{self.family}, mem_type:{self.mem_type.description}"

    def __str__(self) -> str:
        """Get string representation of the BootableImage.

        Provides detailed information about the bootable image including family,
        memory type, and all configured segments in a human-readable format.

        :return: Formatted string containing bootable image information.
        """
        nfo = "BootableImage\n"
        nfo += f"  Family:      {self.family}\n"
        nfo += f"  Memory Type: {self.mem_type.description}\n"
        if self.segments:
            nfo += "  Segments:\n"
        for segment in self.segments:
            nfo += f"      {segment}\n"
        return nfo

    def _get_validation_schemas(self) -> list[dict[str, Any]]:
        """Get validation schema for the object.

        The method retrieves validation schemas based on the object's family and memory type
        by delegating to the static get_validation_schemas method.

        :return: List of validation schema dictionaries.
        """
        return self.get_validation_schemas(self.family, self.mem_type)

    @classmethod
    def get_validation_schemas(
        cls, family: FamilyRevision, mem_type: MemoryType | None = None
    ) -> list[dict[str, Any]]:
        """Get validation schemas for bootable image configuration.

        Retrieves and configures validation schemas specific to the given chip family
        and memory type, including family-specific settings and supported segments.

        :param family: Target chip family and revision.
        :param mem_type: Memory type to be used for bootable image.
        :raises SPSDKValueError: When memory type parameter is not defined.
        :return: List of validation schema dictionaries for configuration.
        """
        if mem_type is None:
            raise SPSDKValueError("The memory type parameter must be defined.")
        bimg = BootableImage(family=family, mem_type=mem_type)
        sch_cfg = get_schema_file(DatabaseManager.BOOTABLE_IMAGE)
        sch_family = get_schema_file("general")["family"]
        try:
            sch_family["note"] = get_db(family).get_str(
                DatabaseManager.BOOTABLE_IMAGE, ["mem_types", mem_type.label, "note"]
            )
        except SPSDKError:
            pass
        sch_family["main_title"] = (
            f"Bootable Image Configuration for {family} / {mem_type.description}."
        )
        update_validation_schema_family(
            sch_family["properties"], bimg.get_supported_families(), family
        )
        sch_cfg["memory_type"]["properties"]["memory_type"]["template_value"] = mem_type.label
        schemas = [
            sch_family,
            sch_cfg["memory_type"],
            sch_cfg["output_definition"],
            sch_cfg["init_offset"],
            sch_cfg["image_pattern"],
        ]
        schemas.append(sch_cfg["post_export"])
        for segment in bimg._segments:
            try:
                sch_name = sch_cfg[segment.NAME.label]
            except KeyError:
                logger.error(f"Cannot find schema for segment {segment.NAME}")
                continue
            schemas.append(sch_name)
        return schemas

    def get_config(self, data_path: str = "./", parse_nxp: bool = False, **_kwargs: Any) -> Config:
        """Create configuration of the AHAB Image.

        :param data_path: Path to store the data files of configuration.
        :param parse_nxp: When True, fully parse NXP-signed containers inside any AHAB segment
            instead of extracting them to a binary file.  Defaults to False.
        :param _kwargs: Additional keyword arguments (ignored, accepted for API compatibility).
        :return: Configuration dictionary.
        """
        config = Config()
        config["family"] = self.family.name
        config["revision"] = self.family.revision
        config["memory_type"] = self.mem_type.label
        config["init_offset"] = self.init_offset
        encrypted_segments: dict[str, bytes] = {}
        if self._encryption_segment is not None:
            encrypted_segments = {
                image.name: image.export() for image in self.image_info().sub_images
            }
            config["image_pattern"] = self.image_pattern
        for segment in self._segments:
            if not segment.BOOT_HEADER and segment.NAME.label in encrypted_segments:
                config[segment.cfg_key()] = segment.create_binary_config(
                    data_path, encrypted_segments[segment.NAME.label]
                )
            else:
                config[segment.cfg_key()] = segment.create_config(data_path, parse_nxp=parse_nxp)

        return config

    @staticmethod
    def _init_offset_from_cfg(config: Config) -> int | BootableImageSegment:
        """Convert configuration value to correct format of init offset.

        Processes the init_offset configuration value and converts it to either an integer
        offset or a BootableImageSegment object based on the input type.

        :param config: Input bootable image configuration containing init_offset value.
        :return: Integer offset value or BootableImageSegment object based on configuration.
        """
        init_offset = config.get("init_offset", 0)
        try:
            init_offset = value_to_int(init_offset)
            # In case that this will be a number in string, just convert it
        except SPSDKError:
            # The string is name of segment probably
            pass
        return (
            BootableImageSegment.from_label(init_offset)
            if isinstance(init_offset, str)
            else init_offset
        )

    @classmethod
    def get_validation_schemas_from_cfg(cls, config: Config) -> list[dict[str, Any]]:
        """Get validation schemas based on configuration.

        This method validates the basic configuration, extracts family, memory type,
        and initialization offset parameters, then creates a bootable image instance
        to retrieve the appropriate validation schemas.

        :param config: Configuration object containing bootable image settings
        :return: List of validation schema dictionaries for the specified configuration
        :raises SPSDKError: Invalid configuration or unsupported family/memory type combination
        """
        config.check(cls.get_validation_schemas_basic())
        family = FamilyRevision.load_from_config(config)
        mem_type = MemoryType.from_label(config["memory_type"])
        init_offset = cls._init_offset_from_cfg(config)

        bimg = cls(family=family, mem_type=mem_type, init_offset=init_offset)
        return bimg.get_validation_schemas(family, mem_type)

    @classmethod
    def load_from_config(cls, config: Config) -> Self:
        """Load bootable image from configuration.

        Creates a new bootable image instance by parsing the provided configuration data,
        including family revision, memory type, and initialization offset. Loads all
        available segments from the configuration.

        :param config: Configuration data containing bootable image settings.
        :raises SPSDKSegmentNotPresent: When a segment is not present in configuration.
        :return: New bootable image instance configured according to the provided settings.
        """
        family = FamilyRevision.load_from_config(config)
        mem_type = MemoryType.from_label(config.get_str("memory_type"))
        init_offset = cls._init_offset_from_cfg(config)

        bimg = cls(family=family, mem_type=mem_type, init_offset=init_offset)

        if "image_pattern" in config:
            bimg.image_pattern = config.get_str("image_pattern")

        for segment in bimg._segments:
            try:
                segment.load_config(config)
            except SPSDKSegmentNotPresent:
                segment.clear()
                continue

        return bimg

    def image_info(self) -> BinaryImage:
        """Create Binary image representation of the bootable image.

        This method generates a BinaryImage object that contains information about all segments
        in the bootable image, including their offsets, sizes, and descriptions. It handles
        segment alignment and provides detailed information about the memory type and whether
        the image contains only headers or includes application data.

        :return: BinaryImage object containing structured information about the bootable image.
        """
        description = f"Memory type: {self.mem_type}"
        if self.bootable_header_only:
            description += ". This is bootable image header only, no application is included"
        keyblob = self._encryption_segment
        bin_image = BinaryImage(
            name=f"Bootable Image for {self.family}",
            size=0 if keyblob is not None else len(self),
            pattern=BinaryPattern(self.image_pattern),
            description=description,
        )
        prev_offset = prev_size = 0
        if self.init_offset:
            logger.info(f"The image is not complete. Starting from offset {self.init_offset}")
        if keyblob is not None:
            for segment in self._segments:
                if not segment.BOOT_HEADER or not segment.export():
                    continue
                address = keyblob.image_base_address + segment.full_image_offset
                if any(
                    start < address + len(segment) and address < end
                    for start, end in keyblob.encryption_ranges
                ):
                    raise SPSDKValueError(
                        f"Encryption region overlaps boot header {segment.NAME.label}."
                    )
        for segment in self.segments:
            seg_offset = segment.full_image_offset
            if segment.full_image_offset < 0:
                seg_offset = align(prev_offset + prev_size, segment.OFFSET_ALIGNMENT)
            img_info = segment.image_info()
            img_info.offset = self.get_segment_offset(segment)
            if keyblob is not None and not segment.BOOT_HEADER:
                full_offset = img_info.offset + self.init_offset
                img_info = deepcopy(img_info)
                img_info.binary = keyblob.export_segment(img_info.export(), full_offset)
                img_info.sub_images = []
                img_info.size = len(img_info.binary)
            bin_image.add_image(img_info)
            prev_size = len(segment)
            prev_offset = seg_offset
        self._add_gaps(bin_image)
        if keyblob is not None:
            bin_image.size = max(image.offset + len(image) for image in bin_image.sub_images)
            bin_image.validate()
        return bin_image

    def export(self) -> bytes:
        """Export bootable image to binary format.

        This method generates the complete binary representation of the bootable image
        by calling the export method on the image info object.

        :return: Complete binary data of the bootable image.
        """
        return self.image_info().export()

    @staticmethod
    def pre_parse_verify(data: bytes, family: FamilyRevision, mem_type: MemoryType) -> Verifier:
        """Pre-parse binary to see main issues before parsing.

        Performs verification of bootable image segments to identify potential parsing issues.
        The method attempts to parse the entire image first, and if that fails, tries parsing
        from different initial segment offsets to find a valid starting point.

        :param data: Bootable image binary data to be verified.
        :param family: Target chip family and revision information.
        :param mem_type: Memory type where the image will be stored.
        :raises SPSDKVerificationError: When verification of segments fails.
        :return: Verifier object containing pre-parse verification results.
        """

        def check_segments(bimg_obj: BootableImage, name: str) -> Verifier:
            """Check and verify all segments in a bootable image.

            Validates each non-excluded segment in the bootable image by checking offsets,
            alignment, and performing pre-parse verification on segment data.

            :param bimg_obj: The bootable image object containing segments to verify.
            :param name: Name identifier for the verification process.
            :return: Verifier object containing validation results for all segments.
            """
            ret = Verifier(f"Pre-parsed Bootable Image at offset {hex(bimg_obj.init_offset)}")
            all_ret.add_child(ret, name)

            prev_offset = prev_size = 0
            for segment in [seg for seg in bimg_obj._segments if not seg.excluded]:
                offset = bimg_obj.get_segment_offset(segment)
                # cover the case with variable offset
                if segment.full_image_offset < 0:
                    start_offset = align(prev_offset + prev_size, segment.OFFSET_ALIGNMENT)
                    if start_offset >= len(data):
                        continue
                    offset = start_offset + segment.find_segment_offset(data[start_offset:])
                if len(data) <= offset and segment.BOOT_HEADER:
                    ret.add_record(
                        "Length", VerifierResult.ERROR, "Insufficient length of input binary."
                    )
                    return ret
                try:
                    ret.add_child(segment.pre_parse_verify(data[offset:]))
                    ret.validate()
                except SPSDKVerificationError:
                    return ret
                prev_offset = offset
                prev_size = len(segment)
            return ret

        all_ret = Verifier("Pre-parsed Bootable Images")
        bimg = BootableImage(family, mem_type, 0)
        # check full image
        full_ver = check_segments(bimg, "Whole Image pre-parse verification")
        if not full_ver.has_errors:
            return full_ver

        init_segments = [
            seg for seg in bimg._segments if seg.INIT_SEGMENT and seg.full_image_offset != 0
        ]
        for init_segment in init_segments:
            bimg = BootableImage(family, mem_type, init_segment.full_image_offset)
            seg_ver = check_segments(bimg, f"Starting from {init_segment.NAME.label} segment")
            if not seg_ver.has_errors:
                return seg_ver
        # in this case, everything fails, return information about all fails
        return all_ret

    def verify(self) -> Verifier:
        """Get verifier object for bootable image validation.

        Creates a comprehensive verifier that validates the bootable image structure,
        including header information, segments, and binary layout. The verifier checks
        each segment's availability and offset, validates the overall image structure,
        and provides detailed verification results.

        :raises SPSDKError: When binary structure validation fails.
        :return: Verifier object containing validation results for the bootable image.
        """
        ret = Verifier(f"Bootable Image of {self.family} for {self.mem_type} memory type")
        ret.add_record_range("Header length", self.header_len())
        ret.add_record_range("Initial offset", self.init_offset)

        for seg in self._segments:
            seg_ver = Verifier(f"Segment {seg.NAME}")
            if seg.excluded:
                seg_ver.add_record(
                    "Availability", VerifierResult.WARNING, "The segment is excluded"
                )
            else:
                seg_ver.add_record_range("Offset in image", hex(self.get_segment_offset(seg)))
                seg_ver.add_child(seg.verify())

            ret.add_child(seg_ver)

        image_info = self.image_info()
        try:
            image_info.validate()
            val = "Valid"
            if logger.getEffectiveLevel() <= logging.INFO:
                val = image_info.draw()
            ret.add_record("Binary structure", VerifierResult.SUCCEEDED, val, raw=True)
        except SPSDKError:
            ret.add_record("Binary structure", VerifierResult.ERROR, image_info.draw(), raw=True)

        if not ret.has_errors and self.bootable_header_only and self.parsed_binary_size:
            # Verify that input image size doesn't exceed header area when only header segments are present
            header_size = self.header_len(full=False)
            if self.parsed_binary_size > header_size:
                ret.add_record(
                    name="Bootable Image",
                    result=VerifierResult.ERROR,
                    value=(
                        f"Input image size ({self.parsed_binary_size} bytes) "
                        f"exceeds header area size ({header_size} bytes) "
                        "when there is just Bootable area segments"
                    ),
                )

        return ret

    @classmethod
    def get_config_template(
        cls, family: FamilyRevision, mem_type: MemoryType = MemoryType.FLEXSPI_NOR
    ) -> str:
        """Get configuration template for the family.

        The method generates a configuration template based on the validation schemas
        for the specified chip family and memory type.

        :param family: Chip family and revision information.
        :param mem_type: Memory type to use for template generation.
        :return: Configuration template as a string.
        """
        schemas = cls.get_validation_schemas(family, mem_type)
        return cls._get_config_template(family, schemas)

    @classmethod
    def get_supported_memory_types(cls, family: FamilyRevision | None = None) -> list[MemoryType]:
        """Get supported memory types for bootable images.

        The method retrieves memory types either for a specific family from the database
        or all supported memory types across families if no family is specified.

        :param family: Optional family revision to get memory types for specific family.
        :return: List of supported memory types.
        """
        if family:
            database = get_db(family)
            return [
                MemoryType.from_label(memory)
                for memory in database.get_dict(DatabaseManager.BOOTABLE_IMAGE, "mem_types")
            ]

        return [
            MemoryType.from_label(memory)
            for memory in DatabaseManager().quick_info.features_data.get_mem_types(
                DatabaseManager.BOOTABLE_IMAGE
            )
        ]

    @staticmethod
    def get_memory_type_config(family: FamilyRevision, mem_type: MemoryType) -> dict[str, Any]:
        """Get memory type configuration for specific chip family and memory type.

        The method retrieves configuration dictionary from the database for the specified
        memory type, ensuring it's supported by the given chip family.

        :param family: Chip family revision to get configuration for.
        :param mem_type: Chip memory type to handle bootable area.
        :raises SPSDKKeyError: If memory type does not exist in database.
        :return: Dictionary with memory type configuration.
        """
        if mem_type not in BootableImage.get_supported_memory_types(family):
            raise SPSDKKeyError(f"Memory type not supported: {mem_type.description}")
        database = get_db(family)
        mem_types = database.get_dict(DatabaseManager.BOOTABLE_IMAGE, "mem_types")
        return mem_types[mem_type.label]

    @staticmethod
    def _get_segments(family: FamilyRevision, mem_type: MemoryType) -> list[Segment]:
        """Return list of used segments for specific memory type.

        The method retrieves bootable image configuration for the given family and memory type,
        then creates and returns a list of segment objects based on the configuration.

        :param family: Chip family revision identifier.
        :param mem_type: Chip memory type to handle bootable area.
        :return: List of segments for chosen chip and memory type.
        """
        bimg_descr = BootableImage.get_memory_type_config(family=family, mem_type=mem_type)
        segments: list[Segment] = []
        for segment_name, segment_offset in bimg_descr["segments"].items():
            segments.append(
                get_segment_class(BootableImageSegment.from_label(segment_name))(
                    offset=segment_offset, family=family, mem_type=mem_type
                )
            )
        return segments

    @staticmethod
    def get_supported_revisions(family: FamilyRevision) -> list[str]:
        """Get supported revisions for a given family.

        The method retrieves all available revisions for the specified family from the
        database manager, including only enabled revisions.

        :param family: Family revision object containing the family name.
        :return: List of supported revision names for the given family.
        """
        return DatabaseManager().db.devices.get(family.name).revisions.revision_names(True)

    @classmethod
    def get_supported_templates(cls, family: FamilyRevision) -> list[str]:
        """Get list of supported bootable image templates for a family.

        :param family: Target chip family and revision.
        :return: List of template names available for the family.
        """
        try:
            database = get_db(family)
            templates = database.get_dict(DatabaseManager.BOOTABLE_IMAGE, "templates")
            return list(templates.keys())
        except SPSDKError:
            return []

    @classmethod
    def get_template_info(cls, family: FamilyRevision, template_name: str) -> dict[str, Any]:
        """Get template configuration information.

        :param family: Target chip family and revision.
        :param template_name: Name of the template to retrieve.
        :raises SPSDKKeyError: When template doesn't exist for the family.
        :return: Dictionary containing template configuration.
        """
        database = get_db(family)
        templates = database.get_dict(DatabaseManager.BOOTABLE_IMAGE, "templates")
        if template_name not in templates:
            raise SPSDKKeyError(
                f"Template '{template_name}' not found for {family}. "
                f"Available templates: {', '.join(templates.keys())}"
            )
        return templates[template_name]

    @classmethod
    def get_board_filenames(cls, family: FamilyRevision, board: str) -> dict[str, str | list[str]]:
        """Get board-specific filename mappings.

        :param family: Target chip family and revision.
        :param board: Board name to get filenames for.
        :raises SPSDKKeyError: When board doesn't exist for the family.
        :return: Dictionary mapping image types to filenames or lists of alternative filenames.
        """
        try:
            database = get_db(family)
            boards = database.get_dict(DatabaseManager.BOOTABLE_IMAGE, "boards")
            if board not in boards:
                raise SPSDKKeyError(
                    f"Board '{board}' not found for {family}. "
                    f"Available boards: {', '.join(boards.keys())}"
                )
            return boards[board]
        except SPSDKError as exc:
            raise SPSDKKeyError(f"No boards defined for {family}") from exc

    @classmethod
    def get_supported_boards(cls, family: FamilyRevision) -> list[str]:
        """Get list of supported boards for a family.

        :param family: Target chip family and revision.
        :return: List of board names available for the family.
        """
        try:
            database = get_db(family)
            boards = database.get_dict(DatabaseManager.BOOTABLE_IMAGE, "boards")
            return list(boards.keys())
        except SPSDKError:
            return []

    @classmethod
    def _process_container_def(
        cls,
        container_def: dict[str, Any],
        family: FamilyRevision,
        primary_filenames: dict[str, str],
        input_dir: str | None,
        sign: bool = False,
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Process a single container definition into config and schema info.

        :param container_def: Container definition from template.
        :param family: Target chip family and revision.
        :param primary_filenames: Board-specific filename overrides.
        :param input_dir: Optional input directory path.
        :param sign: Whether to include signing configuration.
        :return: Tuple of (container config dict, optional schema info dict).
        """
        if "path" in container_def:
            path = container_def["path"]
            container_name = container_def.get("name", "")
            if primary_filenames and container_name in primary_filenames:
                path = primary_filenames[container_name]
            if input_dir and not os.path.isabs(path):
                path = os.path.join(input_dir, os.path.basename(path))
            return {"binary_container": {"path": path}}, None

        container_config = {"container": {"images": container_def["images"]}}
        ahab_config_dict = AHABImage.generate_config_template_for_container(
            family=family,
            container_config=container_config,
            board_filenames=primary_filenames,
            input_dir=input_dir,
            sign=sign,
        )
        ordered_schemas = ahab_config_dict.pop("_schemas", [])
        image_names = ahab_config_dict.pop("_image_names", [])
        schema_info = {"schemas": ordered_schemas, "images": image_names}
        return ahab_config_dict, schema_info

    @classmethod
    def _build_config_yaml(
        cls,
        config_def: dict[str, Any],
        config_name: str,
        config_containers: list[dict[str, Any]],
        family: FamilyRevision,
        board_filenames: dict[str, str | list[str]],
        output_dir: str,
    ) -> str:
        """Build and write a YAML config file for a set of containers.

        :param config_def: Original config definition from template.
        :param config_name: Name of this configuration.
        :param config_containers: List of processed container configs.
        :param family: Target chip family and revision.
        :param board_filenames: Board-specific filenames including alt entries.
        :param output_dir: Directory where template files will be created.
        :return: Path to the generated config file.
        """
        full_config: dict[str, Any] = {
            "family": family.name,
            "revision": family.revision,
            "output": f"{config_name}.bin",
            "target_memory": "standard",
            "containers": config_containers,
        }
        schemas = AHABImage.get_validation_schemas(family)
        if board_filenames:
            alt_fields = {k[:-4]: v for k, v in board_filenames.items() if k.endswith("_alt")}
            if alt_fields:
                schemas = deepcopy(schemas)
                for field_name, alt_name in alt_fields.items():
                    _add_alt_name_to_schema(schemas, field_name, alt_name)

        container_descriptions = []
        for cont_def in config_def.get("containers", []):
            if "images" in cont_def:
                container_descriptions.append(
                    f"{cont_def['name']}: {', '.join(cont_def['images'])}"
                )
            elif "path" in cont_def:
                container_descriptions.append(
                    f"{cont_def['name']}: binary container from {cont_def['path']}"
                )

        config_gen = CommentedConfig(
            main_title=f"{config_name} Configuration",
            schemas=schemas,
            note="\n".join(container_descriptions),
        )
        commented_map = config_gen.export(full_config)
        yaml_output = CommentedConfig.convert_cm_to_yaml(commented_map)

        config_file_name = f"{config_name}.yaml"
        config_file = os.path.join(output_dir, config_file_name)
        write_file(yaml_output, config_file)
        return config_file

    @classmethod
    def generate_extended_templates(
        cls,
        family: FamilyRevision,
        template_name: str,
        output_dir: str,
        board: str | None = None,
        input_dir: str | None = None,
        sign: bool = False,
    ) -> list[str]:
        """Generate configuration templates based on template definition.

        Creates YAML configuration files for bootable image and AHAB containers
        according to the template specification from the database.

        :param family: Target chip family and revision.
        :param template_name: Name of the template to generate.
        :param output_dir: Directory where template files will be created.
        :param board: Optional board name to use board-specific filenames.
        :param input_dir: Optional input directory path to prepend to filenames.
        :param sign: When True, add signing fields and create a keys/ folder.
        :raises SPSDKError: When template generation fails.
        :return: List of generated file paths.
        """
        template_info = cls.get_template_info(family, template_name)
        mem_type = MemoryType.from_label(template_info.get("mem_type", "emmc_boot"))
        generated_files = []

        board_filenames: dict[str, str | list[str]] = {}
        primary_filenames: dict[str, str] = {}
        if board:
            board_filenames = cls.get_board_filenames(family, board)
            primary_filenames = {k: v for k, v in board_filenames.items() if isinstance(v, str)}

        container_set_assignments = {}

        for config_def in template_info.get("configs", []):
            config_name = config_def.get("name")
            config_type = config_def.get("type", "primary_image_container_set")
            config_file_name = f"{config_name}.yaml"
            container_set_assignments[config_type] = config_file_name

            config_containers = []
            for container_def in config_def.get("containers", []):
                container_cfg, _ = cls._process_container_def(
                    container_def,
                    family,
                    primary_filenames,
                    input_dir,
                    sign=sign,
                )
                config_containers.append(container_cfg)

            if config_containers:
                config_file = cls._build_config_yaml(
                    config_def,
                    config_name,
                    config_containers,
                    family,
                    board_filenames,
                    output_dir,
                )
                generated_files.append(config_file)

        bimg_config = cls._generate_bootable_image_config_from_schema(
            family=family,
            mem_type=mem_type,
            template_name=template_name,
            container_set_assignments=container_set_assignments,
        )

        bimg_file = os.path.join(output_dir, "bootable_image.yaml")
        write_file(bimg_config, bimg_file)
        generated_files.append(bimg_file)

        # Create keys/ folder with README when signing is requested
        if sign:
            keys_dir = os.path.join(output_dir, "keys")
            os.makedirs(keys_dir, exist_ok=True)
            keys_readme = load_text(get_common_data_file_path("keys_readme_template.md"))
            keys_readme_file = os.path.join(keys_dir, "README.md")
            write_file(keys_readme, keys_readme_file)
            generated_files.append(keys_readme_file)

        return generated_files

    @classmethod
    def _generate_bootable_image_config_from_schema(
        cls,
        family: FamilyRevision,
        mem_type: MemoryType,
        template_name: str,
        container_set_assignments: dict[str, str],
    ) -> str:
        """Generate bootable image configuration using validation schemas.

        :param family: Target chip family and revision.
        :param mem_type: Memory type for the bootable image.
        :param template_name: Name of the template being generated.
        :param container_set_assignments: Dictionary mapping container set types to config file paths.
            Example: {"primary_image_container_set": "spl.yaml", "secondary_image_container_set": "uboot.yaml"}
        :return: YAML configuration string for bootable image.
        """
        template_info = cls.get_template_info(family, template_name)
        description = template_info.get("description", "")

        # Get validation schemas for bootable image
        schemas = cls.get_validation_schemas(family, mem_type)

        # Modify schemas to include template values
        modified_schemas = deepcopy(schemas)

        # Find and update the container set schemas based on assignments
        for schema in modified_schemas:
            if "properties" not in schema:
                continue

            # Update each container set type from assignments
            for container_set_type, config_file_path in container_set_assignments.items():
                if container_set_type in schema["properties"]:
                    schema["properties"][container_set_type]["template_value"] = config_file_path
                    # schema["properties"][container_set_type]["skip_in_template"] = False

        # Generate template using modified schemas
        template = cls._get_config_template(family, modified_schemas)

        # Add header
        header_lines = [
            "# ==========================================",
            "# Bootable Image Configuration",
            f"# Template: {template_name}",
            f"# Description: {description}",
            f"# Family: {family}",
            f"# Memory Type: {mem_type.description}",
            "# ==========================================",
            "",
        ]

        return "\n".join(header_lines) + template

    def info(self) -> str:
        """Get information about the bootable image in human-readable format.

        :return: Formatted string with bootable image information.
        """
        output_lines = []
        output_lines.append(f"\nBootable Image Information for {self.family}")
        output_lines.append(f"Memory Type: {self.mem_type.description}")
        output_lines.append(f"Init Offset: 0x{self.init_offset:08X}")
        output_lines.append(f"Total Size: {len(self)} bytes")
        output_lines.append(f"Header Size: {self.header_len()} bytes")
        output_lines.append(f"\nSegments ({len(self.segments)} present):\n")

        for ix, segment in enumerate(self._segments):
            try:
                actual_offset = self.get_segment_offset(segment)
                output_lines.append(segment.info(ix=ix, actual_offset=actual_offset))
            except SPSDKError:
                # Segment is excluded or offset cannot be computed
                output_lines.append(segment.info(ix=ix))
            output_lines.append("")  # Empty line between segments

        return "\n".join(output_lines)
