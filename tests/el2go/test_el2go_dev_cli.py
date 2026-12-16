#!/usr/bin/env python
#
# Copyright 2026 NXP
#
# SPDX-License-Identifier: BSD-3-Clause

"""Tests for el2go_dev CLI commands to improve coverage."""

from pathlib import Path

import pytest

from spsdk.apps.el2go_apps.el2go_dev import dev_group
from spsdk.el2go.database import LocalSecureObjectsDB
from spsdk.exceptions import SPSDKError
from tests.cli_runner import CliRunner

EL2GO_DEV_COMMANDS = [
    "get-template",
    "get-families",
    "run-provisioning",
    "get-secure-objects",
    "get-uuid",
    "prepare-device",
    "provision-objects",
    "provision-device",
    "combine-uuid-db",
    "parse-uuid-db",
    "unclaim",
    "bulk-so-download",
]

UUID_1 = "11223344556677881122334455667788"
UUID_2 = "99887766554433221100998877665544"
UUID_3 = "AABBCCDD1122334455667788AABBCCDD"
SECURE_OBJECTS = {UUID_1: b"\x01" * 16, UUID_3: b"\x03" * 32}


def _create_uuid_db(
    db_path: Path, uuids: list[str], secure_objects: dict[str, bytes] | None = None
) -> Path:
    """Create a UUID database, optionally with Secure Objects assigned to some UUIDs.

    :param db_path: Path to the database file to create.
    :param uuids: UUIDs to store in the database.
    :param secure_objects: Secure Objects to assign, keyed by UUID.
    :return: Path to the created database file.
    """
    with LocalSecureObjectsDB(str(db_path)) as db:
        for uuid in uuids:
            db.add_uuid(uuid)
        for uuid, secure_object in (secure_objects or {}).items():
            db.add_secure_object(uuid, secure_object)
    return db_path


def _get_uuids(db_path: Path) -> list[str]:
    """Get all UUIDs stored in a UUID database.

    :param db_path: Path to the database file.
    :return: Sorted list of all UUIDs, including those with Secure Objects.
    """
    with LocalSecureObjectsDB(str(db_path)) as db:
        return sorted(db.get_uuids(empty=False))


def test_el2go_dev_help(cli_runner: CliRunner) -> None:
    """Test el2go dev --help."""
    result = cli_runner.invoke(dev_group, ["--help"])
    assert result.exit_code == 0


@pytest.mark.parametrize("cmd", EL2GO_DEV_COMMANDS)
def test_el2go_dev_command_help(cli_runner: CliRunner, cmd: str) -> None:
    """Test --help for all el2go dev subcommands."""
    result = cli_runner.invoke(dev_group, [cmd, "--help"])
    assert result.exit_code == 0


def test_el2go_dev_get_template(cli_runner: CliRunner, tmp_path: Path) -> None:
    """Test get-template generates a file (lines 56-68)."""
    outfile = str(tmp_path / "el2go_template.yaml")
    result = cli_runner.invoke(dev_group, ["get-template", "-f", "k32w148", "-o", outfile])
    assert result.exit_code == 0
    import os

    assert os.path.isfile(outfile)


@pytest.mark.parametrize(
    "family",
    ["k32w148", "kw45b41z8", "mcxw716a", "mimx943", "mimx95294", "mimx9596"],
)
def test_el2go_dev_get_template_families(
    cli_runner: CliRunner, tmp_path: Path, family: str
) -> None:
    """Test get-template for multiple families."""
    outfile = str(tmp_path / f"el2go_{family}.yaml")
    result = cli_runner.invoke(dev_group, ["get-template", "-f", family, "-o", outfile])
    assert result.exit_code == 0


def test_el2go_dev_get_families_missing_cmd(cli_runner: CliRunner) -> None:
    """Test get-families without -c shows message about cmd-name."""
    result = cli_runner.invoke(dev_group, ["get-families"])
    # Returns exit_code 0 with a message about missing cmd-name option
    assert "cmd-name" in result.output.lower() or result.exit_code == 0


def test_el2go_dev_get_families_get_template(cli_runner: CliRunner) -> None:
    """Test get-families -c get-template."""
    result = cli_runner.invoke(dev_group, ["get-families", "-c", "get-template"])
    assert result.exit_code == 0


def test_el2go_dev_combine_uuid_db_missing_args(cli_runner: CliRunner) -> None:
    """Test combine-uuid-db with no args shows error."""
    result = cli_runner.invoke(dev_group, ["combine-uuid-db"], expected_code=-1)
    assert result.exit_code != 0


def test_el2go_dev_parse_uuid_db_missing_args(cli_runner: CliRunner) -> None:
    """Test parse-uuid-db with no args shows error."""
    result = cli_runner.invoke(dev_group, ["parse-uuid-db"], expected_code=-1)
    assert result.exit_code != 0


def test_el2go_dev_combine_uuid_db(cli_runner: CliRunner, tmp_path: Path) -> None:
    """Test combine-uuid-db merges UUIDs from multiple databases without duplicates."""
    db_1 = _create_uuid_db(tmp_path / "line_1.db", [UUID_1, UUID_2])
    db_2 = _create_uuid_db(tmp_path / "line_2.db", [UUID_2, UUID_3])
    output = tmp_path / "combined.db"
    cli_runner.invoke(
        dev_group, ["combine-uuid-db", "-o", str(output), "-i", str(db_1), "-i", str(db_2)]
    )
    assert _get_uuids(output) == sorted([UUID_1, UUID_2, UUID_3])


def test_el2go_dev_combine_uuid_db_text_file(cli_runner: CliRunner, tmp_path: Path) -> None:
    """Test combine-uuid-db reads whitespace-separated UUIDs with comments from a text file."""
    text_file = tmp_path / "uuids.txt"
    text_file.write_text(
        f"# UUIDs collected on line 1\n{UUID_1}\n{UUID_2} {UUID_3}  # two on one line\n",
        encoding="utf-8",
    )
    output = tmp_path / "combined.db"
    cli_runner.invoke(dev_group, ["combine-uuid-db", "-o", str(output), "-i", str(text_file)])
    assert _get_uuids(output) == sorted([UUID_1, UUID_2, UUID_3])


def test_el2go_dev_combine_uuid_db_folder(cli_runner: CliRunner, tmp_path: Path) -> None:
    """Test combine-uuid-db processes all files in an input folder."""
    input_dir = tmp_path / "inputs"
    input_dir.mkdir()
    # Create the database outside the folder, as filelock leaves "<db>.lock" files on POSIX
    db_file = _create_uuid_db(tmp_path / "line_1.db", [UUID_1])
    db_file.rename(input_dir / db_file.name)
    (input_dir / "line_2.txt").write_text(UUID_2, encoding="utf-8")
    output = tmp_path / "combined.db"
    cli_runner.invoke(dev_group, ["combine-uuid-db", "-o", str(output), "-i", str(input_dir)])
    assert _get_uuids(output) == sorted([UUID_1, UUID_2])


def test_el2go_dev_parse_uuid_db(cli_runner: CliRunner, tmp_path: Path) -> None:
    """Test parse-uuid-db reports numbers of records with and without Secure Objects."""
    db_file = _create_uuid_db(tmp_path / "uuids.db", [UUID_1, UUID_2, UUID_3], SECURE_OBJECTS)
    result = cli_runner.invoke(dev_group, ["parse-uuid-db", "-i", str(db_file)])
    lines = [" ".join(line.split()) for line in result.output.splitlines()]
    assert "Total records (UUIDs): 3" in lines
    assert "Records with Secure Objects: 2" in lines
    assert "Records without Secure Objects: 1" in lines


def test_el2go_dev_parse_uuid_db_extract(cli_runner: CliRunner, tmp_path: Path) -> None:
    """Test parse-uuid-db extracts only existing Secure Objects into <uuid>.bin files."""
    db_file = _create_uuid_db(tmp_path / "uuids.db", [UUID_1, UUID_2, UUID_3], SECURE_OBJECTS)
    output_dir = tmp_path / "secure_objects"
    cli_runner.invoke(dev_group, ["parse-uuid-db", "-i", str(db_file), "-o", str(output_dir)])
    extracted = {file.name: file.read_bytes() for file in output_dir.iterdir()}
    assert extracted == {f"{uuid}.bin": data for uuid, data in SECURE_OBJECTS.items()}


def test_el2go_dev_parse_uuid_db_invalid_file(cli_runner: CliRunner, tmp_path: Path) -> None:
    """Test parse-uuid-db fails on a file which is not a UUID database."""
    text_file = tmp_path / "uuids.txt"
    text_file.write_text(UUID_1, encoding="utf-8")
    result = cli_runner.invoke(dev_group, ["parse-uuid-db", "-i", str(text_file)], expected_code=1)
    assert isinstance(result.exception, SPSDKError)
    assert "not a database" in str(result.exception)
