#!/usr/bin/env python3
"""Prepare three assets for a verified, Desktop-only update to an existing release.

This does not download, publish, extract, delete, or overwrite any release asset.
The other five assets stay in --previous-dir and retain their verified hashes.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
from pathlib import Path
import re
import shutil
import stat
import struct
import zipfile


CHUNK_SIZE = 1024 * 1024
MANIFEST_NAME = "SHA256SUMS.txt"
DESKTOP_MEMBER = "kdft-desktop.exe"


class UpdateError(ValueError):
    """The supplied inputs are not a safe, verified release update."""


def artifact_names(tag: str) -> tuple[str, ...]:
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise UpdateError("tag must have the form v1.2.3")
    return tuple(sorted((
        f"kdft-desktop-{tag}-windows-x64.exe",
        f"kdft-ui-{tag}-windows-x64.exe",
        f"kdft-{tag}-windows-x64.exe",
        f"kdft-{tag}-windows-x64.zip",
        f"kdft-{tag}-linux-x64.tar.gz",
        f"kdft-{tag}-macos-arm64.tar.gz",
        f"kdft-{tag}-macos-x64.tar.gz",
    )))


def file_hash(path: Path) -> str:
    with path.open("rb") as source:
        return stream_hash(source)


def stream_hash(source) -> str:
    digest = hashlib.sha256()
    while chunk := source.read(CHUNK_SIZE):
        digest.update(chunk)
    return digest.hexdigest()


def require_regular_file(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise UpdateError(f"required regular file is missing: {path.name}")


def verify_previous(previous_dir: Path, names: tuple[str, ...]) -> dict[str, str]:
    if previous_dir.is_symlink() or not previous_dir.is_dir():
        raise UpdateError("previous-dir must be an existing regular directory")
    manifest_path = previous_dir / MANIFEST_NAME
    require_regular_file(manifest_path)
    if manifest_path.stat().st_size > 64 * 1024:
        raise UpdateError("checksum manifest is unexpectedly large")
    hashes: dict[str, str] = {}
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", line)
        if not match:
            raise UpdateError("invalid SHA256SUMS.txt line")
        digest, name = match.groups()
        if name not in names or name in hashes:
            raise UpdateError(f"unexpected or duplicate manifest filename: {name}")
        hashes[name] = digest.lower()
    if set(hashes) != set(names):
        raise UpdateError("checksum manifest must contain exactly the seven release artifacts")
    for name in names:
        path = previous_dir / name
        require_regular_file(path)
        if file_hash(path) != hashes[name]:
            raise UpdateError(f"SHA256 mismatch: {name}")
    return hashes


def verify_amd64_pe(path: Path) -> None:
    require_regular_file(path)
    size = path.stat().st_size
    with path.open("rb") as source:
        header = source.read(64)
        if len(header) != 64 or header[:2] != b"MZ":
            raise UpdateError("Desktop must have a valid DOS/PE header")
        pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
        if pe_offset < 64 or pe_offset + 26 > size:
            raise UpdateError("Desktop PE header offset is invalid")
        source.seek(pe_offset)
        pe_header = source.read(26)
        if pe_header[:4] != b"PE\0\0" or struct.unpack_from("<H", pe_header, 4)[0] != 0x8664:
            raise UpdateError("Desktop PE machine must be AMD64 (0x8664)")
        optional_size = struct.unpack_from("<H", pe_header, 20)[0]
        if (optional_size < 2 or pe_offset + 24 + optional_size > size
                or struct.unpack_from("<H", pe_header, 24)[0] != 0x20B):
            raise UpdateError("Desktop must have an intact PE32+ optional header")


def validate_member(info: zipfile.ZipInfo) -> None:
    name = info.orig_filename
    if (not name or name != info.filename or name.startswith(("/", "\\"))
            or "\\" in name or ":" in name
            or any(ord(char) < 32 or ord(char) == 127 for char in name)):
        raise UpdateError(f"unsafe ZIP member filename: {name!r}")
    parts = (name[:-1] if name.endswith("/") else name).split("/")
    reserved = {"CON", "PRN", "AUX", "NUL"}
    reserved.update(f"{prefix}{number}" for prefix in ("COM", "LPT") for number in range(1, 10))
    if any(part in ("", ".", "..") or part.endswith((".", " "))
           or part.split(".", 1)[0].upper() in reserved for part in parts):
        raise UpdateError(f"unsafe ZIP member filename: {name!r}")
    if stat.S_ISLNK(info.external_attr >> 16) or info.flag_bits & 1:
        raise UpdateError(f"symlink/encrypted ZIP members are not supported: {name}")


def member_metadata(info: zipfile.ZipInfo) -> tuple:
    # ZIP layout offsets/descriptor flags may be re-encoded by ZipFile. These
    # are the content-facing metadata that must remain unchanged.
    return (info.filename, info.date_time, info.compress_type, info.comment,
            info.extra, info.internal_attr, info.external_attr, info.create_system)


def inspect_zip(path: Path) -> tuple[list[zipfile.ZipInfo], dict[str, str], bytes]:
    with zipfile.ZipFile(path, "r") as archive:
        infos = archive.infolist()
        seen: set[str] = set()
        digests: dict[str, str] = {}
        for info in infos:
            validate_member(info)
            folded = info.filename.casefold()
            if folded in seen:
                raise UpdateError(f"duplicate ZIP member: {info.filename}")
            seen.add(folded)
            with archive.open(info, "r") as source:
                digests[info.filename] = stream_hash(source)
        desktop = [info for info in infos if info.filename == DESKTOP_MEMBER]
        if len(desktop) != 1 or desktop[0].is_dir():
            raise UpdateError("Windows ZIP must contain exactly one root kdft-desktop.exe")
        return infos, digests, archive.comment


def prepare_desktop_update(previous_dir: Path, desktop: Path, output_dir: Path, tag: str) -> dict[str, str]:
    names = artifact_names(tag)
    if output_dir.exists() or output_dir.is_symlink():
        raise UpdateError("output-dir must not already exist")
    if output_dir.resolve().is_relative_to(previous_dir.resolve()):
        raise UpdateError("output-dir must be outside previous-dir")
    old_hashes = verify_previous(previous_dir, names)
    verify_amd64_pe(desktop)
    desktop_hash = file_hash(desktop)
    desktop_name = f"kdft-desktop-{tag}-windows-x64.exe"
    zip_name = f"kdft-{tag}-windows-x64.zip"
    old_zip = previous_dir / zip_name
    old_infos, old_contents, archive_comment = inspect_zip(old_zip)

    # All validation above is read-only. Exclusive creation below cannot
    # replace inputs or an existing staging directory, even on a repeated run.
    output_dir.mkdir()
    output_desktop = output_dir / desktop_name
    with desktop.open("rb") as source, output_desktop.open("xb") as destination:
        shutil.copyfileobj(source, destination, CHUNK_SIZE)
    if file_hash(output_desktop) != desktop_hash:
        raise UpdateError("Desktop changed while copying")
    output_zip = output_dir / zip_name
    with zipfile.ZipFile(old_zip, "r") as source_zip, zipfile.ZipFile(output_zip, "x") as destination_zip:
        destination_zip.comment = archive_comment
        for info in old_infos:
            replacement = copy.copy(info)
            if info.filename == DESKTOP_MEMBER:
                replacement.file_size = output_desktop.stat().st_size
                source_context = output_desktop.open("rb")
            else:
                source_context = source_zip.open(info, "r")
            with source_context as source, destination_zip.open(replacement, "w") as destination:
                shutil.copyfileobj(source, destination, CHUNK_SIZE)
            # ZipFile supplies default Unix permissions when external_attr is
            # zero; preserve the original Windows metadata in the directory.
            replacement.external_attr = info.external_attr

    new_infos, new_contents, new_comment = inspect_zip(output_zip)
    if [info.filename for info in new_infos] != [info.filename for info in old_infos] or new_comment != archive_comment:
        raise UpdateError("Windows ZIP member order or archive comment changed")
    for before, after in zip(old_infos, new_infos):
        if member_metadata(before) != member_metadata(after):
            raise UpdateError(f"Windows ZIP member metadata changed: {before.filename}")
        expected = desktop_hash if before.filename == DESKTOP_MEMBER else old_contents[before.filename]
        if new_contents[before.filename] != expected:
            raise UpdateError(f"Windows ZIP member content changed unexpectedly: {before.filename}")
    # Detect accidental/concurrent input changes before emitting the manifest.
    if verify_previous(previous_dir, names) != old_hashes:
        raise UpdateError("previous release changed while preparing the update")
    new_hashes = dict(old_hashes)
    new_hashes[desktop_name] = desktop_hash
    new_hashes[zip_name] = file_hash(output_zip)
    with (output_dir / MANIFEST_NAME).open("x", encoding="utf-8", newline="\n") as manifest:
        for name in names:
            manifest.write(f"{new_hashes[name]}  {name}\n")
    return new_hashes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous-dir", type=Path, required=True)
    parser.add_argument("--desktop", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--tag", required=True)
    args = parser.parse_args(argv)
    try:
        prepare_desktop_update(args.previous_dir, args.desktop, args.output_dir, args.tag)
    except (UpdateError, OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as error:
        parser.exit(2, f"error: {error}\n")
    print("Prepared Desktop executable, Windows ZIP, and seven-artifact SHA256SUMS.txt.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
