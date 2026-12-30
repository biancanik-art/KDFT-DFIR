"""Synthetic-only tests for the Desktop-only release preparation helper."""

import copy
from pathlib import Path
import struct
import tempfile
import unittest
import warnings
import zipfile

import prepare_desktop_update as update


TAG = "v1.0.3"


def minimal_pe(marker: bytes = b"new-desktop", machine: int = 0x8664) -> bytes:
    image = bytearray(512)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", image, 0x84, machine)
    struct.pack_into("<H", image, 0x86, 1)
    struct.pack_into("<H", image, 0x94, 0xF0)
    struct.pack_into("<H", image, 0x96, 0x0022)
    struct.pack_into("<H", image, 0x98, 0x20B)
    return bytes(image) + marker


class PrepareDesktopUpdateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="kdft-desktop-update-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.previous = self.root / "previous"
        self.previous.mkdir()
        self.desktop = self.root / "new-desktop.exe"
        self.desktop.write_bytes(minimal_pe())
        self.output = self.root / "output"
        self.names = update.artifact_names(TAG)
        for name in self.names:
            (self.previous / name).write_bytes(("synthetic previous " + name).encode())
        self.make_zip()
        self.write_manifest()

    def make_zip(self, members=None):
        if members is None:
            members = [
                ("kdft-desktop.exe", minimal_pe(b"old-desktop")),
                ("kdft-ui.exe", b"unchanged synthetic UI"),
                ("kdft.exe", b"unchanged synthetic CLI"),
                ("README.md", b"synthetic package documentation\n"),
                ("docs/", b""),
                ("docs/NOTICE", b"synthetic notice"),
            ]
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.previous / f"kdft-{TAG}-windows-x64.zip", "w") as archive:
                archive.comment = b"synthetic archive comment"
                for index, (name, data) in enumerate(members):
                    info = zipfile.ZipInfo(name, (2026, 1, 2, 3, 4, 6))
                    # Keep deliberately unsafe member names verbatim even on
                    # Windows, where ZipInfo normally normalizes backslashes.
                    info.filename = name
                    info.orig_filename = name
                    info.compress_type = zipfile.ZIP_STORED if index % 2 else zipfile.ZIP_DEFLATED
                    info.create_system = 0
                    info.external_attr = 0x10 if name.endswith("/") else 0x20
                    info.internal_attr = index % 2
                    info.comment = b"synthetic member comment"
                    info.extra = b"\xfe\xca\x03\x00abc"
                    archive.writestr(info, data)

    def write_manifest(self):
        self.original_hashes = {name: update.file_hash(self.previous / name) for name in self.names}
        (self.previous / update.MANIFEST_NAME).write_text(
            "".join(f"{self.original_hashes[name]}  {name}\n" for name in self.names),
            encoding="utf-8",
        )

    def prepare(self):
        return update.prepare_desktop_update(self.previous, self.desktop, self.output, TAG)

    def assert_rejected_before_output(self):
        with self.assertRaises((update.UpdateError, zipfile.BadZipFile)):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_only_three_outputs_and_five_preserved_asset_hashes(self):
        hashes = self.prepare()
        desktop_name = f"kdft-desktop-{TAG}-windows-x64.exe"
        zip_name = f"kdft-{TAG}-windows-x64.zip"
        self.assertEqual({path.name for path in self.output.iterdir()}, {
            desktop_name, zip_name, update.MANIFEST_NAME,
        })
        self.assertEqual((self.output / desktop_name).read_bytes(), self.desktop.read_bytes())
        self.assertEqual(set(hashes), set(self.names))
        for name in self.names:
            self.assertEqual(update.file_hash(self.previous / name), self.original_hashes[name])
            if name not in (desktop_name, zip_name):
                self.assertEqual(hashes[name], self.original_hashes[name])
        manifest = (self.output / update.MANIFEST_NAME).read_text(encoding="utf-8")
        self.assertEqual(manifest, "".join(f"{hashes[name]}  {name}\n" for name in self.names))
        self.assertEqual(hashes[desktop_name], update.file_hash(self.output / desktop_name))
        self.assertEqual(hashes[zip_name], update.file_hash(self.output / zip_name))
        with zipfile.ZipFile(self.previous / zip_name) as before, zipfile.ZipFile(self.output / zip_name) as after:
            self.assertEqual(before.namelist(), after.namelist())
            self.assertEqual(before.comment, after.comment)
            for old, new in zip(before.infolist(), after.infolist()):
                self.assertEqual(update.member_metadata(old), update.member_metadata(new))
                expected = self.desktop.read_bytes() if old.filename == update.DESKTOP_MEMBER else before.read(old)
                self.assertEqual(after.read(new), expected)
            self.assertEqual(after.read("kdft-ui.exe"), b"unchanged synthetic UI")
            self.assertEqual(after.read("kdft.exe"), b"unchanged synthetic CLI")

    def test_zero_external_attributes_are_preserved(self):
        zip_path = self.previous / f"kdft-{TAG}-windows-x64.zip"
        with zipfile.ZipFile(zip_path) as source:
            contents = [(copy.copy(info), source.read(info)) for info in source.infolist()]
        with zipfile.ZipFile(zip_path, "w") as archive:
            for info, data in contents:
                archive.writestr(info, data)
                info.external_attr = 0
        self.write_manifest()
        self.prepare()
        with zipfile.ZipFile(self.output / zip_path.name) as archive:
            self.assertTrue(all(info.external_attr == 0 for info in archive.infolist()))

    def test_tampered_asset_is_rejected(self):
        (self.previous / f"kdft-ui-{TAG}-windows-x64.exe").write_bytes(b"tampered")
        self.assert_rejected_before_output()

    def test_missing_asset_is_rejected(self):
        (self.previous / f"kdft-{TAG}-linux-x64.tar.gz").unlink()
        self.assert_rejected_before_output()

    def test_missing_or_duplicate_manifest_entry_is_rejected(self):
        manifest = self.previous / update.MANIFEST_NAME
        lines = manifest.read_text(encoding="utf-8").splitlines()
        for modified in (lines[:-1], lines + lines[:1]):
            with self.subTest(lines=len(modified)):
                manifest.write_text("\n".join(modified) + "\n", encoding="utf-8")
                self.assert_rejected_before_output()

    def test_unsafe_or_unknown_manifest_filename_is_rejected(self):
        manifest = self.previous / update.MANIFEST_NAME
        original = manifest.read_text(encoding="utf-8")
        for unsafe in ("../escape.exe", "C:\\escape.exe", "/escape.exe", "unexpected.exe"):
            with self.subTest(name=unsafe):
                manifest.write_text(original.replace(self.names[0], unsafe), encoding="utf-8")
                self.assert_rejected_before_output()

    def test_missing_or_duplicate_desktop_zip_entry_is_rejected(self):
        for members in (
            [("kdft-ui.exe", b"UI")],
            [("kdft-desktop.exe", b"old"), ("kdft-desktop.exe", b"duplicate")],
            [("kdft-desktop.exe", b"old"), ("KDFT-DESKTOP.EXE", b"case collision")],
        ):
            with self.subTest(members=members):
                self.make_zip(members)
                self.write_manifest()
                self.assert_rejected_before_output()

    def test_unsafe_zip_member_names_are_rejected(self):
        for index, unsafe in enumerate(("../escape", "/escape", "C:/escape", "dir\\escape", "dir//escape", "dir//", "dir/./escape", "NUL", "trailing. ")):
            with self.subTest(name=unsafe):
                self.output = self.root / f"unsafe-output-{index}"
                self.make_zip([("kdft-desktop.exe", b"old"), (unsafe, b"unsafe")])
                self.write_manifest()
                self.assert_rejected_before_output()

    def test_invalid_or_non_amd64_pe_is_rejected(self):
        images = (b"not PE", minimal_pe(machine=0x14C), minimal_pe()[:150])
        for image in images:
            with self.subTest(length=len(image)):
                self.desktop.write_bytes(image)
                self.assert_rejected_before_output()

    def test_reused_output_is_refused_without_overwriting(self):
        self.output.mkdir()
        marker = self.output / "keep.txt"
        marker.write_bytes(b"must remain unchanged")
        with self.assertRaisesRegex(update.UpdateError, "must not already exist"):
            self.prepare()
        self.assertEqual(marker.read_bytes(), b"must remain unchanged")
        self.assertEqual([path.name for path in self.output.iterdir()], ["keep.txt"])

    def test_output_inside_previous_and_unsafe_tag_are_refused(self):
        self.output = self.previous / "nested-output"
        self.assert_rejected_before_output()
        with self.assertRaises(update.UpdateError):
            update.artifact_names("../v1.0.3")


if __name__ == "__main__":
    unittest.main()
