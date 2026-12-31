# From the project root: py -B -m unittest discover -s tests -v
# Or from tests/: py -B test_cache.py -v
from __future__ import annotations

import base64
import ctypes
from concurrent.futures import CancelledError
import io
import struct
import sys
import threading
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
import common
import cache as repair

# Python re-checks console color capability for unittest's final summary.
# Enable Windows VT processing up front so capturing repair progress does not
# accidentally turn otherwise-green unittest status output white.
if sys.platform == "win32":
    repair._enable_console_colors(sys.stderr)

# Sanitized from the real U44.0.2 B.Cache.Windows_de.bin decoded header.
# The embedded object hash and target hashes are replaced; version, counts, paths and info fields remain real.
U44_V14_DE_MANIFEST_SANITIZED_B64 = (
    "AAAAAAAAAAAAAAAAAAAAAA4AAAABAAAADgAAAC9MYW5ndWFnZXMuYmluAQEBAQEBAQEBAQEBAQEBAW4hUiAcAAAAMQAAAC9M"
    "b3R1cy9JbnRlcmZhY2UvSWNvbnMvTWFya2Vycy9Ob3J0aE1hcmtlcl9lbi5wbmcCAgICAgICAgICAgICAgICugkAYC8AAAAv"
    "TG90dXMvTGFuZ3VhZ2UvVGV4dFNhbml0aXplci9CYW5uZWRXb3Jkc19lbi50cwMDAwMDAwMDAwMDAwMDAwNrEABgMgAAAC9U"
    "ZW1wL0ZvbnRDYWNoZS9FRS9NZW51cy9Gb250cy9Db21tZW50Rm9udC9GX2VuLmZsBAQEBAQEBAQEBAQEBAQEBD4EAGA3AAAA"
    "L1RlbXAvRm9udENhY2hlL0VFL01lbnVzL0ZvbnRzL0NvbW1lbnRGb250L0ZfZW5fc2RmLnBuZwUFBQUFBQUFBQUFBQUFBQUh"
    "dQBgMAAAAC9UZW1wL0ZvbnRDYWNoZS9FRS9NZW51cy9Gb250cy9EZWJ1Z0ZvbnQvRl9lbi5mbAYGBgYGBgYGBgYGBgYGBgbV"
    "AgBgNQAAAC9UZW1wL0ZvbnRDYWNoZS9FRS9NZW51cy9Gb250cy9EZWJ1Z0ZvbnQvRl9lbl9zZGYucG5nBwcHBwcHBwcHBwcH"
    "BwcHB8IgAGA1AAAAL1RlbXAvRm9udENhY2hlL0VFL01lbnVzL0ZvbnRzL0thZWxhRm9udExhcmdlL0ZfZW4uZmwICAgICAgI"
    "CAgICAgICAgI1wMAYDgAAAAvVGVtcC9Gb250Q2FjaGUvRUUvTWVudXMvRm9udHMvS2FlbGFGb250TGFyZ2UvRl9lbl9mLnBu"
    "ZwkJCQkJCQkJCQkJCQkJCQnFSABgOgAAAC9UZW1wL0ZvbnRDYWNoZS9Mb3R1cy9NZW51cy9Gb250cy9BaWxlcm9uc1RpdGxl"
    "U0RGL0ZfZW4uZmwKCgoKCgoKCgoKCgoKCgoK2QUAYD8AAAAvVGVtcC9Gb250Q2FjaGUvTG90dXMvTWVudXMvRm9udHMvQWls"
    "ZXJvbnNUaXRsZVNERi9GX2VuX3NkZi5wbmcLCwsLCwsLCwsLCwsLCwsLE2IAYDwAAAAvVGVtcC9Gb250Q2FjaGUvTG90dXMv"
    "TWVudXMvRm9udHMvRmxhcmVzZXJpZjgyMUJUU0RGL0ZfZW4uZmwMDAwMDAwMDAwMDAwMDAwMHgcAYEEAAAAvVGVtcC9Gb250"
    "Q2FjaGUvTG90dXMvTWVudXMvRm9udHMvRmxhcmVzZXJpZjgyMUJUU0RGL0ZfZW5fc2RmLnBuZw0NDQ0NDQ0NDQ0NDQ0NDQ1T"
    "WQBgNgAAAC9UZW1wL0ZvbnRDYWNoZS9Mb3R1cy9NZW51cy9Gb250cy9JbWJ1ZUJvbGRTREYvRl9lbi5mbA4ODg4ODg4ODg4O"
    "Dg4ODg6cBwBgOwAAAC9UZW1wL0ZvbnRDYWNoZS9Mb3R1cy9NZW51cy9Gb250cy9JbWJ1ZUJvbGRTREYvRl9lbl9zZGYucG5n"
    "Dw8PDw8PDw8PDw8PDw8PDzdSAWA5AAAAL1RlbXAvRm9udENhY2hlL0xvdHVzL01lbnVzL0ZvbnRzL0ltYnVlUmVndWxhclNE"
    "Ri9GX2VuLmZsEBAQEBAQEBAQEBAQEBAQEHYHAGA+AAAAL1RlbXAvRm9udENhY2hlL0xvdHVzL01lbnVzL0ZvbnRzL0ltYnVl"
    "UmVndWxhclNERi9GX2VuX3NkZi5wbmcRERERERERERERERERERERB80AYDsAAAAvVGVtcC9Gb250Q2FjaGUvTG90dXMvTWVu"
    "dXMvRm9udHMvTm90b1NhbnNGaXhlZFNpemUvRl9lbi5mbBISEhISEhISEhISEhISEhJ7DQBgPgAAAC9UZW1wL0ZvbnRDYWNo"
    "ZS9Mb3R1cy9NZW51cy9Gb250cy9Ob3RvU2Fuc0ZpeGVkU2l6ZS9GX2VuX2YucG5nExMTExMTExMTExMTExMTE0VVAGA/AAAA"
    "L1RlbXAvRm9udENhY2hlL0xvdHVzL01lbnVzL0ZvbnRzL05vdG9TYW5zSW5wdXRGaWVsZFNERi9GX2VuLmZsFBQUFBQUFBQU"
    "FBQUFBQUFCYRAGBEAAAAL1RlbXAvRm9udENhY2hlL0xvdHVzL01lbnVzL0ZvbnRzL05vdG9TYW5zSW5wdXRGaWVsZFNERi9G"
    "X2VuX3NkZi5wbmcVFRUVFRUVFRUVFRUVFRUVzH4BYDcAAAAvVGVtcC9Gb250Q2FjaGUvTG90dXMvTWVudXMvRm9udHMvUm9i"
    "b3RvQm9sZFNERi9GX2VuLmZsFhYWFhYWFhYWFhYWFhYWFv8GAGA8AAAAL1RlbXAvRm9udENhY2hlL0xvdHVzL01lbnVzL0Zv"
    "bnRzL1JvYm90b0JvbGRTREYvRl9lbl9zZGYucG5nFxcXFxcXFxcXFxcXFxcXF+S0AGBCAAAAL1RlbXAvRm9udENhY2hlL0xv"
    "dHVzL01lbnVzL0ZvbnRzL1JvYm90b0NvbmRlbnNlZEl0YWxpY1NERi9GX2VuLmZsGBgYGBgYGBgYGBgYGBgYGAoIAGBHAAAA"
    "L1RlbXAvRm9udENhY2hlL0xvdHVzL01lbnVzL0ZvbnRzL1JvYm90b0NvbmRlbnNlZEl0YWxpY1NERi9GX2VuX3NkZi5wbmcZ"
    "GRkZGRkZGRkZGRkZGRkZErYAYDwAAAAvVGVtcC9Gb250Q2FjaGUvTG90dXMvTWVudXMvRm9udHMvUm9ib3RvQ29uZGVuc2Vk"
    "U0RGL0ZfZW4uZmwaGhoaGhoaGhoaGhoaGhoa/gYAYEEAAAAvVGVtcC9Gb250Q2FjaGUvTG90dXMvTWVudXMvRm9udHMvUm9i"
    "b3RvQ29uZGVuc2VkU0RGL0ZfZW5fc2RmLnBuZxsbGxsbGxsbGxsbGxsbGxu9pwBgOgAAAC9UZW1wL0ZvbnRDYWNoZS9Mb3R1"
    "cy9NZW51cy9Gb250cy9Sb2JvdG9SZWd1bGFyU0RGL0ZfZW4uZmwcHBwcHBwcHBwcHBwcHBwc9QYAYD8AAAAvVGVtcC9Gb250"
    "Q2FjaGUvTG90dXMvTWVudXMvRm9udHMvUm9ib3RvUmVndWxhclNERi9GX2VuX3NkZi5wbmcdHR0dHR0dHR0dHR0dHR0d57AA"
    "YAAAAAA="
)

def packages_header(version: int) -> bytes:
    data = bytearray(28)
    struct.pack_into("<I", data, 16, 20)
    struct.pack_into("<I", data, 20, version)
    struct.pack_into("<I", data, 24, 1)
    return bytes(data)

def empty_manifest(version: int) -> bytes:
    data = bytearray(32)
    struct.pack_into("<I", data, 16, version)
    return bytes(data)

def single_service_manifest(path: str, digest: bytes, info: int) -> bytes:
    raw_path = path.encode("utf-8")
    data = bytearray(20)
    struct.pack_into("<I", data, 16, repair.SUPPORTED_MANIFEST_VERSION)
    data.extend(struct.pack("<I", 1))
    data.extend(struct.pack("<I", len(raw_path)))
    data.extend(raw_path)
    data.extend(digest)
    data.extend(struct.pack("<I", info))
    data.extend(struct.pack("<I", 0))
    data.extend(struct.pack("<I", 0))
    return bytes(data)

class FakeCurlError(Exception):
    pass

class FakePycurl:
    URL = 1
    HTTPGET = 2
    USERAGENT = 3
    HTTPHEADER = 4
    FOLLOWLOCATION = 5
    MAXREDIRS = 6
    CONNECTTIMEOUT = 7
    LOW_SPEED_LIMIT = 8
    LOW_SPEED_TIME = 9
    NOSIGNAL = 10
    SSL_VERIFYPEER = 11
    SSL_VERIFYHOST = 12
    HEADERFUNCTION = 13
    WRITEFUNCTION = 14
    RESPONSE_CODE = 15
    NOPROGRESS = 16
    XFERINFOFUNCTION = 17
    error = FakeCurlError

    def __init__(self, responses):
        self.responses = iter(responses)
        self.created = 0
        self.handles = []

    def Curl(self):
        self.created += 1
        handle = FakeCurl(self)
        self.handles.append(handle)
        return handle

class FakeCurl:
    def __init__(self, module):
        self.module = module
        self.options = {}
        self.history = []
        self.status = 0

    def reset(self):
        self.options = {}

    def setopt(self, option, value):
        self.options[option] = value

    def perform(self):
        response = next(self.module.responses)
        transfers = response if isinstance(response, list) else [response]
        self.history.append(dict(self.options))
        header_callback = self.options[self.module.HEADERFUNCTION]
        write_callback = self.options[self.module.WRITEFUNCTION]

        for transfer in transfers:
            self.status = int(transfer.get("status", 200))
            reason = transfer.get("reason", "OK")
            header_lines = [f"HTTP/1.1 {self.status} {reason}\r\n".encode("ascii")]
            content_length = transfer.get("content_length")
            if content_length is not None:
                header_lines.append(f"Content-Length: {content_length}\r\n".encode("ascii"))
            header_lines.append(b"\r\n")
            for line in header_lines:
                if header_callback(line) != len(line):
                    raise FakeCurlError(23, "Failure writing header")
            for chunk in transfer.get("chunks", []):
                if write_callback(chunk) != len(chunk):
                    raise FakeCurlError(23, "Failure writing body")

    def getinfo(self, option):
        if option == self.module.RESPONSE_CODE:
            return self.status
        raise AssertionError(f"unexpected getinfo option {option}")

class FakeTTY(io.StringIO):
    def isatty(self):
        return True

class PackagesSelectionTests(unittest.TestCase):
    def _make_object(self, content_root: Path, type_id: int, digest: bytes, payload: bytes) -> Path:
        directory = content_root / "0"
        directory.mkdir(parents=True, exist_ok=True)
        name = f"Packages.bin!{type_id:X}_{repair.b64m_encode(digest)}"
        path = directory / name
        path.write_bytes(payload)
        return path

    def test_ambiguity_is_decided_before_packages_version_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp)
            digest_v46 = bytes(range(16))
            digest_v47 = bytes(range(16, 32))
            self._make_object(content_root, 0x10, digest_v46, b"v46")
            self._make_object(content_root, 0x11, digest_v47, b"v47")

            def fake_shcc(data: bytes, _oodle, **_kwargs):
                if data == b"v46":
                    return packages_header(46), digest_v46
                if data == b"v47":
                    return packages_header(47), digest_v47
                raise AssertionError("unexpected fixture")

            with patch.object(repair, "shcc_header_and_hash", side_effect=fake_shcc), patch.object(
                repair,
                "_read_packages_parent_index",
                side_effect=AssertionError("format parser must not run before ambiguity check"),
            ):
                with redirect_stdout(io.StringIO()):
                    with self.assertRaises(repair.PackagesAmbiguityError):
                        repair._load_packages_parent_index(content_root, object())

    def test_target_packages_hash_uses_only_root_namespace(self):
        digest = bytes(range(16))
        asset = repair.ManifestAsset("0", "service", "/Packages.bin", digest, 0)
        localized = repair.ManifestAsset("0_en", "service", "/Packages.bin", bytes(16), 0)
        self.assertEqual(repair._target_packages_hash([asset, localized, asset]), repair.b64m_encode(digest))
        self.assertIsNone(repair._target_packages_hash([localized]))
        conflicting = repair.ManifestAsset("0", "packed", "/Packages.bin", bytes(16), 0)
        with self.assertRaises(repair.PackagesAmbiguityError):
            repair._target_packages_hash([asset, conflicting])

    def test_manifest_hash_selects_target_before_packages_version_parsing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stale = bytes(range(16))
            target = bytes(range(16, 32))
            self._make_object(root, 0x10, stale, b"old-v46")
            expected = self._make_object(root, 0x11, target, b"target-v47")

            with patch.object(repair, "shcc_header_and_hash",
                              return_value=(packages_header(47), target)) as decode, \
                    redirect_stdout(io.StringIO()):
                with self.assertRaises(repair.UnsupportedPackagesVersionError):
                    repair._load_packages_parent_index(root, object(), expected_hash=repair.b64m_encode(target))
                self.assertEqual(decode.call_args.args[0], b"target-v47")
                decode.assert_called_once()

            # When the target version is supported, it is selected even if
            # the stale capture is independently integrity-valid.
            index = repair.PackagesParentIndex(46, 1, {"/A": "/B"}, "v46 directory-block", 1)
            with patch.object(repair, "shcc_header_and_hash", return_value=(packages_header(46), target)) as decode, \
                    patch.object(repair, "_read_packages_parent_index", return_value=index), redirect_stdout(io.StringIO()):
                path, type_id, parsed = repair._load_packages_parent_index(
                    root, object(), expected_hash=repair.b64m_encode(target))
                self.assertEqual((path, type_id, parsed), (expected, 0x11, index))
                self.assertEqual(decode.call_args.args[0], b"target-v47")
                decode.assert_called_once()

    def test_manifest_hash_rejects_stale_only_and_conflicting_target_types(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stale = bytes(range(16))
            target = bytes(range(16, 32))
            self._make_object(root, 0x10, stale, b"stale")
            with patch.object(repair, "shcc_header_and_hash") as decode, redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(repair.RepairError, "matches target manifest hash"):
                    repair._load_packages_parent_index(root, object(), expected_hash=repair.b64m_encode(target))
                decode.assert_not_called()

            self._make_object(root, 0x10, target, b"first")
            self._make_object(root, 0x11, target, b"second")
            with patch.object(repair, "shcc_header_and_hash", return_value=(packages_header(46), target)), \
                    patch.object(repair, "_read_packages_parent_index") as parse, redirect_stdout(io.StringIO()):
                with self.assertRaises(repair.PackagesAmbiguityError):
                    repair._load_packages_parent_index(root, object(), expected_hash=repair.b64m_encode(target))
                parse.assert_not_called()

    def test_previous_patch_supplies_only_verified_target_packages_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            current = root / "current"
            previous = root / "previous"
            target = bytes(range(16))
            exact = self._make_object(previous, 0x11, target, b"target")
            index = repair.PackagesParentIndex(46, 1, {"/A": "/B"}, "v46 directory-block", 1)
            expected_hash = repair.b64m_encode(target)
            with patch.object(repair, "shcc_header_and_hash", return_value=(packages_header(46), target)) as decode, \
                    patch.object(repair, "_read_packages_parent_index", return_value=index), redirect_stdout(io.StringIO()):
                result = repair._load_target_packages_parent_index(current, object(), expected_hash, previous)
                self.assertEqual(result, (exact, 0x11, index))
                decode.assert_called_once()
                self.assertFalse(current.exists())
                self.assertEqual(exact.read_bytes(), b"target")
                with self.assertRaises(repair.RepairError):
                    repair._load_target_packages_parent_index(current, object(), None, previous)
                decode.assert_called_once()
            with patch.object(repair, "shcc_header_and_hash", return_value=(packages_header(46), bytes(16))), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(repair.RepairError, "hash mismatch"):
                    repair._load_target_packages_parent_index(current, object(), expected_hash, previous)

    def test_previous_patch_cannot_override_unsupported_target_packages(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            current = root / "current"
            previous = root / "previous"
            target = bytes(range(16))
            self._make_object(current, 0x10, target, b"current")
            self._make_object(previous, 0x10, target, b"previous")
            with patch.object(repair, "shcc_header_and_hash", return_value=(packages_header(47), target)) as decode, redirect_stdout(io.StringIO()):
                with self.assertRaises(repair.UnsupportedPackagesVersionError):
                    repair._load_target_packages_parent_index(current, object(), repair.b64m_encode(target), previous)
                decode.assert_called_once()

    def test_single_unsupported_packages_version_is_fatal(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp)
            digest = bytes(range(16))
            self._make_object(content_root, 0x10, digest, b"v47")

            with patch.object(
                repair,
                "shcc_header_and_hash",
                return_value=(packages_header(47), digest),
            ):
                with redirect_stdout(io.StringIO()):
                    with self.assertRaises(repair.UnsupportedPackagesVersionError):
                        repair._load_packages_parent_index(content_root, object())

    def test_single_integrity_valid_unreadable_layout_is_fatal(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp)
            digest = bytes(range(16))
            self._make_object(content_root, 0x10, digest, b"changed-v46")

            with patch.object(
                repair,
                "shcc_header_and_hash",
                return_value=(packages_header(46), digest),
            ), patch.object(
                repair,
                "_read_packages_parent_index",
                side_effect=repair.RepairError("directory-block structure changed"),
            ):
                with redirect_stdout(io.StringIO()):
                    with self.assertRaises(repair.UnsupportedPackagesLayoutError):
                        repair._load_packages_parent_index(content_root, object())

    def test_single_integrity_valid_v46_object_reaches_parser(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp)
            digest = bytes(range(16))
            path = self._make_object(content_root, 0x2A, digest, b"v46")
            expected = repair.PackagesParentIndex(
                version=46,
                entity_count=3,
                parents={"/Lotus/A": "/Lotus/B"},
                layout="v46 directory-block",
                directory_blocks=1,
            )

            with patch.object(
                repair,
                "shcc_header_and_hash",
                return_value=(packages_header(46), digest),
            ), patch.object(repair, "_read_packages_parent_index", return_value=expected) as parser:
                with redirect_stdout(io.StringIO()):
                    selected_path, type_id, index = repair._load_packages_parent_index(
                        content_root, object()
                    )

            self.assertEqual(selected_path, path)
            self.assertEqual(type_id, 0x2A)
            self.assertIs(index, expected)
            parser.assert_called_once_with(packages_header(46))

class SeededPackagesTests(unittest.TestCase):
    @staticmethod
    def fixture(version=46, frame_sizes=b""):
        # Seed 0x12345678 gives independent fixed skips 196, 498, 425, 372, 9.
        # This is deliberately not generated by the locator under test.
        data = bytearray(packages_header(version))
        data += struct.pack("<I", 0x12345678) + bytes(196)
        data += struct.pack("<II", 1, 3) + b"ref" + bytes(2)
        data += struct.pack("<I", 0) + bytes(498)
        data += struct.pack("<I", 1) + b"\x00" + bytes(425)
        data += struct.pack("<II", 4 + len(frame_sizes), 8) + frame_sizes + bytes(372)
        dictionary = b"\x37\xA4\x30\xEC" + bytes(4)
        compressed = dictionary + bytes(8192)
        data += struct.pack("<I", len(compressed)) + compressed
        data += struct.pack("<I", 1) + bytes(9)
        table_offset = len(data)
        directory, filename, parent = b"/Lotus/", b"Child", b"Parent"
        data += struct.pack("<I", len(directory)) + directory + b"\x00"
        data += struct.pack("<II", 1, len(filename)) + filename + bytes(3)
        data += struct.pack("<I", len(parent)) + parent
        return bytes(data), table_offset

    def test_seeded_v46_locator_and_parent_mapping(self):
        data, offset = self.fixture()
        self.assertEqual(repair._locate_packages_seeded(data), (46, 1, offset))
        with patch.object(repair, "_parse_packages_v46_entity_table",
                          wraps=repair._parse_packages_v46_entity_table) as parse:
            index = repair._read_packages_parent_index(data)
            self.assertIn("seeded", index.layout)
            self.assertEqual(index.parents, {"/Lotus/Child": "/Lotus/Parent"})
        self.assertEqual(parse.call_count, 1)

    def test_v46_dictionary_fallback_remains_available(self):
        data, offset = self.fixture()
        compressed = b"\x37\xA4\x30\xEC" + bytes(8192)
        old_layout = packages_header(46) + bytes(4096)
        old_layout += struct.pack("<I", len(compressed)) + compressed
        old_layout += struct.pack("<I", 1) + bytes(15) + data[offset:]
        with self.assertRaises(repair.RepairError):
            repair._locate_packages_seeded(old_layout)
        index = repair._read_packages_parent_index(old_layout)
        self.assertIn("dictionary fallback", index.layout)
        self.assertEqual(index.parents, {"/Lotus/Child": "/Lotus/Parent"})

    def test_seeded_new_version_diagnostic_does_not_enable_repair(self):
        data, offset = self.fixture(47)
        self.assertEqual(repair._locate_packages_seeded(data), (47, 1, offset))
        with self.assertRaises(repair.UnsupportedPackagesVersionError):
            repair._read_packages_parent_index(data)

    def test_shared_parent_strings_preserve_paths_and_validation(self):
        def field(value):
            return struct.pack("<I", len(value)) + value

        payload = bytearray()
        for directory in (b"/Lotus/A/", b"/Lotus/B/"):
            payload += field(directory) + b"\0" + struct.pack("<I", 3)
            for filename, parent in ((b"One", b"/Lotus/SharedParent"), (b"Two", b"/Lotus/SharedParent"),
                                     (b"Three", b"RelativeParent")):
                payload += field(filename) + bytes(3) + field(parent)
        parents, blocks, end = repair._parse_packages_v46_entity_table(bytes(payload), 0, 6, collect_parents=True)
        self.assertEqual((blocks, end), (2, len(payload)))
        self.assertEqual(parents["/Lotus/A/Three"], "/Lotus/A/RelativeParent")
        self.assertEqual(parents["/Lotus/B/Three"], "/Lotus/B/RelativeParent")
        self.assertIs(parents["/Lotus/A/One"], parents["/Lotus/B/Two"])
        self.assertEqual(repair._parse_packages_v46_entity_table(bytes(payload), 0, 6, collect_parents=False),
                         ({}, 2, len(payload)))
        with self.assertRaisesRegex(repair.RepairError, "Embedded NUL"):
            repair._parse_packages_v46_entity_table(bytes(payload).replace(b"One", b"O\0e"),
                                                    0, 6, collect_parents=True)

    def test_seeded_truncated_table_is_rejected(self):
        data, _ = self.fixture()
        with self.assertRaises(repair.RepairError):
            repair._locate_packages_seeded(data[:-1])

    def test_extract_packages_ignores_non_root_namespaces(self):
        data, _ = self.fixture()
        with tempfile.TemporaryDirectory() as temp:
            cache = Path(temp) / "Cache.Windows"
            cache.mkdir()
            toc = struct.pack("<II", repair.TOC_MAGIC, 20)
            toc += repair.TOC_ENTRY.pack(0, 1, len(data), len(data), 0, 0, b"Packages.bin")
            for name in ("H.Misc", "H.Misc_de", "H.ShadersDx11", "H.ShadersDx12"):
                (cache / (name + ".toc")).write_bytes(toc)
                (cache / (name + ".cache")).write_bytes(data)
            entry, raw = repair.extract_packages_from_cache(cache, object())
            self.assertEqual(entry.cache_path.name, "H.Misc.cache")
            self.assertEqual(raw, data)

    def test_extract_rejects_multiple_live_packages_entries(self):
        with tempfile.TemporaryDirectory() as temp:
            cache = Path(temp) / "Cache.Windows"
            cache.mkdir()
            entry = repair.TOC_ENTRY.pack(0, 1, 4, 4, 0, 0, b"Packages.bin")
            for name in ("H.A", "H.B"):
                (cache / (name + ".toc")).write_bytes(
                    struct.pack("<II", repair.TOC_MAGIC, 20) + entry
                )
            with self.assertRaises(repair.PackagesAmbiguityError):
                repair.extract_packages_from_cache(cache, object())

class BaseComparisonTests(unittest.TestCase):
    @staticmethod
    def asset(name, digest):
        return repair.ManifestAsset("0", "packed", "/" + name, digest, 0)

    def test_base_reads_archive_in_offset_order_and_reuses_stream(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cache = root / "H.Misc.cache"
            a, b = bytes([1]) * 16, bytes([2]) * 16
            cache.write_bytes(a + b)
            toc = struct.pack("<II", repair.TOC_MAGIC, 20)
            toc += repair.TOC_ENTRY.pack(16, 1, 16, 16, 0, 0, b"B")
            toc += repair.TOC_ENTRY.pack(0, 1, 16, 16, 0, 0, b"A")
            (root / "H.Misc.toc").write_bytes(toc)
            assets = [self.asset("B", b), self.asset("A", a), self.asset("A", b)]
            base = repair.BaseHeaderCache(root, {("0", "/A"), ("0", "/B")}, object())
            real_open = Path.open
            opens = []

            def track_open(path, *args, **kwargs):
                if path == cache:
                    opens.append(path)
                return real_open(path, *args, **kwargs)

            with patch.object(Path, "open", track_open), patch.object(
                repair, "_read_cache_entry_from_stream", wraps=repair._read_cache_entry_from_stream
            ) as read, redirect_stdout(io.StringIO()):
                changed, unchanged, unknown, _ = repair.classify_manifest_against_base(assets, base)
            self.assertEqual(changed, [assets[2]])
            self.assertEqual((unchanged, unknown), (2, 0))
            self.assertEqual(opens, [cache])
            self.assertEqual([call.args[0].offset for call in read.call_args_list], [0, 16])
            self.assertIsNone(base._stream)

    def test_base_scan_allocates_only_matches_but_validates_unrelated_records(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            root = Path(tmp)
            data = struct.pack("<II", repair.TOC_MAGIC, 20)
            data += repair.TOC_ENTRY.pack(0, 1, 16, 16, 0, 0, b"Other")
            data += repair.TOC_ENTRY.pack(16, 1, 16, 16, 0, 0, b"Wanted")
            data += repair.TOC_ENTRY.pack(-2, 1, 16, 16, 0, 0, b"Invalid")
            (root / "H.Misc.toc").write_bytes(data)
            (root / "H.Other.toc").write_bytes(data[:8 + repair.TOC_ENTRY.size])
            for workers in (1, 2):
                with self.subTest(workers=workers), patch.object(repair, "CacheEntry", wraps=repair.CacheEntry) as create:
                    base = repair.BaseHeaderCache(root, {("0", "/Wanted")}, object(), workers=workers)
                    create.assert_called_once()
                    self.assertEqual(base.entries[("0", "/Wanted")].offset, 16)
                    self.assertIn("negative cache offset", base.scan_errors["0"][0])

    def test_parallel_base_matches_serial_across_batches_and_tocs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            digest = bytes(range(16))
            toc = struct.pack("<II", repair.TOC_MAGIC, 20)
            entries = []
            for index in range(260):
                name = f"Asset{index}"
                entries.append(repair.TOC_ENTRY.pack(index * 16, 1, 16, 16, 0, 0, name.encode()))
            (root / "H.Misc.toc").write_bytes(toc + b"".join(reversed(entries)))
            (root / "H.Misc.cache").write_bytes(digest * 260)
            (root / "H.Other.toc").write_bytes(toc + repair.TOC_ENTRY.pack(0, 1, 16, 16, 0, 0, b"Asset0"))
            (root / "H.Other.cache").write_bytes(bytes(16))
            assets = [self.asset(f"Asset{i}", digest if i % 2 else bytes(16)) for i in range(260)]
            assets.extend([self.asset("Asset0", digest), self.asset("Missing", digest)])
            keys = {(a.namespace, a.logical_path) for a in assets}
            with redirect_stdout(io.StringIO()):
                serial = repair.BaseHeaderCache(root, keys, object(), workers=1)
                parallel = repair.BaseHeaderCache(root, keys, object(), workers=4)
                expected = repair.classify_manifest_against_base(assets, serial)
                with patch.object(repair, "_read_cache_entry_from_stream",
                                  wraps=repair._read_cache_entry_from_stream) as read:
                    actual = repair.classify_manifest_against_base(assets, parallel, workers=4)
            self.assertEqual(actual, expected)
            self.assertEqual(parallel.entries, serial.entries)
            self.assertEqual(parallel.type_hint_errors, serial.type_hint_errors)
            self.assertEqual(parallel.read_errors, serial.read_errors)
            self.assertEqual(len(read.call_args_list), 261)
            offsets = [call.args[0].offset for call in read.call_args_list
                       if call.args[0].cache_path.name == "H.Misc.cache"]
            self.assertEqual(offsets, list(range(0, 260 * 16, 16)))
            self.assertIsNone(parallel._stream)

    def test_single_base_entries_and_duplicate_paths_keep_all_candidates(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            a, b, c = bytes([1]) * 16, bytes([2]) * 16, bytes([3]) * 16
            (root / "H.Misc.cache").write_bytes(a + b + c)
            toc = struct.pack("<II", repair.TOC_MAGIC, 20)
            toc += repair.TOC_ENTRY.pack(0, 1, 16, 16, 0, 0, b"A")
            toc += repair.TOC_ENTRY.pack(16, 1, 16, 16, 0, 0, b"A")
            toc += repair.TOC_ENTRY.pack(32, 1, 16, 16, 0, 0, b"B")
            (root / "H.Misc.toc").write_bytes(toc)
            assets = [self.asset("A", a), self.asset("A", b), self.asset("B", c)]
            base = repair.BaseHeaderCache(root, {("0", "/A"), ("0", "/B")}, object())
            self.assertIsInstance(base.entries[("0", "/B")], repair.CacheEntry)
            self.assertEqual(len(base.entries[("0", "/A")]), 2)
            with redirect_stdout(io.StringIO()):
                changed, unchanged, unknown, _ = repair.classify_manifest_against_base(assets, base)
            self.assertEqual((changed, unchanged, unknown), ([], 3, 0))

    def test_missing_base_archive_is_opened_only_once(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            toc = struct.pack("<II", repair.TOC_MAGIC, 20)
            toc += repair.TOC_ENTRY.pack(0, 1, 16, 16, 0, 0, b"A")
            toc += repair.TOC_ENTRY.pack(16, 1, 16, 16, 0, 0, b"B")
            (root / "H.Misc.toc").write_bytes(toc)
            base = repair.BaseHeaderCache(root, {("0", "/A"), ("0", "/B")}, object())
            assets = [self.asset("A", bytes(16)), self.asset("B", bytes(16))]
            with patch.object(Path, "open", side_effect=FileNotFoundError("missing")) as opened, \
                    redirect_stdout(io.StringIO()):
                changed, unchanged, unknown, hints = repair.classify_manifest_against_base(assets, base)
            opened.assert_called_once()
            self.assertEqual((changed, unchanged, unknown, hints), ([], 0, 2, {}))

    def test_conflicting_locale_types_do_not_resurface_as_group_hint(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            digest = bytes(range(16))
            toc = struct.pack("<II", repair.TOC_MAGIC, 20)
            def header(type_id):
                return digest + struct.pack("<III", 0, 0, type_id)
            for locale, ids in (("en", (0x44, 0x45)), ("de", (0x44,))):
                path = root / f"H.Misc_{locale}.toc"
                path.write_bytes(toc + b"".join(
                    repair.TOC_ENTRY.pack(i * 28, 1, 28, 28, 0, 0, b"A")
                    for i in range(len(ids))
                ))
                path.with_suffix(".cache").write_bytes(b"".join(header(t) for t in ids))
            assets = [repair.ManifestAsset(f"0_{locale}", "packed", "/A", digest, 0)
                      for locale in ("en", "de", "ja")]
            keys = {(asset.namespace, asset.logical_path) for asset in assets}
            for workers in (1, 4):
                with self.subTest(workers=workers), redirect_stdout(io.StringIO()):
                    base = repair.BaseHeaderCache(root, keys, object(), workers=workers)
                    changed, unchanged, unknown, hints = repair.classify_manifest_against_base(
                        assets, base, workers=workers
                    )
                    self.assertEqual((changed, unchanged, unknown), ([assets[2]], 2, 0))
                    self.assertEqual(hints, {("0_en", "/A"): None, ("0_de", "/A"): 0x44})
                    self.assertEqual(repair._group_namespace_type_hints(hints, {("0", "/A")}), {})

    def test_archive_access_error_is_not_retried_for_every_entry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            toc = struct.pack("<II", repair.TOC_MAGIC, 20)
            toc += repair.TOC_ENTRY.pack(0, 1, 16, 16, 0, 0, b"A")
            toc += repair.TOC_ENTRY.pack(16, 1, 16, 16, 0, 0, b"B")
            (root / "H.Misc.toc").write_bytes(toc)
            assets = [self.asset("A", bytes(16)), self.asset("B", bytes(16))]
            for workers in (1, 4):
                base = repair.BaseHeaderCache(root, {("0", "/A"), ("0", "/B")}, object(), workers=workers)
                with patch.object(Path, "open", side_effect=PermissionError("denied")) as opened, \
                        redirect_stdout(io.StringIO()):
                    result = repair.classify_manifest_against_base(assets, base, workers=workers)
                opened.assert_called_once()
                self.assertEqual(result, ([], 0, 2, {}))

    def test_entry_read_error_does_not_mark_entire_archive_unreadable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            toc = struct.pack("<II", repair.TOC_MAGIC, 20)
            toc += repair.TOC_ENTRY.pack(0, 1, 16, 16, 0, 0, b"A")
            toc += repair.TOC_ENTRY.pack(16, 1, 16, 16, 0, 0, b"B")
            (root / "H.Misc.toc").write_bytes(toc)
            (root / "H.Misc.cache").write_bytes(bytes(32))
            assets = [self.asset("A", bytes(16)), self.asset("B", bytes(16))]
            for workers in (1, 4):
                base = repair.BaseHeaderCache(root, {("0", "/A"), ("0", "/B")}, object(), workers=workers)
                with patch.object(repair, "_read_cache_entry_from_stream",
                                  side_effect=[OSError("read failed"), bytes(16)]) as read, \
                        redirect_stdout(io.StringIO()):
                    result = repair.classify_manifest_against_base(assets, base, workers=workers)
                self.assertEqual(read.call_count, 2)
                self.assertEqual(result, ([], 1, 1, {}))

    def test_large_uncompressed_base_headers_read_only_required_prefix(self):
        digest = bytes(range(16))
        length = 128 * 1024
        short = digest + struct.pack("<III", 0, 0, 0x44)
        long = digest + struct.pack("<II", 0, 6000) + bytes(6000) + b"\0" + struct.pack("<I", 0x45)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "H.Misc.cache").write_bytes(short.ljust(length, b"\0") + long.ljust(length, b"\0"))
            toc = struct.pack("<II", repair.TOC_MAGIC, 20)
            toc += repair.TOC_ENTRY.pack(0, 1, length, length, 0, 0, b"A")
            toc += repair.TOC_ENTRY.pack(length, 1, length, length, 0, 0, b"B")
            toc += repair.TOC_ENTRY.pack(length * 2, 1, length, length, 0, 0, b"Truncated")
            (root / "H.Misc.toc").write_bytes(toc)
            assets = [self.asset(name, digest) for name in ("A", "B", "Truncated")]
            for workers in (1, 4):
                base = repair.BaseHeaderCache(root, {(a.namespace, a.logical_path) for a in assets},
                                              object(), workers=workers)
                with patch.object(repair, "_read_cache_entry_from_stream",
                                  wraps=repair._read_cache_entry_from_stream) as read, redirect_stdout(io.StringIO()):
                    result = repair.classify_manifest_against_base(assets, base, workers=workers)
                self.assertEqual(result, ([], 2, 1, {("0", "/A"): 0x44, ("0", "/B"): 0x45}))
                calls = [(call.args[0].logical_path, call.kwargs.get("max_bytes")) for call in read.call_args_list]
                self.assertEqual(calls, [
                    ("/A", repair._BASE_HEADER_PREFIX_BYTES),
                    ("/B", repair._BASE_HEADER_PREFIX_BYTES),
                    ("/B", None),
                    ("/Truncated", repair._BASE_HEADER_PREFIX_BYTES),
                ])

    def test_partial_toc_does_not_prove_changed_or_new(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            digest = bytes([1]) * 16
            (root / "H.Misc.cache").write_bytes(digest)
            toc = struct.pack("<II", repair.TOC_MAGIC, 20)
            toc += repair.TOC_ENTRY.pack(0, 1, 16, 16, 0, 0, b"A")
            toc += repair.TOC_ENTRY.pack(0, 1, 16, 16, 0, 999, b"Broken")
            (root / "H.Misc.toc").write_bytes(toc)
            assets = [self.asset("A", digest), self.asset("A", bytes(16)),
                      self.asset("Missing", bytes(16))]
            for workers in (1, 4):
                base = repair.BaseHeaderCache(root, {("0", "/A"), ("0", "/Missing")}, object(), workers=workers)
                with redirect_stdout(io.StringIO()):
                    changed, unchanged, unknown, hints = repair.classify_manifest_against_base(
                        assets, base, workers=workers
                    )
                self.assertEqual(changed, [])
                self.assertEqual((unchanged, unknown, hints), (1, 2, {}))

class TypeEvidenceTests(unittest.TestCase):
    @staticmethod
    def _observation(namespace: str, type_id: int) -> repair.ObservedObject:
        return repair.ObservedObject(
            namespace=namespace,
            logical_path="/Languages.bin",
            type_id=type_id,
            expected_hash=f"hash-{namespace}-{type_id}",
            path=Path(namespace) / "Languages.bin",
        )

    def test_same_path_namespace_group_evidence_resolves_language_root_asset(self) -> None:
        observations = [
            self._observation("0_en", 0x44),
            self._observation("0_de", 0x44),
        ]
        with redirect_stdout(io.StringIO()):
            evidence = repair.build_patch_type_evidence(observations, None, None)
        resolver = repair.TypeResolver(None, None, evidence)

        self.assertEqual(
            resolver.resolve_patch("0_ja", "/Languages.bin"),
            (0x44, "patch-local same-path namespace-group evidence"),
        )

        conflicting = [
            self._observation("0_en", 0x44),
            self._observation("0_de", 0x45),
        ]
        with redirect_stdout(io.StringIO()):
            conflicting_evidence = repair.build_patch_type_evidence(conflicting, None, None)
        conflicting_resolver = repair.TypeResolver(None, None, conflicting_evidence)
        self.assertEqual(
            conflicting_resolver.resolve_patch("0_ja", "/Languages.bin"),
            (None, None),
        )

    def test_consensus_keeps_conflicts_ambiguous_after_repeated_votes(self) -> None:
        first = self._observation("0_en", 0x44)
        second = self._observation("0_en", 0x45)
        # Exact object identity is shared despite the different type.
        second = repair.ObservedObject(
            first.namespace, first.logical_path, second.type_id, first.expected_hash, second.path
        )
        with redirect_stdout(io.StringIO()):
            evidence = repair.build_patch_type_evidence([first, second, first], None, None)
        self.assertNotIn((first.namespace, first.logical_path), evidence.exact_types)
        self.assertNotIn(("0", first.logical_path), evidence.group_exact_types)
        self.assertNotIn((first.namespace, first.logical_path, first.expected_hash), evidence.exact_objects)

    def test_indexed_exe_patterns_keep_longest_match_and_dx_isolation(self) -> None:
        tables = repair.ExeTypeTables(
            extension_rows=[
                repair.TypePatternRow(0x10, (".bin",), ""),
                repair.TypePatternRow(0x20, ("_dx.bin",), "DX11"),
                repair.TypePatternRow(0x30, ("_dx.bin",), "DX12"),
                repair.TypePatternRow(0x40, ("_amb.bin",), ""),
                repair.TypePatternRow(0x41, ("_AMB.BIN",), ""),
            ],
            native_types={},
        )
        resolver = repair.TypeResolver(tables, None, None)
        self.assertEqual(resolver.resolve_current("/Lotus/Test_DX.BIN", "9")[0], 0x20)
        self.assertEqual(resolver.resolve_current("/Lotus/Test_DX.BIN", "A")[0], 0x30)
        self.assertEqual(resolver.resolve_current("/Lotus/Test_DX.BIN", "0")[0], 0x10)
        self.assertEqual(resolver.resolve_current("/Lotus/Test_AMB.BIN", "0"), (None, None))

    def test_group_hint_filter_preserves_language_consensus(self) -> None:
        hints = {
            ("0_en", "/A"): 0x44, ("0_de", "/A"): 0x45,
            ("0_en", "/B"): 0x33, ("0_de", "/B"): 0x33,
            ("0_en", "/C"): 0x22,
        }
        self.assertEqual(repair._group_namespace_type_hints(hints, {("0", "/A"), ("0", "/B")}),
                         {("0", "/B"): 0x33})

    def test_base_namespace_group_hint_repairs_missing_language_root_asset(self) -> None:
        hints = {
            ("0_en", "/Languages.bin"): 0x44,
            ("0_de", "/Languages.bin"): 0x44,
        }
        grouped = repair._group_namespace_type_hints(hints)
        self.assertEqual(grouped[("0", "/Languages.bin")], 0x44)
        self.assertNotIn(
            ("0", "/Languages.bin"),
            repair._group_namespace_type_hints(
                {
                    ("0_en", "/Languages.bin"): 0x44,
                    ("0_de", "/Languages.bin"): 0x45,
                }
            ),
        )

        asset = repair.ManifestAsset(
            namespace="0_ja",
            section="service",
            logical_path="/Languages.bin",
            manifest_hash=bytes(range(16)),
            info=0,
        )
        resolver = repair.TypeResolver(None, None, None)
        with tempfile.TemporaryDirectory() as temp, patch.object(
            repair,
            "repair_object",
            return_value=("downloaded", "CDN", 200),
        ) as downloader:
            content_root = Path(temp)
            status, detail, name, http_status = repair.repair_manifest_asset(
                asset,
                content_root=content_root,
                source_content_root=content_root,
                oodle=object(),
                resolver=resolver,
                label="Completion",
                base_group_type_hint=grouped[("0", "/Languages.bin")],
            )

        expected_name = repair.cache_name(
            "/Languages.bin", 0x44, asset.hash_b64, "0_ja"
        )
        self.assertEqual((status, name, http_status), ("downloaded", expected_name, 200))
        self.assertIn("namespace-group CommonHeader type hint", detail or "")
        downloader.assert_called_once()
        self.assertEqual(downloader.call_args.kwargs["content_root"], content_root)
        self.assertEqual(downloader.call_args.kwargs["name"], expected_name)
        self.assertEqual(downloader.call_args.kwargs["expected_hash"], asset.hash_b64)
        self.assertEqual(downloader.call_args.kwargs["label"], "Completion")

    def test_dx_namespace_type_evidence_stays_isolated(self) -> None:
        path = "/Lotus/Shader/Example.bin"
        observations = [
            repair.ObservedObject(
                namespace="9",
                logical_path=path,
                type_id=0x91,
                expected_hash="dx11",
                path=Path("9") / "Example.bin",
            ),
            repair.ObservedObject(
                namespace="A",
                logical_path=path,
                type_id=0xA1,
                expected_hash="dx12",
                path=Path("A") / "Example.bin",
            ),
        ]
        with redirect_stdout(io.StringIO()):
            evidence = repair.build_patch_type_evidence(observations, None, None)
        resolver = repair.TypeResolver(None, None, evidence)

        self.assertEqual(resolver.resolve_patch("9", path)[0], 0x91)
        self.assertEqual(resolver.resolve_patch("A", path)[0], 0xA1)
        self.assertEqual(repair._namespace_group("9"), "9")
        self.assertEqual(repair._namespace_group("A"), "A")

    def test_base_package_namespace_maps_dx_variants(self) -> None:
        self.assertEqual(repair._cache_namespace_from_package("H.ShaderDx11"), "9")
        self.assertEqual(
            repair._cache_namespace_from_package("H.ShaderPermutationDx12"), "A"
        )
        self.assertEqual(repair._cache_namespace_from_package("H.Misc_en"), "0_en")

class OptionalExeExtractionTests(unittest.TestCase):
    def test_exe_branches_overlap_with_independent_evaluator_state(self):
        extractor = repair._WarframeTypeExtractor.__new__(repair._WarframeTypeExtractor)
        extractor.capstone = Mock()
        extractor.md = object()
        extractor.img = b"shared image"
        extractor._getter_results = {1: 2}
        extractor._factory_vtables = {3: 4}
        barrier = threading.Barrier(2, timeout=3)

        def rows(instance):
            self.assertIs(instance, extractor)
            barrier.wait()
            return []

        def types(instance):
            self.assertIsNot(instance, extractor)
            self.assertIs(instance.img, extractor.img)
            self.assertIsNot(instance.md, extractor.md)
            self.assertEqual(instance._getter_results, {})
            self.assertEqual(instance._factory_vtables, {})
            barrier.wait()
            return {}

        with patch.object(repair._WarframeTypeExtractor, "extension_rows", rows), \
                patch.object(repair._WarframeTypeExtractor, "native_types", types):
            self.assertEqual(extractor.extract(4), repair.ExeTypeTables([], {}))

    def test_unexpected_extractor_exception_is_normalized(self) -> None:
        class BrokenExtractor:
            def __init__(self, _path: Path):
                pass

            def extract(self):
                raise IndexError("new executable pattern")

        exe = Path("Warframe.x64.exe")
        with patch.object(repair, "_WarframeTypeExtractor", BrokenExtractor):
            with self.assertRaises(repair.RepairError) as caught:
                repair.extract_type_tables_from_exe(exe)

        self.assertIn("Unexpected Warframe executable analysis failure", str(caught.exception))
        self.assertIn("new executable pattern", str(caught.exception))

    def test_existing_repair_error_is_preserved(self) -> None:
        class ExpectedFailureExtractor:
            def __init__(self, _path: Path):
                raise repair.RepairError("known extractor failure")

        with patch.object(repair, "_WarframeTypeExtractor", ExpectedFailureExtractor):
            with self.assertRaisesRegex(repair.RepairError, "known extractor failure"):
                repair.extract_type_tables_from_exe(Path("Warframe.x64.exe"))

class ParallelOodleTests(unittest.TestCase):
    def test_native_input_buffers_preserve_embedded_nuls_without_copy(self):
        decoder = repair.Oodle()
        decoder._library = Mock()

        def decompress(source, input_len, destination, output_len, *_):
            self.assertEqual(ctypes.string_at(source, input_len), b"\x8c\0A")
            ctypes.memmove(destination, b"DATA", output_len)
            return output_len

        decoder._library.OodleLZ_Decompress.side_effect = decompress
        for compressed in (b"\x8c\0A", bytearray(b"\x8c\0A")):
            with self.subTest(data_type=type(compressed)), patch.object(
                repair.ctypes, "create_string_buffer", wraps=ctypes.create_string_buffer
            ) as allocate:
                self.assertEqual(decoder.decompress(compressed, 4), b"DATA")
                allocate.assert_called_once_with(4)

    def test_independent_decode_calls_can_overlap_when_enabled(self):
        decoder = repair.Oodle(parallel=True)
        barrier = threading.Barrier(2, timeout=3)

        def fake_decode(data, size):
            barrier.wait()
            return data * size, size

        with patch.object(decoder, "_decompress_call", side_effect=fake_decode):
            with repair.ThreadPoolExecutor(max_workers=2) as pool:
                a = pool.submit(decoder.decompress, b"A", 4)
                b = pool.submit(decoder.decompress, b"B", 3)
                self.assertEqual(a.result(timeout=5), b"AAAA")
                self.assertEqual(b.result(timeout=5), b"BBB")

    def test_default_decoder_serializes_calls(self):
        decoder = repair.Oodle()
        active = 0
        peak = 0
        lock = threading.Lock()

        def fake_decode(data, size):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.01)
            with lock:
                active -= 1
            return data * size, size

        with patch.object(decoder, "_decompress_call", side_effect=fake_decode):
            with repair.ThreadPoolExecutor(max_workers=4) as pool:
                self.assertEqual(list(pool.map(lambda i: decoder.decompress(b"A", i),
                                               range(1, 5))), [b"A", b"AA", b"AAA", b"AAAA"])
        self.assertEqual(peak, 1)

class TypeCacheTests(unittest.TestCase):
    def test_exact_executable_content_and_cache_corruption(self):
        tables = repair.ExeTypeTables((repair.TypePatternRow(0x20, (".bin",), ""),),
                                     {"/Lotus/Test": 0x44})
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            exe = root / "Warframe.x64.exe"
            cache = root / "types"
            exe.write_bytes(b"first")
            with patch.object(repair, "extract_type_tables_from_exe", return_value=tables) as extract:
                self.assertEqual(repair.cached_exe_type_tables(exe, cache), (tables, False))
                self.assertEqual(repair.cached_exe_type_tables(exe, cache), (tables, True))
                extract.assert_called_once_with(exe)
                next(cache.glob("*.json")).write_text("{broken", encoding="utf-8")
                self.assertEqual(repair.cached_exe_type_tables(exe, cache), (tables, False))
                exe.write_bytes(b"other")
                self.assertEqual(repair.cached_exe_type_tables(exe, cache), (tables, False))
                self.assertEqual(extract.call_count, 3)
                self.assertEqual(len(list(cache.glob("*.json"))), 2)

    def test_cache_identity_tracks_extractor_source_not_unrelated_repair_code(self):
        def source(extractor, unrelated):
            return (b"unrelated before\n# EXE type extraction cache scope\n" + extractor
                    + b"\n# End EXE type extraction cache scope\n" + unrelated)

        with tempfile.TemporaryDirectory() as temp:
            exe = Path(temp) / "Warframe.x64.exe"
            exe.write_bytes(b"identical executable")
            with patch.object(Path, "read_bytes", return_value=source(b"extractor v1", b"download v1")) as read:
                first = repair._type_cache_key(exe)
                read.return_value = source(b"extractor v1", b"download v2")
                self.assertEqual(first, repair._type_cache_key(exe))
                read.return_value = source(b"extractor v2", b"download v2")
                self.assertNotEqual(first, repair._type_cache_key(exe))

    def test_type_cache_write_failure_does_not_prevent_analysis(self):
        tables = repair.ExeTypeTables((), {"/Lotus/Test": 0x44})
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            exe = root / "Warframe.x64.exe"
            exe.write_bytes(b"fixture")
            cache = root / "not-directory"
            cache.write_bytes(b"blocked")
            with patch.object(repair, "extract_type_tables_from_exe", return_value=tables):
                self.assertEqual(repair.cached_exe_type_tables(exe, cache), (tables, False))

    def test_parent_chain_missing_cycles_and_depth(self):
        parents = {"a": "b", "b": "c", "c": "a", "self": "self"}
        self.assertEqual(repair._packages_parent_chain("missing", parents), [])
        self.assertEqual(repair._packages_parent_chain("self", parents), [])
        self.assertEqual(repair._packages_parent_chain("a", parents), ["b", "c"])
        self.assertEqual(repair._packages_parent_chain("a", parents, max_depth=1), ["b"])
        self.assertEqual(repair._packages_parent_chain("a", parents, max_depth=0), [])

    def test_native_basename_consensus_keeps_conflicts_ambiguous(self):
        tables = repair.ExeTypeTables((), {
            "/Z/Foo": 1, "/A/foo": 1, "/B/Bar": 2, "/C/bar": 3, "/D/BAR": 2,
        })
        self.assertEqual(repair.TypeResolver._build_unique_native_basename_map(tables),
                         {"foo": (1, "/A/foo")})

    def test_getter_cache_is_per_executable_and_platform(self):
        extractor = repair._WarframeTypeExtractor.__new__(repair._WarframeTypeExtractor)
        extractor._getter_results = {}
        with patch.object(extractor, "run", side_effect=lambda function, dl: function + dl) as run:
            self.assertEqual(extractor._run_getter(10, 0), 10)
            self.assertEqual(extractor._run_getter(10, 0), 10)
            self.assertEqual(extractor._run_getter(10, 5), 15)
            self.assertEqual(run.call_count, 2)

    def test_extension_getter_displacement_uses_mapped_image(self):
        extractor = repair._WarframeTypeExtractor.__new__(repair._WarframeTypeExtractor)
        extractor.base = 0x140000000
        image = bytearray(80)
        image[8:16] = b"\x48\x8d\x05" + struct.pack("<i", 32 - 15) + b"\xC3"
        struct.pack_into("<Q", image, 32, extractor.base + 64)
        image[64:69] = b".bin\x00"
        extractor.img = bytes(image)
        self.assertEqual(extractor.ext_list(8), [".bin"])
        self.assertEqual(extractor.ext_list(9), [])

class ManifestHeaderTests(unittest.TestCase):
    def test_supported_manifest_version_parses(self) -> None:
        header = empty_manifest(repair.SUPPORTED_MANIFEST_VERSION)
        with patch.object(
            repair,
            "_manifest_header_version",
            wraps=repair._manifest_header_version,
        ) as version_reader:
            self.assertEqual(list(repair.parse_manifest_header(header)), [])
        version_reader.assert_called_once_with(header)

    def test_unsupported_manifest_version_is_fatal(self) -> None:
        with self.assertRaises(repair.UnsupportedManifestVersionError):
            list(repair.parse_manifest_header(empty_manifest(15)))

    def test_manifest_parser_rejects_truncated_header(self) -> None:
        with self.assertRaises(repair.RepairError):
            list(repair.parse_manifest_header(b"\x00" * 19))

    def test_manifest_parser_requires_exact_payload_consumption(self) -> None:
        header = empty_manifest(repair.SUPPORTED_MANIFEST_VERSION) + b"\x00"
        with self.assertRaisesRegex(repair.RepairError, "Unexpected 1 trailing byte"):
            list(repair.parse_manifest_header(header))

    def test_invalid_manifest_rolls_back_only_its_own_entries(self):
        digest = bytes(range(16))
        name = b"/Example.bin"
        header = digest + struct.pack("<II", 14, 1)
        header += struct.pack("<I", len(name)) + name + digest + struct.pack("<I", 1)
        header += struct.pack("<II", 0, 0)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory = root / "0"
            directory.mkdir()
            manifests = []
            for family in ("Windows", "Windows_de", "Windows_en"):
                path = directory / f"B.Cache.{family}.bin!1_{repair.b64m_encode(digest)}"
                path.write_bytes(b"fixture")
                manifests.append((path, repair.MANIFEST_RE.fullmatch(path.name)))
            with patch.object(repair, "_read_manifest_header",
                              side_effect=[header, header + b"\x00", header]), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
                assets, failures = repair.collect_manifest_assets(manifests, object())
            self.assertIn("Unexpected 1 trailing byte", errors.getvalue())
            self.assertEqual(failures, 1)
            self.assertEqual([asset.namespace for asset in assets], ["0", "0_en"])
            self.assertEqual([asset.logical_path for asset in assets], ["/Example.bin"] * 2)

    def test_parallel_manifest_parsing_preserves_capture_order(self):
        digest = bytes(range(16))
        barrier = threading.Barrier(2, timeout=3)
        manifests = []
        for family in ("Windows", "Windows_de"):
            path = Path("0") / f"B.Cache.{family}.bin!E_{repair.b64m_encode(digest)}"
            manifests.append((path, repair.MANIFEST_RE.fullmatch(path.name)))

        def read(path, *_):
            barrier.wait()
            return single_service_manifest("/Example.bin", digest, 1)

        with patch.object(repair, "_read_manifest_header", side_effect=read), redirect_stdout(io.StringIO()):
            assets, failures = repair.collect_manifest_assets(manifests, object(), workers=2)
        self.assertEqual(failures, 0)
        self.assertEqual([asset.namespace for asset in assets], ["0", "0_de"])

    def test_collect_manifest_assets_propagates_unsupported_version(self) -> None:
        class DummyOodle:
            pass

        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp)
            digest = bytes(range(16))
            directory = content_root / "0"
            directory.mkdir()
            name = f"B.Cache.Windows.bin!1_{repair.b64m_encode(digest)}"
            (directory / name).write_bytes(b"fixture")
            manifests = repair.manifest_files(content_root)
            with patch.object(
                repair,
                "shcc_header_and_hash",
                return_value=(empty_manifest(15), digest),
            ), redirect_stdout(io.StringIO()):
                with patch.object(repair, "repair_object") as recover:
                    with self.assertRaises(repair.UnsupportedManifestVersionError):
                        repair.collect_manifest_assets(manifests, DummyOodle(), recover_invalid=True)
                    recover.assert_not_called()

    def test_corrupt_manifest_recovered_only_with_verified_target(self) -> None:
        digest = bytes(range(16))
        name = f"B.Cache.Windows.bin!E_{repair.b64m_encode(digest)}"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory = root / "0"
            directory.mkdir()
            path = directory / name
            path.write_bytes(b"bad")
            manifests = repair.manifest_files(root)
            header = digest + struct.pack("<IIII", 14, 0, 0, 0)
            chunk = struct.pack("<BII", 0, len(header), len(header)) + header
            body = repair.SHCC_PREAMBLE + chunk + b"\x52"
            valid = body + struct.pack("<I", repair.crc32c(body))

            def fake_repair(**kwargs):
                self.assertEqual(kwargs["content_root"], root)
                self.assertEqual(kwargs["name"], "0/" + name)
                self.assertEqual(kwargs["expected_hash"], repair.b64m_encode(digest))
                self.assertEqual(kwargs["invalid_exact"][0], path)
                path.write_bytes(valid)
                return "repaired", "CDN", 200

            with patch.object(repair, "repair_object", side_effect=fake_repair) as recover, \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(repair.collect_manifest_assets(manifests, object()), ([], 1))
                self.assertIn("Not an SHCC object", errors.getvalue())
                recover.assert_not_called()
                self.assertEqual(repair.collect_manifest_assets(
                    manifests, object(), recover_invalid=True), ([], 0))
                recover.assert_called_once()

    def test_u44_v14_sanitized_real_manifest_fixture(self) -> None:
        header = base64.b64decode(U44_V14_DE_MANIFEST_SANITIZED_B64)
        rows = list(repair.parse_manifest_header(header))

        self.assertEqual(repair._manifest_header_version(header), 14)
        self.assertEqual(len(rows), 29)
        self.assertEqual(sum(section == "service" for section, _, _, _ in rows), 1)
        self.assertEqual(sum(section == "packed" for section, _, _, _ in rows), 28)
        self.assertEqual(sum(section == "stripped" for section, _, _, _ in rows), 0)
        self.assertEqual(rows[0][0:2], ("service", "/Languages.bin"))
        self.assertEqual(rows[0][3], 0x2052216E)
        self.assertIn(
            "/Lotus/Interface/Icons/Markers/NorthMarker_en.png",
            {path for _, path, _, _ in rows},
        )

    def test_manifest_info_uses_29_bit_cdn_size(self) -> None:
        asset = repair.ManifestAsset(
            namespace="0",
            section="service",
            logical_path="/Packages.bin",
            manifest_hash=bytes(range(16)),
            info=0x2150EF7E,
        )
        self.assertEqual(asset.cdn_size, 22_081_406)
        self.assertGreater(asset.cdn_size, 0xFFFFFF)

        # U43 /Lotus/Videos/ShrinesIntro.bk2 proves bit 28 belongs to
        # the size, not the cache-membership flags. Its H+F cache payloads
        # are 134 + 273,051,336 bytes and the observed direct-container
        # overhead for these VideoTexture objects is 40 bytes:
        # 134 + 273,051,336 + 40 = 273,051,510 = 0x10466F76.
        large = repair.ManifestAsset(
            namespace="0",
            section="packed",
            logical_path="/Lotus/Videos/ShrinesIntro.bk2",
            manifest_hash=bytes(range(16)),
            info=0xB0466F76,
        )
        self.assertEqual(large.cdn_size, 273_051_510)
        self.assertEqual(large.cdn_size, 0x10466F76)
        self.assertGreater(large.cdn_size, 0x0FFFFFFF)

    def test_u44_language_manifest_owner_controls_namespace_and_summary_version(self) -> None:
        header = base64.b64decode(U44_V14_DE_MANIFEST_SANITIZED_B64)
        digest = bytes(range(16))

        for suffix in ("de", "xx"):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as temp:
                name = f"B.Cache.Windows_{suffix}.bin!E_{repair.b64m_encode(digest)}"
                path = Path(temp) / name
                path.write_bytes(b"fixture")
                match = repair.MANIFEST_RE.fullmatch(name)
                self.assertIsNotNone(match)
                output = io.StringIO()

                with patch.object(
                    repair,
                    "shcc_header_and_hash",
                    return_value=(header, digest),
                ), redirect_stdout(output):
                    assets, failures = repair.collect_manifest_assets([(path, match)], object())

                self.assertEqual(failures, 0)
                self.assertEqual(len(assets), 29)
                self.assertTrue(all(asset.namespace == f"0_{suffix}" for asset in assets))
                north_marker = next(
                    asset
                    for asset in assets
                    if asset.logical_path.endswith("/NorthMarker_en.png")
                )
                self.assertEqual(north_marker.namespace, f"0_{suffix}")
                self.assertIn(
                    "[Manifest] v14 | Sections: service: 1 | packed: 28 | stripped: 0",
                    output.getvalue(),
                )

    def test_voiceover_filename_remains_in_owning_language_namespace(self) -> None:
        digest = bytes(range(16))
        target_hash = bytes(range(16, 32))
        logical_path = "/Lotus/Sounds/Dialog/SyntheticLine_en.wav"
        header = single_service_manifest(logical_path, target_hash, 0x60012345)
        name = f"B.Cache.Windows_zh.bin!E_{repair.b64m_encode(digest)}"
        match = repair.MANIFEST_RE.fullmatch(name)
        self.assertIsNotNone(match)

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / name
            path.write_bytes(b"fixture")
            with patch.object(
                repair,
                "shcc_header_and_hash",
                return_value=(header, digest),
            ), redirect_stdout(io.StringIO()):
                assets, failures = repair.collect_manifest_assets([(path, match)], object())

        self.assertEqual(failures, 0)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0].logical_path, logical_path)
        self.assertEqual(assets[0].namespace, "0_zh")

    def test_collect_manifest_assets_keeps_truncated_header_as_per_manifest_failure(self) -> None:
        digest = bytes(range(16))
        name = f"B.Cache.Windows.bin!E_{repair.b64m_encode(digest)}"
        match = repair.MANIFEST_RE.fullmatch(name)
        self.assertIsNotNone(match)

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / name
            path.write_bytes(b"fixture")
            with patch.object(
                repair,
                "shcc_header_and_hash",
                return_value=(b"\x00" * 16, digest),
            ), patch.object(repair, "print_error") as error_printer, redirect_stdout(io.StringIO()):
                assets, failures = repair.collect_manifest_assets([(path, match)], object())

        self.assertEqual(assets, [])
        self.assertEqual(failures, 1)
        error_printer.assert_called_once()
        self.assertIn("Could not parse cache manifest", error_printer.call_args.args[0])

    def test_manifest_filename_grammar_accepts_only_supported_family_shapes(self) -> None:
        digest = repair.b64m_encode(bytes(range(16)))
        valid = (
            f"B.Cache.Windows.bin!E_{digest}",
            f"B.Cache.Windows_de.bin!E_{digest}",
            f"B.Cache.Windows_xx.bin!E_{digest}",
            f"B.Cache.Windows_en2.bin!E_{digest}",
            f"B.Cache.Dx11.bin!E_{digest}",
            f"B.Cache.Dx12.bin!E_{digest}",
        )
        invalid = (
            f"B.Cache.Windowsfoo.bin!E_{digest}",
            f"B.Cache.Windows_.bin!E_{digest}",
            f"B.Cache.Windows__xx.bin!E_{digest}",
            f"B.Cache.Windows_ä.bin!E_{digest}",
            f"B.Cache.Dx11_de.bin!E_{digest}",
            f"B.Cache.Dx12_xx.bin!E_{digest}",
        )

        for name in valid:
            with self.subTest(name=name):
                self.assertIsNotNone(repair.MANIFEST_RE.fullmatch(name))
        for name in invalid:
            with self.subTest(name=name):
                self.assertIsNone(repair.MANIFEST_RE.fullmatch(name))

    def test_duplicate_same_family_target_manifests_are_fatal(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp)
            directory = content_root / "0"
            directory.mkdir()
            first_hash = repair.b64m_encode(bytes(range(16)))
            second_hash = repair.b64m_encode(bytes(range(16, 32)))
            (directory / f"B.Cache.Windows_de.bin!E_{first_hash}").write_bytes(b"first")
            (directory / f"B.Cache.Windows_de.bin!E_{second_hash}").write_bytes(b"second")

            with self.assertRaisesRegex(
                repair.RepairError,
                "Multiple target manifests were found for the same cache family",
            ):
                repair.manifest_files(content_root)

class HCacheCompletionTests(unittest.TestCase):
    @staticmethod
    def _header(entries: list[tuple[str, bytes]], version: int = 13) -> bytes:
        data = bytearray(20)
        struct.pack_into("<I", data, 16, version)
        # Real H.Cache.bin manifests include an empty leading group before the
        # populated path/hash group.
        data.extend(struct.pack("<I", 0))
        data.extend(struct.pack("<I", len(entries)))
        for logical_path, target_hash in entries:
            raw_path = logical_path.encode("utf-8")
            data.extend(struct.pack("<I", len(raw_path)))
            data.extend(raw_path)
            data.extend(target_hash)
            data.extend(b"\x00\x00\x00\x00")
        return bytes(data)

    @staticmethod
    def _manifest(name: str):
        match = repair.MANIFEST_RE.fullmatch(name)
        if match is None:
            raise AssertionError(f"invalid test manifest name: {name}")
        return Path(name), match

    @classmethod
    def _h_cache_object(cls, entries: list[tuple[str, bytes]], version: int = 13) -> bytes:
        header = bytearray(cls._header(entries, version=version))
        embedded = repair.hashlib.md5(repair.SHCC_PREAMBLE + header[16:]).digest()
        header[:16] = embedded
        chunk = bytes((0,)) + struct.pack("<II", len(header), len(header)) + bytes(header)
        trailer = bytes.fromhex("00 FF FF FF FF 00 00 00 00 00 FF FF FF FF 00 00 00 00")
        body = repair.SHCC_PREAMBLE + chunk + trailer + b"\x52"
        return body + struct.pack("<I", repair.crc32c(body))

    def test_h_cache_origin_url_uses_manifest_type_and_sentinel_hash(self) -> None:
        self.assertEqual(
            repair._h_cache_origin_url(0xE),
            "https://origin.warframe.com/origin/00000000/0/H.Cache.bin!E_---------------------w",
        )

    def test_official_h_cache_accepts_only_known_empty_slots(self) -> None:
        digest = bytes(range(16))
        data = self._h_cache_object([("/B.Cache.Windows.bin", digest)])
        index = repair._decode_h_cache_object(data, object(), progress_name="H.Cache")
        self.assertEqual(index.entries["/B.Cache.Windows.bin"], digest)
        for offset in (-23, -18, -6):
            with self.subTest(offset=offset):
                body = bytearray(data[:-4])
                body[offset + 4] ^= 1
                invalid = body + struct.pack("<I", repair.crc32c(body))
                with self.assertRaisesRegex(repair.RepairError, "unexpected trailing data"):
                    repair._decode_h_cache_object(invalid, object(), progress_name="H.Cache")
        with self.assertRaisesRegex(repair.RepairError, "CRC32C mismatch"):
            repair._decode_h_cache_object(data[:-1] + bytes([data[-1] ^ 1]),
                                          object(), progress_name="H.Cache")

    def test_official_h_cache_fallback_uses_detected_type_and_checks_target(self) -> None:
        digest = bytes(range(16))
        for manifest_type in ("D", "E"):
            with self.subTest(manifest_type=manifest_type), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                directory = root / "0"
                directory.mkdir()
                manifest = directory / f"B.Cache.Windows.bin!{manifest_type}_{repair.b64m_encode(digest)}"
                manifest.write_bytes(b"fixture")
                captured = repair.manifest_files(root)
                name = f"H.Cache.bin!{manifest_type}_---------------------w"
                local = directory / name
                local.write_bytes(b"invalid")
                data = self._h_cache_object([("/B.Cache.Windows.bin", digest)])
                with patch.object(repair, "_curl_download_bytes", return_value=(data, 200)) as download, \
                        redirect_stdout(io.StringIO()) as console:
                    result = repair.complete_target_manifests_from_h_cache(root, captured, object())
                url = f"https://origin.warframe.com/origin/00000000/0/{name}"
                download.assert_called_once_with(url, name, max_bytes=repair.H_CACHE_MAX_RESPONSE_BYTES)
                self.assertIn(url, console.getvalue())
                self.assertEqual(result.state, "verified-complete")
                self.assertEqual(local.read_bytes(), data)
                with patch.object(repair, "_curl_download_bytes") as download, redirect_stdout(io.StringIO()):
                    result = repair.complete_target_manifests_from_h_cache(root, captured, object())
                download.assert_not_called()
                self.assertEqual(result.state, "verified-complete")

                # A valid official response for another target must not overwrite
                # captured data or enable missing-manifest recovery.
                local.write_bytes(b"invalid")
                wrong = self._h_cache_object([("/B.Cache.Windows.bin", bytes(16))])
                with patch.object(repair, "_curl_download_bytes", return_value=(wrong, 200)), \
                        redirect_stdout(io.StringIO()):
                    result = repair.complete_target_manifests_from_h_cache(root, captured, object())
                self.assertEqual(result.state, "unverified")
                self.assertEqual(local.read_bytes(), b"invalid")

    def test_h_cache_parser_exposes_supported_b_cache_families(self) -> None:
        windows = bytes(range(16))
        german = bytes(range(16, 32))
        other = bytes(range(32, 48))
        index = repair.parse_h_cache_header(
            self._header(
                [
                    ("/B.Cache.Windows.bin", windows),
                    ("/B.Cache.Windows_de.bin", german),
                    ("/Unrelated.bin", other),
                ]
            )
        )

        self.assertEqual(index.version, 13)
        self.assertEqual(index.entries["/B.Cache.Windows.bin"], windows)
        families = repair._h_cache_b_cache_entries(index)
        self.assertEqual(len(families), 2)
        self.assertEqual(families[("Windows", None)], ("/B.Cache.Windows.bin", windows))
        self.assertEqual(families[("Windows", "_de")], ("/B.Cache.Windows_de.bin", german))

    def test_h_cache_rejects_unknown_b_cache_family(self) -> None:
        index = repair.HCacheIndex(
            version=13,
            entries={"/B.Cache.Vulkan.bin": bytes(range(16))},
        )
        with self.assertRaisesRegex(repair.RepairError, "Unsupported B.Cache family"):
            repair._h_cache_b_cache_entries(index)

    def test_h_cache_target_match_requires_every_captured_manifest_hash(self) -> None:
        spanish = bytes(range(16))
        german = bytes(range(16, 32))
        spanish_name = f"B.Cache.Windows_es.bin!E_{repair.b64m_encode(spanish)}"
        manifests = [self._manifest(spanish_name)]
        matching = repair.HCacheIndex(
            version=13,
            entries={
                "/B.Cache.Windows_es.bin": spanish,
                "/B.Cache.Windows_de.bin": german,
            },
        )

        matches, reason, count = repair._h_cache_matches_captured(matching, manifests)
        self.assertTrue(matches)
        self.assertEqual(reason, "")
        self.assertEqual(count, 1)

        mismatched = repair.HCacheIndex(
            version=13,
            entries={"/B.Cache.Windows_es.bin": german},
        )
        matches, reason, count = repair._h_cache_matches_captured(mismatched, manifests)
        self.assertFalse(matches)
        self.assertEqual(count, 0)
        self.assertIn("hash differs", reason)

    def test_h_cache_decoded_size_limit_prevents_oversized_decompression(self):
        body = repair.SHCC_PREAMBLE + struct.pack("<BII", 2, repair.H_CACHE_MAX_RESPONSE_BYTES + 1, 1)
        body += b"\0\x52"
        data = body + struct.pack("<I", repair.crc32c(body))
        decoder = Mock()
        with self.assertRaisesRegex(repair.RepairError, "decoded header exceeds safe size limit"):
            repair._decode_h_cache_object(data, decoder, progress_name="H.Cache")
        decoder.decompress.assert_not_called()

    def test_h_cache_object_requires_valid_embedded_self_hash(self) -> None:
        header = bytearray(self._header([("/B.Cache.Windows.bin", bytes(range(16)))]))
        embedded = repair.hashlib.md5(repair.SHCC_PREAMBLE + header[16:]).digest()
        header[:16] = embedded
        chunk = bytes((0,)) + struct.pack("<II", len(header), len(header)) + bytes(header)
        body = repair.SHCC_PREAMBLE + chunk + b"\x52"
        data = body + struct.pack("<I", repair.crc32c(body))

        index = repair._decode_h_cache_object(data, object(), progress_name="H.Cache")
        self.assertEqual(index.version, 13)

        corrupted_header = bytearray(header)
        corrupted_header[-1] ^= 0x01
        chunk = bytes((0,)) + struct.pack(
            "<II", len(corrupted_header), len(corrupted_header)
        ) + bytes(corrupted_header)
        body = repair.SHCC_PREAMBLE + chunk + b"\x52"
        corrupted = body + struct.pack("<I", repair.crc32c(body))
        with self.assertRaisesRegex(repair.RepairError, "embedded object hash"):
            repair._decode_h_cache_object(corrupted, object(), progress_name="H.Cache")

    def test_h_cache_completion_recovers_missing_manifest_objects(self) -> None:
        spanish = bytes(range(16))
        german = bytes(range(16, 32))
        dx11 = bytes(range(32, 48))
        dx12 = bytes(range(48, 64))
        index = repair.HCacheIndex(
            version=13,
            entries={
                "/B.Cache.Windows_es.bin": spanish,
                "/B.Cache.Windows_de.bin": german,
                "/B.Cache.Dx11.bin": dx11,
                "/B.Cache.Dx12.bin": dx12,
            },
        )

        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp)
            directory = content_root / "0"
            directory.mkdir()
            spanish_name = f"B.Cache.Windows_es.bin!E_{repair.b64m_encode(spanish)}"
            (directory / spanish_name).write_bytes(b"existing")
            manifests = repair.manifest_files(content_root)
            recovered_names: list[str] = []

            def fake_repair_object(**kwargs):
                name = kwargs["name"]
                recovered_names.append(name)
                destination = repair.local_path(content_root, name)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(b"recovered")
                return "downloaded", "CDN", 200

            with patch.object(
                repair,
                "_matching_h_cache_index",
                return_value=(index, 0xE),
            ), patch.object(
                repair,
                "repair_object",
                side_effect=fake_repair_object,
            ), redirect_stdout(io.StringIO()):
                completed = repair.complete_target_manifests_from_h_cache(
                    content_root,
                    manifests,
                    object(),
                )

        self.assertEqual(completed.state, "verified-recovered")
        self.assertEqual(completed.recovered, 3)
        self.assertEqual(len(completed.manifests), 4)
        self.assertEqual(
            recovered_names,
            [
                f"0/B.Cache.Dx11.bin!E_{repair.b64m_encode(dx11)}",
                f"0/B.Cache.Dx12.bin!E_{repair.b64m_encode(dx12)}",
                f"0/B.Cache.Windows_de.bin!E_{repair.b64m_encode(german)}",
            ],
        )

    def test_recovered_manifest_family_must_still_match_verified_hash_and_type(self):
        windows = bytes(range(16))
        german = bytes(range(16, 32))
        index = repair.HCacheIndex(13, {"/B.Cache.Windows.bin": windows, "/B.Cache.Windows_de.bin": german})
        for wrong_type in (False, True):
            with self.subTest(wrong_type=wrong_type), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                directory = root / "0"
                directory.mkdir()
                (directory / f"B.Cache.Windows.bin!E_{repair.b64m_encode(windows)}").write_bytes(b"fixture")
                captured = repair.manifest_files(root)

                def recover(**kwargs):
                    type_id = 0xD if wrong_type else 0xE
                    digest = german if wrong_type else windows
                    wrong = f"B.Cache.Windows_de.bin!{type_id:X}_{repair.b64m_encode(digest)}"
                    (directory / wrong).write_bytes(b"fixture")
                    return "downloaded", "CDN", 200

                with patch.object(repair, "_matching_h_cache_index", return_value=(index, 0xE)), \
                        patch.object(repair, "repair_object", side_effect=recover), redirect_stdout(io.StringIO()):
                    with self.assertRaisesRegex(repair.RepairError, "types changed" if wrong_type else "hashes changed"):
                        repair.complete_target_manifests_from_h_cache(root, captured, object())

    def test_missing_manifests_download_in_parallel_after_target_verification(self):
        digest = bytes(range(16))
        entries = {"/B.Cache.Windows.bin": digest, "/B.Cache.Dx11.bin": bytes(16),
                   "/B.Cache.Dx12.bin": bytes([1]) * 16}
        barrier = threading.Barrier(2, timeout=3)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "0").mkdir()
            (root / "0" / f"B.Cache.Windows.bin!E_{repair.b64m_encode(digest)}").write_bytes(b"fixture")
            manifests = repair.manifest_files(root)

            def recover(**kwargs):
                barrier.wait()
                repair.local_path(root, kwargs["name"]).write_bytes(b"fixture")
                return "downloaded", "CDN", 200

            with patch.object(repair, "_matching_h_cache_index", return_value=(repair.HCacheIndex(13, entries), 0xE)), \
                    patch.object(repair, "repair_object", side_effect=recover), redirect_stdout(io.StringIO()):
                result = repair.complete_target_manifests_from_h_cache(root, manifests, object(), workers=2)
            self.assertEqual((result.state, result.recovered, len(result.manifests)), ("verified-recovered", 2, 3))

    def test_h_cache_completion_reports_unverified_when_target_cannot_be_proven(self) -> None:
        digest = bytes(range(16))
        manifests = [self._manifest(f"B.Cache.Windows_es.bin!E_{repair.b64m_encode(digest)}")]

        with patch.object(repair, "_matching_h_cache_index", return_value=None), redirect_stdout(io.StringIO()):
            result = repair.complete_target_manifests_from_h_cache(Path("."), manifests, object())

        self.assertEqual(result.state, "unverified")
        self.assertFalse(result.verified)
        self.assertFalse(repair.ManifestCoverageResult([], "unexpected-state").verified)
        self.assertEqual(result.manifests, manifests)

    def test_captured_h_cache_bootstraps_when_no_b_cache_was_captured(self) -> None:
        windows = bytes(range(16))
        german = bytes(range(16, 32))
        h_cache = self._h_cache_object(
            [
                ("/B.Cache.Windows.bin", windows),
                ("/B.Cache.Windows_de.bin", german),
            ]
        )

        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp)
            directory = content_root / "0"
            directory.mkdir()
            h_name = repair._h_cache_filename(0xE)
            (directory / h_name).write_bytes(h_cache)
            recovered_names: list[str] = []

            def fake_repair_object(**kwargs):
                name = kwargs["name"]
                recovered_names.append(name)
                destination = repair.local_path(content_root, name)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(b"recovered")
                return "downloaded", "CDN", 200

            with patch.object(repair, "repair_object", side_effect=fake_repair_object), redirect_stdout(io.StringIO()):
                result = repair.complete_target_manifests_from_h_cache(
                    content_root,
                    [],
                    object(),
                )

        self.assertEqual(result.state, "verified-recovered")
        self.assertEqual(result.recovered, 2)
        self.assertEqual(len(result.manifests), 2)
        self.assertEqual(
            recovered_names,
            [
                f"0/B.Cache.Windows.bin!E_{repair.b64m_encode(windows)}",
                f"0/B.Cache.Windows_de.bin!E_{repair.b64m_encode(german)}",
            ],
        )

    def test_content_root_can_be_resolved_from_captured_h_cache_only(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            target_root = Path(temp)
            content_root = target_root / "OpenWF" / "Content"
            directory = content_root / "0"
            directory.mkdir(parents=True)
            (directory / repair._h_cache_filename(0xE)).write_bytes(b"captured")

            self.assertEqual(repair.resolve_content_root(target_root), content_root)

    def test_content_root_prefers_b_cache_evidence_over_earlier_h_cache_only_root(self) -> None:
        digest = repair.b64m_encode(bytes(range(16)))
        with tempfile.TemporaryDirectory() as temp:
            target_root = Path(temp)
            h_cache_root = target_root / "OpenWF" / "Content"
            h_cache_directory = h_cache_root / "0"
            h_cache_directory.mkdir(parents=True)
            (h_cache_directory / repair._h_cache_filename(0xE)).write_bytes(b"captured")

            b_cache_root = target_root / "Content"
            b_cache_directory = b_cache_root / "0"
            b_cache_directory.mkdir(parents=True)
            (b_cache_directory / f"B.Cache.Windows.bin!E_{digest}").write_bytes(b"manifest")

            self.assertEqual(repair.resolve_content_root(target_root), b_cache_root)

    def test_unverified_manifest_coverage_makes_run_incomplete(self) -> None:
        digest = repair.b64m_encode(bytes(range(16)))
        with tempfile.TemporaryDirectory() as temp:
            target_root = Path(temp)
            directory = target_root / "OpenWF" / "Content" / "0"
            directory.mkdir(parents=True)
            (directory / f"B.Cache.Windows.bin!E_{digest}").write_bytes(b"manifest")

            output = io.StringIO()
            with patch.object(
                repair,
                "complete_target_manifests_from_h_cache",
                side_effect=lambda _root, manifests, _oodle, **_kwargs: repair.ManifestCoverageResult(
                    manifests, "unverified"
                ),
            ), patch.object(
                repair, "collect_manifest_assets", return_value=([], 0)
            ), patch.object(
                repair, "scan_existing_content_objects", return_value=[]
            ), patch.object(
                repair,
                "_load_packages_parent_index",
                side_effect=repair.RepairError("no Packages metadata"),
            ), patch.object(
                repair, "build_type_resolver", return_value=object()
            ), redirect_stdout(output):
                result = repair.run(target_root, None, patch_types_only=True)

        text = output.getvalue()
        self.assertEqual(result, 1)
        self.assertIn("target B.Cache manifest coverage is unverified", text)
        self.assertNotIn("Completion finished successfully.", text)

    def test_run_reuses_verified_launcherless_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            content = target / "OpenWF" / "Content"
            content.mkdir(parents=True)
            tables = object()
            metadata = repair.LauncherlessMetadata(
                target, repair.Oodle(), repair.ManifestCoverageResult([], "verified-complete"),
                [], tables, (content / "Packages.bin", 0xE, repair.PackagesParentIndex(1, 0, {}, "fixture")),
            )
            with (
                patch.object(repair, "complete_target_manifests_from_h_cache") as complete,
                patch.object(repair, "collect_manifest_assets") as parse,
                patch.object(repair, "_load_packages_parent_index") as packages,
                patch.object(repair, "build_type_resolver", return_value=object()) as resolver,
                redirect_stdout(io.StringIO()),
            ):
                repair.run(target, patch_types_only=True, bootstrap=metadata)
            complete.assert_not_called()
            parse.assert_not_called()
            packages.assert_not_called()
            self.assertIs(resolver.call_args.kwargs["current_tables"], tables)

    def test_stripped_run_recovers_manifests_only_in_staging(self) -> None:
        windows = bytes(range(16))
        german = bytes(range(16, 32))
        index = repair.HCacheIndex(
            version=13,
            entries={
                "/B.Cache.Windows.bin": windows,
                "/B.Cache.Windows_de.bin": german,
            },
        )

        with tempfile.TemporaryDirectory() as temp:
            target_root = Path(temp) / "patch"
            content_root = target_root / "OpenWF" / "Content"
            directory = content_root / "0"
            directory.mkdir(parents=True)
            manifest_name = f"B.Cache.Windows.bin!E_{repair.b64m_encode(windows)}"
            (directory / manifest_name).write_bytes(b"manifest")
            before = {
                path.relative_to(content_root): path.read_bytes()
                for path in content_root.rglob("*")
                if path.is_file()
            }
            base_root = Path(temp) / "base"
            base_cache = base_root / "Cache.Windows"
            base_cache.mkdir(parents=True)
            (base_cache / "H.Misc.toc").write_bytes(b"")
            output_root = Path(temp) / "stripped"

            def fake_repair_object(**kwargs):
                name = kwargs["name"]
                destination = repair.local_path(kwargs["content_root"], name)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(b"recovered")
                return "downloaded", "CDN", 200

            with patch.object(
                repair, "_matching_h_cache_index", return_value=(index, 0xE)
            ), patch.object(
                repair, "repair_object", side_effect=fake_repair_object
            ), patch.object(
                repair, "collect_manifest_assets", return_value=([], 0)
            ), patch.object(
                repair, "scan_existing_content_objects", return_value=[]
            ), patch.object(
                repair,
                "_load_packages_parent_index",
                side_effect=repair.RepairError("no Packages metadata"),
            ), patch.object(
                repair, "build_type_resolver", return_value=object()
            ), redirect_stdout(io.StringIO()):
                result = repair.run(
                    target_root,
                    base_root,
                    section_mode="only-stripped",
                    stripped_output=output_root,
                )

            after = {
                path.relative_to(content_root): path.read_bytes()
                for path in content_root.rglob("*")
                if path.is_file()
            }

        self.assertEqual(result, 0)
        self.assertEqual(after, before)
        self.assertNotIn(
            Path("0") / f"B.Cache.Windows_de.bin!E_{repair.b64m_encode(german)}",
            after,
        )

    def test_local_h_cache_size_limit_is_enforced_before_decode(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp)
            directory = content_root / "0"
            directory.mkdir()
            h_cache = directory / repair._h_cache_filename(0xE)
            with h_cache.open("wb") as stream:
                stream.truncate(repair.H_CACHE_MAX_RESPONSE_BYTES + 1)

            output = io.StringIO()
            with patch.object(
                repair,
                "_decode_h_cache_object",
                side_effect=AssertionError("oversized local H.Cache must not be decoded"),
            ), redirect_stdout(output):
                result = repair._matching_h_cache_index(content_root, [], object())

        self.assertIsNone(result)
        self.assertIn("safe size limit", output.getvalue())

    def test_run_rejects_invalid_mode_contract_before_work(self) -> None:
        cases = (
            ({"patch_types_only": True, "base_root": Path(".")}, "Base path cannot be combined"),
            ({"patch_types_only": True, "section_mode": "no-stripped"}, "Manifest section filters cannot be combined"),
            ({}, "Base path is required"),
            ({"patch_types_only": True, "section_mode": "invalid"}, "Unknown manifest section mode"),
            ({"patch_types_only": True, "stripped_output": Path("out")}, "Custom stripped output requires only-stripped mode"),
            ({"patch_types_only": True, "download_workers": 0}, "Workers must be between"),
        )

        with patch.object(
            repair,
            "resolve_content_root",
            side_effect=AssertionError("invalid mode must fail before content discovery"),
        ):
            for kwargs, message in cases:
                with self.subTest(kwargs=kwargs):
                    base_root = kwargs.pop("base_root", None)
                    with self.assertRaisesRegex(repair.RepairError, message):
                        repair.run(Path("."), base_root, **kwargs)

    def test_run_rejects_empty_base_cache_before_manifest_completion(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target_root = root / "patch"
            target_root.mkdir()
            sentinel = target_root / "unchanged.txt"
            sentinel.write_bytes(b"unchanged")
            before = {
                path.relative_to(target_root): path.read_bytes()
                for path in target_root.rglob("*")
                if path.is_file()
            }

            base_root = root / "base"
            (base_root / "Cache.Windows").mkdir(parents=True)
            with patch.object(
                repair,
                "complete_target_manifests_from_h_cache",
                side_effect=AssertionError("manifest completion must not start"),
            ):
                with self.assertRaisesRegex(repair.RepairError, r"contains no usable H\.<package>\.toc files"):
                    repair.run(target_root, base_root)

            after = {
                path.relative_to(target_root): path.read_bytes()
                for path in target_root.rglob("*")
                if path.is_file()
            }
            self.assertEqual(after, before)

    def test_run_rejects_h_toc_directory_before_manifest_completion(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target_root = root / "patch"
            target_root.mkdir()
            sentinel = target_root / "unchanged.txt"
            sentinel.write_bytes(b"unchanged")
            before = {
                path.relative_to(target_root): path.read_bytes()
                for path in target_root.rglob("*")
                if path.is_file()
            }

            base_root = root / "base"
            cache_dir = base_root / "Cache.Windows"
            cache_dir.mkdir(parents=True)
            (cache_dir / "H.Fake.toc").mkdir()
            with patch.object(
                repair,
                "complete_target_manifests_from_h_cache",
                side_effect=AssertionError("manifest completion must not start"),
            ):
                with self.assertRaisesRegex(repair.RepairError, r"contains no usable H\.<package>\.toc files"):
                    repair.run(target_root, base_root)

            after = {
                path.relative_to(target_root): path.read_bytes()
                for path in target_root.rglob("*")
                if path.is_file()
            }
            self.assertEqual(after, before)

    def test_run_rejects_empty_package_h_toc_before_manifest_completion(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target_root = root / "patch"
            target_root.mkdir()
            sentinel = target_root / "unchanged.txt"
            sentinel.write_bytes(b"unchanged")
            before = {
                path.relative_to(target_root): path.read_bytes()
                for path in target_root.rglob("*")
                if path.is_file()
            }

            base_root = root / "base"
            cache_dir = base_root / "Cache.Windows"
            cache_dir.mkdir(parents=True)
            (cache_dir / "H..toc").write_bytes(b"")
            with patch.object(
                repair,
                "complete_target_manifests_from_h_cache",
                side_effect=AssertionError("manifest completion must not start"),
            ):
                with self.assertRaisesRegex(repair.RepairError, r"contains no usable H\.<package>\.toc files"):
                    repair.run(target_root, base_root)

            after = {
                path.relative_to(target_root): path.read_bytes()
                for path in target_root.rglob("*")
                if path.is_file()
            }
            self.assertEqual(after, before)

    def test_run_validates_base_and_openwf_log_before_manifest_completion(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target_root = root / "patch"
            target_root.mkdir()
            missing_base = root / "missing-base"

            with patch.object(
                repair,
                "complete_target_manifests_from_h_cache",
                side_effect=AssertionError("manifest completion must not start"),
            ):
                with self.assertRaisesRegex(repair.RepairError, "Base path is not a directory"):
                    repair.run(target_root, missing_base)

            base_root = root / "base"
            cache_dir = base_root / "Cache.Windows"
            cache_dir.mkdir(parents=True)
            (cache_dir / "H.Misc.toc").write_bytes(b"")
            missing_log = root / "missing-trace.log"
            with patch.object(
                repair,
                "complete_target_manifests_from_h_cache",
                side_effect=AssertionError("manifest completion must not start"),
            ), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(repair.RepairError, "OpenWF trace log is not a file"):
                    repair.run(target_root, base_root, openwf_log=missing_log)

    def test_streamed_openwf_log_preserves_order_and_historical_unique_count(self):
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / "trace.log"
            log.write_text("\n".join([
                "GET /0/A!1_AAAA 404", "Using log file: old",
                "GET /0/B!2_BBBB 404", "GET /0/A!1_AAAA 404",
                "Using log file: current", "GET /0/C!3_CCCC 404",
                "GET /0/A!1_AAAA 404", "GET /0/C!3_CCCC 404",
            ]), encoding="utf-8")
            with patch.object(Path, "read_text", side_effect=AssertionError("not streaming")):
                self.assertEqual(repair.extract_openwf_missing_objects(log),
                                 (["/0/C!3_CCCC", "/0/A!1_AAAA"], 1, True))

    def test_openwf_section_filter_only_indexes_requested_paths(self):
        first = repair.ManifestAsset("0", "packed", "/First", bytes(16), 0)
        second = repair.ManifestAsset("9", "stripped", "/Second", bytes([1]) * 16, 0)
        unrelated = repair.ManifestAsset("0", "packed", "/Unrelated", bytes([2]) * 16, 0)
        same_path_other_namespace = repair.ManifestAsset("A", "stripped", "/Second", bytes([1]) * 16, 0)
        first_req = "/" + repair.cache_name(first.logical_path, 1, first.hash_b64, first.namespace)
        second_req = "/" + repair.cache_name(second.logical_path, 2, second.hash_b64, second.namespace)
        other_req = "/0/NotInManifest!1_AAAA"
        objects = [first_req, second_req, other_req]
        assets = [first, second, unrelated, same_path_other_namespace]
        self.assertEqual(repair._filter_openwf_by_section(objects, assets, [first, unrelated], "no-stripped"),
                         ([first_req, other_req], 1))
        self.assertEqual(repair._filter_openwf_by_section(objects, assets, [second], "only-stripped"),
                         ([second_req], 2))
        requested = repair._requested_manifest_keys([second_req])
        self.assertEqual(repair._matching_manifest_keys(assets, requested), {second.key})

    def test_direct_openwf_recovery_retains_different_type_requests_and_uses_workers(self):
        digest = bytes(range(16))
        asset = repair.ManifestAsset("0", "packed", "/Temp/FontCache/Test.bin", digest, 1)
        names = [repair.cache_name(asset.logical_path, t, asset.hash_b64, "0") for t in (0x44, 0x45, 0x46)]
        barrier = threading.Barrier(2, timeout=3)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            content = root / "OpenWF" / "Content"
            directory = content / "0"
            directory.mkdir(parents=True)
            (directory / f"B.Cache.Windows.bin!E_{asset.hash_b64}").write_bytes(b"fixture")
            existing = content / names[0]
            existing.parent.mkdir(parents=True)
            existing.write_bytes(ShccOodleTests._direct_shcc(digest))
            log = root / "trace.log"
            log.write_text("Using log file: current\n" + "\n".join(f"GET /{n} 404" for n in names))

            def recover(**kwargs):
                barrier.wait()
                return "downloaded", "CDN", 200

            with patch.object(repair, "complete_target_manifests_from_h_cache",
                              side_effect=lambda _root, manifests, _oodle, **_kwargs:
                              repair.ManifestCoverageResult(manifests, "verified-complete")), \
                    patch.object(repair, "collect_manifest_assets", return_value=([asset], 0)), \
                    patch.object(repair, "repair_object", side_effect=recover) as direct, \
                    redirect_stdout(io.StringIO()) as output:
                result = repair.run(root, None, openwf_log=log, patch_types_only=True, download_workers=2)
            self.assertEqual(result, 0)
            self.assertEqual({call.kwargs["name"] for call in direct.call_args_list}, set(names[1:]))
            self.assertIn("Remaining unique hashed asset 404s for direct recovery: 2", output.getvalue())

    def test_openwf_url_decoding_preserves_plus_and_deduplicates_names(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "trace.log"
            path.write_text("\n".join([
                "Using log file: old",
                "GET /0/Lotus/With%20Space%21E_AB%2BCD 404",
                "Using log file: current",
                "GET /0/Lotus/With%20Space!E_AB+CD 404",
                "GET /0/Lotus/With%20Space%21E_AB%2BCD?retry=1 404",
                "GET /0/Lotus/Encoded%2520!E_AAAA 404",
                "GET /0/Lotus/Invalid%00!E_AAAA 404",
                "GET /0/NotAnObject 404",
            ]))
            requests, ignored, found = repair.extract_openwf_missing_objects(path)
            self.assertEqual(requests, ["/0/Lotus/With Space!E_AB+CD", "/0/Lotus/Encoded%20!E_AAAA"])
            self.assertEqual((ignored, found), (0, True))
            self.assertTrue(repair.cdn_url(requests[0][1:]).endswith("/0/Lotus/With%20Space!E_AB%2BCD"))

    def test_openwf_404s_are_scoped_to_latest_session_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            log_path = Path(temp) / "trace.log"

            cases = [
                (
                    "latest session only",
                    "\n".join(
                        [
                            "GET /0/Old.bin!1_AAAA 404",
                            "Using log file: older",
                            "GET /0/Older.bin!2_BBBB 404",
                            "Using log file: current",
                            "GET /0/Current.bin!3_CCCC 404",
                            "GET /0/Current.bin!3_CCCC 404",
                            "GET /9/Shader.hlsl!A_DDDD 404",
                        ]
                    ),
                    ["/0/Current.bin!3_CCCC", "/9/Shader.hlsl!A_DDDD"],
                    2,
                    True,
                ),
                (
                    "no session marker",
                    "\n".join(
                        [
                            "GET /0/Old.bin!1_AAAA 404",
                            "GET /A/Shader.hlsl!B_BBBB 404",
                        ]
                    ),
                    [],
                    2,
                    False,
                ),
            ]

            for label, text, expected_objects, expected_ignored, expected_session in cases:
                with self.subTest(label=label):
                    log_path.write_text(text, encoding="utf-8")
                    objects, ignored, session_found = repair.extract_openwf_missing_objects(log_path)
                    self.assertEqual(objects, expected_objects)
                    self.assertEqual(ignored, expected_ignored)
                    self.assertEqual(session_found, expected_session)

    def test_response_size_limit_rejects_known_and_streamed_oversize_bodies(self) -> None:
        known = FakePycurl([
            {"status": 200, "content_length": 11, "chunks": []},
        ])
        with patch.object(repair, "_pycurl", known), patch.object(
            repair, "_CURL_LOCAL", threading.local()
        ), self.assertRaisesRegex(OSError, "safe size limit"):
            repair._curl_download_bytes(
                "https://example.invalid/H.Cache",
                "H.Cache",
                max_bytes=10,
            )

        streamed = FakePycurl([
            {"status": 200, "chunks": [b"123456", b"789012"]},
        ])
        with patch.object(repair, "_pycurl", streamed), patch.object(
            repair, "_CURL_LOCAL", threading.local()
        ), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(OSError, "safe size limit"):
                repair._curl_download_bytes(
                    "https://example.invalid/H.Cache",
                    "H.Cache",
                    max_bytes=10,
                )

    def test_stripped_manifest_staging_does_not_modify_source_metadata(self) -> None:
        digest = repair.b64m_encode(bytes(range(16)))
        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp) / "Content"
            directory = content_root / "0"
            directory.mkdir(parents=True)
            manifest_name = f"B.Cache.Windows.bin!E_{digest}"
            h_name = repair._h_cache_filename(0xE)
            (directory / manifest_name).write_bytes(b"manifest")
            (directory / h_name).write_bytes(b"h-cache")

            staging, staged_root = repair._stage_manifest_evidence(content_root)
            try:
                staged_directory = staged_root / "0"
                self.assertEqual((staged_directory / manifest_name).read_bytes(), b"manifest")
                self.assertEqual((staged_directory / h_name).read_bytes(), b"h-cache")
                (staged_directory / "B.Cache.Windows_de.bin!E_extra").write_bytes(b"recovered")
                self.assertFalse((directory / "B.Cache.Windows_de.bin!E_extra").exists())
            finally:
                staging.cleanup()

class ShccOodleTests(unittest.TestCase):
    @staticmethod
    def _direct_shcc(header: bytes) -> bytes:
        chunk = bytes((0,)) + struct.pack("<II", len(header), len(header)) + header
        body = repair.SHCC_PREAMBLE + chunk + b"\x52"
        return body + struct.pack("<I", repair.crc32c(body))

    def test_direct_shcc_valid_crc_and_hash(self) -> None:
        digest = bytes(range(16))
        data = self._direct_shcc(digest)

        header, actual_digest = repair.shcc_header_and_hash(data, object())
        self.assertEqual(header, digest)
        self.assertEqual(actual_digest, digest)
        repair.validate_shcc(data, repair.b64m_encode(digest), object())

    def test_mapped_compressed_chunk_releases_view_on_success_and_failure(self):
        digest = bytes(range(16))
        block = b"\x8Ctest"
        framed = struct.pack(">II", 0x80000000 | (len(block) << 2), (len(digest) << 5) | 1) + block
        body = repair.SHCC_PREAMBLE + struct.pack("<BII", 2, len(digest), len(framed)) + framed + b"\x52"
        data = body + struct.pack("<I", repair.crc32c(body))
        with tempfile.TemporaryDirectory() as temp, patch.object(repair, "VERIFY_PROGRESS_MIN_BYTES", 1):
            path = Path(temp) / "object"
            path.write_bytes(data)
            decoder = Mock()
            decoder.decompress.return_value = digest
            with repair._local_object_data(path) as mapped:
                repair.validate_shcc(mapped, repair.b64m_encode(digest), decoder)
            self.assertTrue(mapped.closed)
            decoder.decompress.assert_called_once_with(block, 16)
            decoder.decompress.side_effect = repair.RepairError("decode failed")
            with self.assertRaisesRegex(repair.RepairError, "decode failed"):
                with repair._local_object_data(path) as mapped:
                    repair.validate_shcc(mapped, repair.b64m_encode(digest), decoder)
            self.assertTrue(mapped.closed)

    def test_missing_oodle_runtime_is_not_an_asset_verification_failure(self):
        block = b"\x8Ctest"
        digest = bytes(range(16))
        framed = struct.pack(">II", 0x80000000 | (len(block) << 2), (len(digest) << 5) | 1) + block
        body = repair.SHCC_PREAMBLE + struct.pack("<BII", 2, len(digest), len(framed)) + framed + b"\x52"
        data = body + struct.pack("<I", repair.crc32c(body))
        with tempfile.TemporaryDirectory() as temp, patch.object(
            repair, "bundled_oodle_path", return_value=Path(temp) / "missing.dll"
        ), patch.object(repair, "_curl_download_bytes", return_value=(data, 200)) as download:
            with self.assertRaisesRegex(repair.OodleRuntimeError, "runtime is missing"):
                repair.download_asset("https://example.invalid/object", display_name="object",
                                      expected_hash=repair.b64m_encode(digest), oodle=repair.Oodle())
            download.assert_called_once()

    def test_direct_shcc_corrupted_crc_is_rejected(self) -> None:
        data = bytearray(self._direct_shcc(bytes(range(16))))
        data[-1] ^= 0x01

        with self.assertRaisesRegex(repair.RepairError, "SHCC CRC32C mismatch"):
            repair.shcc_header_and_hash(data, object())

    def test_direct_shcc_header_cannot_consume_footer(self) -> None:
        # Valid container CRC, but the declared header includes the footer marker.
        digest = bytes(range(16))
        body = repair.SHCC_PREAMBLE + struct.pack("<BII", 0, 17, 17) + digest + b"\x52"
        data = body + struct.pack("<I", repair.crc32c(body))
        with self.assertRaisesRegex(repair.RepairError, "overlaps the footer"):
            repair.shcc_header_and_hash(data, object())

    def test_mapped_wrapped_shcc_uses_same_crc_and_hash_verification(self):
        digest = bytes(range(16))
        data, decoder = self._outer_wrapped_shcc(digest)
        with tempfile.TemporaryDirectory() as temp, patch.object(repair, "VERIFY_PROGRESS_MIN_BYTES", 1):
            path = Path(temp) / "object"
            path.write_bytes(data)
            with repair._local_object_data(path) as mapped:
                repair.validate_shcc(mapped, repair.b64m_encode(digest), decoder)
            self.assertTrue(mapped.closed)

    def test_direct_shcc_wrong_expected_hash_is_rejected(self) -> None:
        digest = bytes(range(16))
        data = self._direct_shcc(digest)
        wrong = repair.b64m_encode(bytes(range(16, 32)))

        with self.assertRaisesRegex(repair.RepairError, "SHCC hash mismatch"):
            repair.validate_shcc(data, wrong, object())

    @staticmethod
    def _outer_wrapped_shcc(header: bytes):
        inner = repair.SHCC_PREAMBLE + bytes((0,)) + struct.pack(
            "<II", len(header), len(header)
        ) + header
        compressed = b"synthetic-outer-wrapper"
        body = compressed + struct.pack("<I", len(inner)) + b"\x43"
        wrapped = body + struct.pack("<I", repair.crc32c(body))

        class FakeOodle:
            def decompress(self, block: bytes, expected_size: int) -> bytes:
                if bytes(block) != compressed:
                    raise AssertionError("unexpected outer-wrapper payload")
                if expected_size != len(inner):
                    raise AssertionError("unexpected outer-wrapper raw size")
                return inner

        return wrapped, FakeOodle()

    def test_outer_43_shcc_valid_crc_and_hash(self) -> None:
        digest = bytes(range(16))
        data, oodle = self._outer_wrapped_shcc(digest)

        repair.validate_shcc(data, repair.b64m_encode(digest), oodle)

    def test_outer_43_shcc_corrupted_crc_is_rejected(self) -> None:
        data, oodle = self._outer_wrapped_shcc(bytes(range(16)))
        corrupted = bytearray(data)
        corrupted[-1] ^= 0x01

        with self.assertRaisesRegex(repair.RepairError, "Outer SHCC CRC32C mismatch"):
            repair.validate_shcc(corrupted, repair.b64m_encode(bytes(range(16))), oodle)

    def test_oodle_payload_rejects_trailing_bytes(self) -> None:
        class FakeOodle:
            def decompress(self, block: bytes, expected_size: int) -> bytes:
                self_block = bytes(block)
                if not self_block.startswith(b"\x8C"):
                    raise AssertionError("unexpected synthetic Oodle block")
                return b"A" * expected_size

        block = b"\x8Csynthetic"
        decompressed_size = 4
        num1 = 0x80000000 | (len(block) << 2)
        num2 = (decompressed_size << 5) | 1
        block_info = num1.to_bytes(4, "big") + num2.to_bytes(4, "big")
        payload = block_info + block + b"extra"

        with self.assertRaisesRegex(
            repair.RepairError,
            "Unexpected 5 trailing bytes in Oodle chunk payload",
        ):
            repair._decompress_oodle_payload(payload, decompressed_size, FakeOodle())

    def test_single_block_decode_reuses_decoder_output(self):
        decoded = b"decoded" * 100
        block = b"\x8Ctest"
        framed = struct.pack(">II", 0x80000000 | (len(block) << 2), (len(decoded) << 5) | 1) + block

        class Decoder:
            def decompress(self, _block, _size):
                return decoded

        self.assertIs(repair._decompress_oodle_payload(framed, len(decoded), Decoder()), decoded)
        entry = repair.CacheEntry(Path("unused"), "/Asset", 0, len(framed), len(decoded))
        self.assertIs(repair._decode_cache_entry(entry, framed, Decoder()), decoded)

    def test_shcc_type2_raw_header_does_not_load_oodle(self):
        digest = bytes(range(16))
        framed = struct.pack(">II", 0x80000000 | (len(digest) << 2),
                             (len(digest) << 5) | 1) + digest
        body = repair.SHCC_PREAMBLE + struct.pack("<BII", 2, len(digest), len(framed)) + framed + b"\x52"
        data = body + struct.pack("<I", repair.crc32c(body))
        decoder = Mock()
        repair.validate_shcc(data, repair.b64m_encode(digest), decoder)
        decoder.decompress.assert_not_called()

    def test_shcc_type2_mixed_raw_and_oodle_blocks(self):
        def frame(block, decoded_size):
            return struct.pack(">II", 0x80000000 | (len(block) << 2),
                               (decoded_size << 5) | 1) + block

        # U45 textures mix raw blocks and Oodle blocks within a type-2 chunk.
        # Even a raw block starting with 0x8C must bypass Oodle.
        raw1, raw2, block, decoded = b"raw!", b"\x8Craw", b"\x8Ctest", b"decoded" * 10
        expected = raw1 + decoded + raw2
        framed = frame(raw1, len(raw1)) + frame(block, len(decoded)) + frame(raw2, len(raw2))
        chunk = struct.pack("<BII", 2, len(expected), len(framed)) + framed
        decoder = Mock()
        decoder.decompress.return_value = decoded
        self.assertEqual(repair._decode_chunk(chunk, 0, decoder), (expected, len(chunk)))
        decoder.decompress.assert_called_once_with(block, len(decoded))

    def test_shcc_type2_unequal_non_oodle_block_is_rejected(self):
        block = b"raw!"
        framed = struct.pack(">II", 0x80000000 | (len(block) << 2), (5 << 5) | 1) + block
        decoder = Mock()
        with self.assertRaisesRegex(repair.RepairError, "Unexpected Oodle block data"):
            repair._decompress_oodle_payload(framed, 5, decoder)
        decoder.decompress.assert_not_called()

    def test_shcc_type2_raw_block_bounds_are_checked(self):
        block = b"raw!"
        framed = struct.pack(">II", 0x80000000 | (len(block) << 2),
                             (len(block) << 5) | 1) + block
        decoder = Mock()
        for payload, size, error in (
            (framed[:-1], len(block), "Truncated Oodle block"),
            (framed, len(block) - 1, "exceeds remaining SHCC output"),
            (framed + b"extra", len(block), "trailing bytes"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(repair.RepairError, error):
                repair._decompress_oodle_payload(payload, size, decoder)
        decoder.decompress.assert_not_called()

    def test_shcc_oodle_rejects_wrong_individual_output_length(self):
        block = b"\x8Ctest"
        framed = (0x80000000 | (len(block) << 2)).to_bytes(4, "big")
        framed += ((4 << 5) | 1).to_bytes(4, "big") + block

        class ShortDecoder:
            def decompress(self, _block, _size):
                return b"too"

        with self.assertRaisesRegex(repair.RepairError, "block decompressed length mismatch"):
            repair._decompress_oodle_payload(framed, 4, ShortDecoder())

    def test_cache_windows_legacy_lzf_compression_is_rejected(self) -> None:
        # Valid LZF stream: control 0x02 encodes a three-byte literal run ("ABC").
        # The modern reader intentionally rejects legacy LZF instead of decoding it.
        block = b"\x02ABC"
        decompressed_size = 3
        num1 = 0x80000000 | (len(block) << 2)
        num2 = (decompressed_size << 5) | 1
        framed = num1.to_bytes(4, "big") + num2.to_bytes(4, "big") + block

        class RejectOodle:
            def decompress(self, _block: bytes, _expected_size: int) -> bytes:
                raise AssertionError("legacy LZF must not be sent to Oodle")

        with tempfile.TemporaryDirectory() as temp:
            cache_path = Path(temp) / "H.Cache.Windows.cache"
            cache_path.write_bytes(framed)
            entry = repair.CacheEntry(
                cache_path=cache_path,
                logical_path="/SyntheticLegacyLzf",
                offset=0,
                compressed_len=len(framed),
                length=decompressed_size,
            )

            with self.assertRaisesRegex(
                repair.RepairError,
                "Unsupported Cache.Windows compression format",
            ):
                repair.decompress_cache_entry(entry, RejectOodle())

    def test_cache_windows_equal_framed_block_is_copied_raw(self) -> None:
        payload = b"raw!"
        num1 = 0x80000000 | (len(payload) << 2)
        num2 = (len(payload) << 5) | 1
        framed = num1.to_bytes(4, "big") + num2.to_bytes(4, "big") + payload

        class RejectOodle:
            def decompress(self, _block: bytes, _expected_size: int) -> bytes:
                raise AssertionError("equal-sized framed block must not use Oodle")

        with tempfile.TemporaryDirectory() as temp:
            cache_path = Path(temp) / "H.Cache.Windows.cache"
            cache_path.write_bytes(framed)
            entry = repair.CacheEntry(
                cache_path=cache_path,
                logical_path="/SyntheticRawBlock",
                offset=0,
                compressed_len=len(framed),
                length=len(payload),
            )

            self.assertEqual(repair.decompress_cache_entry(entry, RejectOodle()), payload)

    def test_cache_windows_invalid_later_frame_does_not_restart_entry(self) -> None:
        payload = b"ABCD"
        frame = (0x80000000 | (len(payload) << 2)).to_bytes(4, "big")
        frame += ((len(payload) << 5) | 1).to_bytes(4, "big") + payload
        raw = frame + b"bad"
        entry = repair.CacheEntry(Path("unused"), "/Asset", 0, len(raw), 8)
        with self.assertRaisesRegex(repair.RepairError, "subsequent"):
            repair._decode_cache_entry(entry, raw, object())

    def test_cache_windows_rejects_trailing_framed_data(self) -> None:
        def frame(payload):
            return ((0x80000000 | (len(payload) << 2)).to_bytes(4, "big")
                    + ((len(payload) << 5) | 1).to_bytes(4, "big") + payload)

        for payloads in ((b"ABCD",), (b"ABCD", b"EFGH")):
            raw = b"".join(map(frame, payloads))
            decoded = b"".join(payloads)
            entry = repair.CacheEntry(Path("unused"), "/Asset", 0, len(raw), len(decoded))
            self.assertEqual(repair._decode_cache_entry(entry, raw, object()), decoded)
            for trailing in (b"bad", frame(b"EXTRA")):
                with self.subTest(payloads=payloads, trailing=trailing):
                    bad = raw + trailing
                    entry = repair.CacheEntry(Path("unused"), "/Asset", 0, len(bad), len(decoded))
                    with self.assertRaisesRegex(repair.RepairError, "trailing bytes"):
                        repair._decode_cache_entry(entry, bad, object())

    def test_cache_windows_decode_rejects_negative_fields_and_nonempty_zero_output(self) -> None:
        for offset, compressed, length, raw in ((-1, 0, 0, b""), (0, -1, 0, b""),
                                                (0, 0, -1, b""), (0, 1, 0, b"x")):
            with self.subTest(offset=offset, compressed=compressed, length=length):
                entry = repair.CacheEntry(Path("unused"), "/Asset", offset, compressed, length)
                with self.assertRaises(repair.RepairError):
                    repair._decode_cache_entry(entry, raw, object())

    def test_cache_windows_negative_direct_entry_is_rejected(self) -> None:
        entry = repair.CacheEntry(Path("unused"), "/Asset", 0, -1, 1)
        with self.assertRaisesRegex(repair.RepairError, "Negative"):
            repair.read_cache_entry_raw(entry)

class FilesystemDiagnosticTests(unittest.TestCase):
    def test_windows_extended_drive_and_unc_paths(self):
        cases = (
            (r"C:\Games\Warframe", r"\\?\C:\Games\Warframe"),
            (r"C:\Games\..\Warframe", r"\\?\C:\Warframe"),
            (r"\\server\share\Warframe", r"\\?\UNC\server\share\Warframe"),
            (r"\\?\C:\Warframe", r"\\?\C:\Warframe"),
            (r"\\?\UNC\server\share\Warframe", r"\\?\UNC\server\share\Warframe"),
        )
        for original, expected in cases:
            self.assertEqual(repair._extended_windows_path(original), expected)
        with self.assertRaises(repair.RepairError):
            repair._extended_windows_path(r"C:relative")

    def test_display_path_hides_only_normal_extended_path_prefixes(self):
        for original, expected in (
            (r"\\?\C:\Games\Warframe", r"C:\Games\Warframe"),
            (r"\\?\UNC\server\share\Warframe", r"\\server\share\Warframe"),
            (r"\\?\unc\server\share\Warframe", r"\\server\share\Warframe"),
            (r"\\?\Volume{example}\Warframe", r"\\?\Volume{example}\Warframe"),
            (r"C:\Games\Warframe", r"C:\Games\Warframe"),
            ("/tmp/Warframe", "/tmp/Warframe"),
        ):
            with self.subTest(original=original):
                self.assertEqual(repair._display_path(original), expected)

    @unittest.skipUnless(repair.os.name == "nt", "Windows extended paths")
    def test_long_output_path_can_be_written(self):
        with tempfile.TemporaryDirectory() as temp:
            root = repair._io_path(Path(temp))
            path = root.joinpath(*(["a" * 60] * 5), "object.bin")
            try:
                repair.atomic_write(path, b"long")
                self.assertGreater(len(str(path)), 260)
                self.assertEqual(path.read_bytes(), b"long")
            finally:
                repair.shutil.rmtree(root / ("a" * 60), ignore_errors=True)

    def test_activity_progress_skips_throttled_formatting(self):
        with patch.object(repair.sys, "stdout", FakeTTY()):
            progress = repair.ActivityProgress("Scanning", 100)
            with patch.object(progress.line, "ready", return_value=False), patch.object(
                repair.shutil, "get_terminal_size"
            ) as width:
                progress.update(12)
                width.assert_not_called()
            self.assertEqual(progress.current, 12)

    def test_overall_progress_skips_throttled_formatting(self):
        with patch.object(repair.sys, "stdout", FakeTTY()):
            progress = repair.OverallDownloadProgress(100, 1)
            progress.start_attempt(100)
            with patch.object(progress.line, "ready", return_value=False), patch.object(
                repair.shutil, "get_terminal_size"
            ) as width:
                progress.update(12)
                width.assert_not_called()
            self.assertEqual(progress.wire_bytes, 12)

    def test_planned_disk_shortage_warns_without_blocking(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(
            repair.shutil, "disk_usage",
            return_value=repair.shutil._ntuple_diskusage(1024, 512, 512)
        ), redirect_stdout(io.StringIO()) as console:
            repair._report_download_space(Path(temp), 1024)
        self.assertIn("Planned downloads may exceed available space", console.getvalue())

    def test_local_path_rejects_windows_escape_and_normalized_segments(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            invalid_names = (
                "C:/escape!1_hash",
                "0/Lotus/asset:stream!1_hash",
                r"0\Lotus\escape!1_hash",
                "0/../escape!1_hash",
                "0/./escape!1_hash",
                "0//escape!1_hash",
                "0/CON/escape!1_hash",
                "0/folder./escape!1_hash",
                "0/folder /escape!1_hash",
                "0/Lotus/asset?name!1_hash",
            )
            for name in invalid_names:
                with self.subTest(name=name):
                    with self.assertRaisesRegex(repair.RepairError, "Unsafe CDN path generated"):
                        repair.local_path(root, name)

    def test_canonical_cdn_url_decodes_once_and_preserves_base64_plus(self):
        for logical in ("/Lotus/My Asset.bin", "/Lotus/Percent%20.bin", "/Lotus/日本語.bin"):
            name = repair.cache_name(logical, 0xE, "a+b-c", "0")
            url = repair.cdn_url(name)
            self.assertEqual(repair.canonical_cdn_object_path(repair.urllib.parse.urlsplit(url).path), "/" + name)

    def test_canonical_cdn_url_rejects_nonrepresentable_paths(self):
        for path in ("/0/%2e%2e/a!E_hash", "/0/a%2Fb!E_hash", "/0/CON/a!E_hash",
                     "/0/a%3Ab!E_hash", "/0/a%ZZ!E_hash", "/0/dir%20/a!E_hash",
                     "/0/" + "a" * 256 + "!E_hash"):
            with self.subTest(path=path):
                self.assertIsNone(repair.canonical_cdn_object_path(path))

    def test_iter_toc_entries_rejects_negative_live_file_fields(self) -> None:
        cases = (
            ("cache offset", -2, 1, 1, "negative cache offset"),
            ("compressed length", 0, -1, 1, "negative compressed length"),
            ("decompressed length", 0, 1, -1, "negative decompressed length"),
        )
        with tempfile.TemporaryDirectory() as temp:
            toc_path = Path(temp) / "H.Synthetic.toc"
            for label, cache_offset, compressed_len, length, message in cases:
                with self.subTest(field=label):
                    entry = repair.TOC_ENTRY.pack(
                        cache_offset,
                        1,
                        compressed_len,
                        length,
                        0,
                        0,
                        b"Asset",
                    )
                    toc_path.write_bytes(
                        struct.pack("<II", repair.TOC_MAGIC, 20) + entry
                    )
                    with self.assertRaisesRegex(repair.RepairError, message):
                        list(repair.iter_toc_entries(toc_path))

    def test_toc_resolves_forward_directory_references(self) -> None:
        toc = Path("H.Test.toc")
        def record(offset, parent, name):
            return repair.TOC_ENTRY.pack(offset, 1, 1, 1, 0, parent, name)

        data = struct.pack("<II", repair.TOC_MAGIC, 20) + b"".join((
            record(0, 1, b"Asset"),
            record(-1, 2, b"Child"),
            record(-1, 0, b"Parent"),
            record(1, 2, b"Other"),
        ))
        entries = list(repair._iter_toc_entries(toc, data))
        self.assertEqual([entry.logical_path for entry in entries],
                         ["/Parent/Child/Asset", "/Parent/Other"])
        self.assertEqual([entry.offset for entry in entries], [0, 1])

    def test_toc_rejects_directory_cycles_and_missing_parents(self) -> None:
        for first, second, message in ((2, 1, "Cyclic"), (1, 0, "Cyclic"),
                                       (3, 0, "Invalid parent")):
            with self.subTest(first=first, second=second):
                data = struct.pack("<II", repair.TOC_MAGIC, 20)
                data += repair.TOC_ENTRY.pack(-1, 0, 0, 0, 0, first, b"A")
                data += repair.TOC_ENTRY.pack(-1, 0, 0, 0, 0, second, b"B")
                with self.assertRaisesRegex(repair.RepairError, message):
                    list(repair._iter_toc_entries(Path("H.Test.toc"), data))

    def test_deleted_toc_entry_does_not_require_valid_parent_or_lengths(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            toc = Path(temp) / "H.Test.toc"
            toc.write_bytes(struct.pack("<II", repair.TOC_MAGIC, 20) +
                            repair.TOC_ENTRY.pack(0, 0, -1, -1, 0, 999, b"Deleted"))
            self.assertEqual(list(repair.iter_toc_entries(toc)), [])

    def test_read_cache_entry_raw_rejects_out_of_bounds_ranges_before_read(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cache_path = Path(temp) / "H.Synthetic.cache"
            cache_path.write_bytes(b"12345678")
            cases = (
                ("offset beyond EOF", 9, 0),
                ("range beyond EOF", 6, 3),
            )
            for label, offset, compressed_len in cases:
                with self.subTest(case=label):
                    entry = repair.CacheEntry(
                        cache_path=cache_path,
                        logical_path="/SyntheticOutOfBounds",
                        offset=offset,
                        compressed_len=compressed_len,
                        length=compressed_len,
                    )
                    with self.assertRaisesRegex(
                        repair.RepairError,
                        "Cache.Windows entry exceeds cache file bounds",
                    ):
                        repair.read_cache_entry_raw(entry)

    def test_atomic_write_retries_disk_full_without_losing_destination(self) -> None:
        real_mkstemp = repair.tempfile.mkstemp
        real_replace = repair.os.replace

        with self.subTest(stage="temporary creation"):
            with tempfile.TemporaryDirectory() as temp:
                directory = Path(temp)
                destination = directory / "asset.bin"
                destination.write_bytes(b"old")
                attempts = 0

                def flaky_mkstemp(*args, **kwargs):
                    nonlocal attempts
                    attempts += 1
                    if attempts == 1:
                        raise OSError(repair.errno.ENOSPC, "synthetic disk full")
                    return real_mkstemp(*args, **kwargs)

                with patch.object(repair, "_wait_for_disk_space") as wait, patch.object(
                    repair.tempfile,
                    "mkstemp",
                    side_effect=flaky_mkstemp,
                ):
                    repair.atomic_write(destination, b"new")

                self.assertEqual(destination.read_bytes(), b"new")
                self.assertEqual(attempts, 2)
                self.assertGreaterEqual(wait.call_count, 2)
                self.assertEqual(list(directory.glob(".wfpr-*.tmp")), [])

        with self.subTest(stage="atomic replacement"):
            with tempfile.TemporaryDirectory() as temp:
                directory = Path(temp)
                destination = directory / "asset.bin"
                destination.write_bytes(b"old")
                attempts = 0

                def flaky_replace(source, target):
                    nonlocal attempts
                    attempts += 1
                    if attempts == 1:
                        self.assertEqual(Path(target).read_bytes(), b"old")
                        raise OSError(repair.errno.ENOSPC, "synthetic disk full")
                    return real_replace(source, target)

                with patch.object(repair, "_wait_for_disk_space") as wait, patch.object(
                    repair.os,
                    "replace",
                    side_effect=flaky_replace,
                ):
                    repair.atomic_write(destination, b"new")

                self.assertEqual(destination.read_bytes(), b"new")
                self.assertEqual(attempts, 2)
                self.assertGreaterEqual(wait.call_count, 2)
                self.assertEqual(list(directory.glob(".wfpr-*.tmp")), [])

    def test_patch_scan_uses_regular_objects_and_reports_enumeration_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory = root / "0" / "Lotus"
            directory.mkdir(parents=True)
            path = directory / "Asset.bin!E_AAAA"
            path.write_bytes(b"fixture")
            (directory / "Directory.bin!E_AAAA").mkdir()
            (directory / "unrelated.bin").write_bytes(b"ignored")
            objects = repair.scan_existing_content_objects(root)
            self.assertEqual(objects, [repair.ObservedObject("0", "/Lotus/Asset.bin", 0xE, "AAAA", repair._io_path(path))])
            with patch.object(repair.os, "scandir", side_effect=OSError("access denied")):
                with self.assertRaisesRegex(repair.RepairError, "Could not scan existing OpenWF"):
                    repair.scan_existing_content_objects(root)

    def test_packages_enumeration_error_is_not_reported_as_missing(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp)
            (content_root / "0").mkdir()
            with patch.object(Path, "iterdir", side_effect=OSError("access denied")):
                with self.assertRaisesRegex(repair.RepairError, "Could not enumerate captured Packages"):
                    repair._find_packages_objects(content_root)

    def test_cache_windows_enumeration_error_is_not_reported_as_missing(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            target_root = Path(temp)
            with patch.object(Path, "iterdir", side_effect=OSError("access denied")):
                with self.assertRaisesRegex(repair.RepairError, "while locating Cache.Windows"):
                    repair.find_cache_windows_dir(target_root)

class DownloadPlanningTests(unittest.TestCase):
    def test_reuse_scans_only_unresolved_directories_and_rejects_ambiguous_types(self):
        with tempfile.TemporaryDirectory() as temp, redirect_stdout(io.StringIO()):
            root = Path(temp)
            previous, content = root / "previous", root / "content"
            assets = [repair.ManifestAsset("0", "packed", f"/Wanted/{i}.bin", bytes([i]) * 16, 100)
                      for i in range(4)]
            (previous / "0" / "Wanted").mkdir(parents=True)
            (previous / "0" / "Unrelated").mkdir()
            for i, asset in enumerate(assets):
                path = previous / repair.cache_name(asset.logical_path, 0x44, asset.hash_b64, asset.namespace)
                path.write_bytes(ShccOodleTests._direct_shcc(asset.manifest_hash) if i != 2 else b"corrupt")
                if i == 3:
                    other = previous / repair.cache_name(asset.logical_path, 0x45, asset.hash_b64, asset.namespace)
                    other.write_bytes(path.read_bytes())
            cached = {}
            with patch.object(repair.os, "scandir", wraps=repair.os.scandir) as scan:
                planned, total = repair.plan_manifest_downloads(
                    assets, content_root=content, reuse_content_root=previous, oodle=object(),
                    resolver=repair.TypeResolver(None, None, None), base_type_hints={}, base_group_type_hints={},
                    openwf_hints={}, cached_results=cached, workers=2,
                )
            self.assertNotIn("Unrelated", [Path(call.args[0]).name for call in scan.call_args_list])
            self.assertEqual((planned, total), ([], 0))
            self.assertEqual([cached[a.key][0] for a in assets], ["copied", "copied", "skipped", "skipped"])
            self.assertEqual(len(list((content / "0" / "Wanted").iterdir())), 2)

    def test_manifest_download_plan_uses_manifest_cdn_size(self) -> None:
        asset = repair.ManifestAsset(
            namespace="0_ja",
            section="service",
            logical_path="/Languages.bin",
            manifest_hash=bytes(range(16)),
            info=0x20000064,
        )
        resolver = repair.TypeResolver(None, None, None)
        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp)
            planned, total = repair.plan_manifest_downloads(
                [asset],
                content_root=content_root,
                oodle=object(),
                resolver=resolver,
                base_type_hints={("0_ja", "/Languages.bin"): 0x44},
                base_group_type_hints={},
                openwf_hints={},
            )
        self.assertEqual(len(planned), 1)
        self.assertIs(planned[0], asset)
        self.assertEqual(total, 100)

    def test_manifest_download_plan_excludes_valid_local_object(self) -> None:
        asset = repair.ManifestAsset(
            namespace="0",
            section="packed",
            logical_path="/Example.bin",
            manifest_hash=bytes(range(16)),
            info=0x20000100,
        )
        resolver = repair.TypeResolver(None, None, None)
        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp)
            name = repair.cache_name(
                asset.logical_path, 0x44, asset.hash_b64, asset.namespace
            )
            destination = repair.local_path(content_root, name)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(b"fixture")
            with patch.object(repair, "validate_shcc", return_value=None):
                planned, total = repair.plan_manifest_downloads(
                    [asset],
                    content_root=content_root,
                    oodle=object(),
                    resolver=resolver,
                    base_type_hints={("0", "/Example.bin"): 0x44},
                    base_group_type_hints={},
                    openwf_hints={},
                )
        self.assertEqual(planned, [])
        self.assertEqual(total, 0)

    def test_manifest_download_plan_caches_verified_local_result(self) -> None:
        asset = repair.ManifestAsset(
            namespace="0",
            section="packed",
            logical_path="/Cached.bin",
            manifest_hash=bytes(range(16)),
            info=0x20000100,
        )
        resolver = repair.TypeResolver(None, None, None)
        cached_results = {}
        with tempfile.TemporaryDirectory() as temp:
            content_root = Path(temp)
            name = repair.cache_name(
                asset.logical_path, 0x44, asset.hash_b64, asset.namespace
            )
            destination = repair.local_path(content_root, name)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(b"fixture")
            with patch.object(repair, "validate_shcc", return_value=None) as verifier:
                planned, total = repair.plan_manifest_downloads(
                    [asset],
                    content_root=content_root,
                    oodle=object(),
                    resolver=resolver,
                    base_type_hints={("0", "/Cached.bin"): 0x44},
                    base_group_type_hints={},
                    openwf_hints={},
                    cached_results=cached_results,
                )

        key = asset.key
        self.assertEqual(planned, [])
        self.assertEqual(total, 0)
        self.assertEqual(
            cached_results[key],
            ("present", "original base same-path CommonHeader type hint", name, None),
        )
        verifier.assert_called_once()

    def test_parallel_work_cancels_running_tasks_after_failure(self):
        barrier = threading.Barrier(2, timeout=3)
        cancelled = threading.Event()

        def work(number):
            barrier.wait()
            if number == 0:
                raise repair.RepairError("first worker failed")
            if repair._WORKER_CONTEXT.cancel_event.wait(3):
                cancelled.set()
                repair._check_cancelled()
            self.fail("worker was not cancelled")

        with self.assertRaisesRegex(repair.RepairError, "first worker failed"):
            list(repair._ordered_worker_map(work, range(2), 2))
        self.assertTrue(cancelled.is_set())

    def test_unique_openwf_type_retries_failed_inferred_type(self):
        asset = repair.ManifestAsset("0", "packed", "/Asset.bin", bytes(16), 1)
        resolver = repair.TypeResolver(None, None, None)
        with patch.object(repair, "repair_object", side_effect=[
            ("failed", "HTTP 404", 404), ("downloaded", "CDN", 200)
        ]) as recover:
            result = repair.repair_manifest_asset(
                asset, content_root=Path("patch"), source_content_root=Path("patch"),
                oodle=object(), resolver=resolver, label="Completion", base_type_hint=0x44, openwf_type_hint=0x45
            )
        self.assertEqual(result[0], "downloaded")
        self.assertIn("exact current-session OpenWF 404 fallback", result[1])
        self.assertEqual([call.kwargs["name"] for call in recover.call_args_list],
                         [repair.cache_name(asset.logical_path, t, asset.hash_b64, "0") for t in (0x44, 0x45)])

    def test_parallel_preflight_preserves_plan_order(self):
        assets = [repair.ManifestAsset("0", "packed", f"/{i}.bin", bytes(16), i + 1)
                  for i in range(4)]
        barrier = threading.Barrier(2, timeout=3)

        def verify(asset, **kwargs):
            barrier.wait()
            return True, None

        with patch.object(repair, "_manifest_asset_download_preflight", side_effect=verify), \
                redirect_stdout(io.StringIO()):
            actual = repair.plan_manifest_downloads(
                assets, content_root=Path("patch"), oodle=object(),
                resolver=repair.TypeResolver(None, None, None),
                base_type_hints={}, base_group_type_hints={}, openwf_hints={}, workers=2,
            )
        self.assertEqual(actual, (assets, 10))

    def test_large_worker_limit_does_not_create_more_threads_than_assets(self) -> None:
        assets = [
            repair.ManifestAsset("0", "packed", f"/Asset{i}.bin", bytes([i]) * 16, 1)
            for i in range(3)
        ]
        with tempfile.TemporaryDirectory() as temp, patch.object(
            repair, "ThreadPoolExecutor", wraps=repair.ThreadPoolExecutor
        ) as executor, patch.object(
            repair, "repair_manifest_asset", return_value=("downloaded", "CDN", "asset", 200)
        ), redirect_stdout(io.StringIO()):
            root = Path(temp)
            results = repair.repair_planned_manifest_downloads(
                assets, content_root=root, source_content_root=root, oodle=object(),
                resolver=repair.TypeResolver(None, None, None), label="Completion",
                base_type_hints={}, base_group_type_hints={}, openwf_hints={},
                overall_progress=repair.OverallDownloadProgress(3, 3), workers=1024,
            )
        self.assertEqual(len(results), 3)
        self.assertEqual(executor.call_args.kwargs["max_workers"], 3)

    def test_worker_creation_failure_reports_lower_worker_count(self) -> None:
        assets = [
            repair.ManifestAsset("0", "packed", f"/Asset{i}.bin", bytes([i]) * 16, 1)
            for i in range(3)
        ]
        with tempfile.TemporaryDirectory() as temp, patch.object(
            repair.ThreadPoolExecutor, "submit", side_effect=RuntimeError("can't start new thread")
        ), redirect_stdout(io.StringIO()):
            root = Path(temp)
            with self.assertRaisesRegex(repair.RepairError, "Try a lower"):
                repair.repair_planned_manifest_downloads(
                    assets, content_root=root, source_content_root=root, oodle=object(),
                    resolver=repair.TypeResolver(None, None, None), label="Completion",
                    base_type_hints={}, base_group_type_hints={}, openwf_hints={},
                    overall_progress=repair.OverallDownloadProgress(3, 3), workers=1024,
                )

    def test_parallel_manifest_downloads_use_two_workers(self) -> None:
        assets = [
            repair.ManifestAsset(
                namespace="0",
                section="packed",
                logical_path=f"/Parallel{index}.bin",
                manifest_hash=bytes([index]) * 16,
                info=0x20000004,
            )
            for index in (1, 2)
        ]
        barrier = threading.Barrier(2)
        worker_names: set[str] = set()
        worker_lock = threading.Lock()

        def fake_repair(asset, **_kwargs):
            with worker_lock:
                worker_names.add(threading.current_thread().name)
            barrier.wait(timeout=2.0)
            name = f"0{asset.logical_path}!44_{asset.hash_b64}"
            return "downloaded", "CDN", name, 200

        progress = repair.OverallDownloadProgress(8, 2)
        with tempfile.TemporaryDirectory() as temp, patch.object(
            repair,
            "repair_manifest_asset",
            side_effect=fake_repair,
        ), redirect_stdout(io.StringIO()):
            root = Path(temp)
            results = repair.repair_planned_manifest_downloads(
                assets,
                content_root=root,
                source_content_root=root,
                oodle=object(),
                resolver=repair.TypeResolver(None, None, None),
                label="Completion",
                base_type_hints={},
                base_group_type_hints={},
                openwf_hints={},
                overall_progress=progress,
                workers=2,
            )

        self.assertEqual(len(results), 2)
        self.assertEqual(len(worker_names), 2)
        self.assertTrue(all(name.startswith("NCT-CDN") for name in worker_names))

    def test_parallel_download_queue_is_bounded(self) -> None:
        assets = [
            repair.ManifestAsset("0", "packed", f"/Asset{i:02}.bin", bytes([i]) * 16, 1)
            for i in range(20)
        ]
        real_wait = repair.wait
        pending_sizes = []

        def track_wait(futures, **kwargs):
            pending_sizes.append(len(futures))
            return real_wait(futures, **kwargs)

        def fake_repair(asset, **kwargs):
            return "downloaded", "CDN", asset.logical_path, 200

        with tempfile.TemporaryDirectory() as temp, patch.object(
            repair, "repair_manifest_asset", side_effect=fake_repair
        ), patch.object(repair, "wait", side_effect=track_wait), redirect_stdout(io.StringIO()):
            root = Path(temp)
            results = repair.repair_planned_manifest_downloads(
                assets, content_root=root, source_content_root=root, oodle=object(),
                resolver=repair.TypeResolver(None, None, None), label="Completion",
                base_type_hints={}, base_group_type_hints={}, openwf_hints={},
                overall_progress=repair.OverallDownloadProgress(20, 20), workers=2,
            )
        self.assertEqual(len(results), 20)
        self.assertLessEqual(max(pending_sizes), 4)

    def test_parallel_manifest_downloads_worker_one_is_sequential(self) -> None:
        assets = [
            repair.ManifestAsset(
                namespace="0",
                section="packed",
                logical_path=f"/Sequential{index}.bin",
                manifest_hash=bytes([index]) * 16,
                info=0x20000004,
            )
            for index in (1, 2)
        ]
        worker_names: list[str] = []

        def fake_repair(asset, **_kwargs):
            worker_names.append(threading.current_thread().name)
            name = f"0{asset.logical_path}!44_{asset.hash_b64}"
            return "downloaded", "CDN", name, 200

        progress = repair.OverallDownloadProgress(8, 2)
        with tempfile.TemporaryDirectory() as temp, patch.object(
            repair,
            "repair_manifest_asset",
            side_effect=fake_repair,
        ), redirect_stdout(io.StringIO()):
            root = Path(temp)
            results = repair.repair_planned_manifest_downloads(
                assets,
                content_root=root,
                source_content_root=root,
                oodle=object(),
                resolver=repair.TypeResolver(None, None, None),
                label="Completion",
                base_type_hints={},
                base_group_type_hints={},
                openwf_hints={},
                overall_progress=progress,
                workers=1,
            )

        self.assertEqual(len(results), 2)
        self.assertEqual(worker_names, [threading.current_thread().name] * 2)

    def test_transient_line_padding_returns_cursor_to_current_frame(self) -> None:
        stream = FakeTTY()
        terminal_size = repair.os.terminal_size((80, 24))
        with patch.object(repair.sys, "stdout", stream), patch.object(
            repair.shutil, "get_terminal_size", return_value=terminal_size
        ):
            line = repair.TransientLine()
            line.render("abcdefghij", "abcdefghij", force=True)
            line.render("abc", "abc", force=True)

        self.assertEqual(stream.getvalue(), "\rabcdefghij\rabc       " + "\b" * 7)

    def test_aggregate_progress_matches_active_bytes_across_retries(self) -> None:
        with redirect_stdout(io.StringIO()):
            progress = repair.OverallDownloadProgress(2048, 1024)
            for thread_id in range(1024):
                with patch.object(repair.threading, "get_ident", return_value=thread_id):
                    progress.start_attempt(2)
                    progress.update(1)
            self.assertEqual(progress.wire_bytes - progress._settled_wire_bytes, 1024)
            for thread_id in range(1024):
                with patch.object(repair.threading, "get_ident", return_value=thread_id):
                    if thread_id % 3 == 0:
                        progress.rollback_attempt()
                    elif thread_id % 3 == 1:
                        progress.start_attempt(2)
                        progress.update(2)
                        progress.commit_attempt(2)
                    else:
                        progress.update(1)
                    self.assertEqual(
                        progress.wire_bytes - progress._settled_wire_bytes,
                        sum(received for _, received in progress._active.values()),
                    )

    def test_overall_download_progress_tracks_two_active_workers(self) -> None:
        output = FakeTTY()
        with redirect_stdout(output):
            progress = repair.OverallDownloadProgress(300, 2)
            with patch.object(repair.threading, "get_ident", return_value=101):
                progress.start_attempt(100)
                progress.update(40)
            with patch.object(repair.threading, "get_ident", return_value=202):
                progress.start_attempt(200)
                progress.update(60)

            self.assertEqual(len(progress._active), 2)
            self.assertEqual(sum(item[1] for item in progress._active.values()), 100)
            self.assertEqual(progress.wire_bytes, 100)

            with patch.object(repair.threading, "get_ident", return_value=101):
                progress.commit_attempt(100)
            with patch.object(repair.threading, "get_ident", return_value=202):
                progress.commit_attempt(200)

        self.assertEqual(progress.completed, 300)
        self.assertEqual(progress.files_completed, 2)
        self.assertEqual(progress._active, {})
        self.assertNotIn(" active", output.getvalue())
        self.assertNotIn("first", output.getvalue())
        self.assertNotIn("second", output.getvalue())

    def test_download_asset_global_progress_retains_only_verified_retry(self) -> None:
        fake_curl = FakePycurl([
            {"status": 200, "content_length": 4, "chunks": [b"data"]},
            {"status": 200, "content_length": 4, "chunks": [b"data"]},
        ])
        progress = repair.OverallDownloadProgress(4, 1)
        with patch.object(repair, "_pycurl", fake_curl), patch.object(
            repair, "_CURL_LOCAL", threading.local()
        ), patch.object(
            repair,
            "validate_shcc",
            side_effect=[repair.RepairError("synthetic bad object"), None],
        ) as verifier, patch.object(repair.time, "sleep"), redirect_stdout(io.StringIO()):
            body, error, status = repair.download_asset(
                "https://example.invalid/object",
                display_name="object",
                expected_hash="hash",
                oodle=object(),
                expected_size=4,
                overall_progress=progress,
            )

        self.assertEqual(bytes(body or b""), b"data")
        self.assertIsNone(error)
        self.assertEqual(status, 200)
        self.assertEqual(progress.completed, 0)
        self.assertEqual(progress.wire_bytes, 8)
        self.assertEqual(progress.files_completed, 0)
        self.assertEqual(sum(item[1] for item in progress._active.values()), 4)
        self.assertEqual(fake_curl.created, 1)
        self.assertTrue(
            all(call.kwargs["progress_name"] is None for call in verifier.call_args_list)
        )

    def test_libcurl_reuses_thread_handle_without_connection_close(self) -> None:
        fake_curl = FakePycurl([
            {"status": 200, "content_length": 3, "chunks": [b"one"]},
            {"status": 200, "content_length": 3, "chunks": [b"two"]},
        ])
        with patch.object(repair, "_pycurl", fake_curl), patch.object(
            repair, "_CURL_LOCAL", threading.local()
        ), redirect_stdout(io.StringIO()):
            first, first_status = repair._curl_download_bytes(
                "https://example.invalid/one", "one"
            )
            second, second_status = repair._curl_download_bytes(
                "https://example.invalid/two", "two"
            )

        self.assertEqual(bytes(first), b"one")
        self.assertEqual(bytes(second), b"two")
        self.assertEqual((first_status, second_status), (200, 200))
        self.assertEqual(fake_curl.created, 1)
        self.assertEqual(len(fake_curl.handles[0].history), 2)
        for options in fake_curl.handles[0].history:
            self.assertNotIn("Connection: close", options[fake_curl.HTTPHEADER])

    def test_libcurl_releases_callbacks_after_success_and_error(self):
        fake_curl = FakePycurl([
            {"status": 200, "content_length": 3, "chunks": [b"one"]},
            {"status": 200, "content_length": 8, "chunks": [b"too much"]},
        ])
        with patch.object(repair, "_pycurl", fake_curl), patch.object(
            repair, "_CURL_LOCAL", threading.local()
        ), redirect_stdout(io.StringIO()):
            body, status = repair._curl_download_bytes("https://example.invalid/one", "one")
            self.assertEqual((body, status), (b"one", 200))
            self.assertEqual(fake_curl.handles[0].options, {})
            with self.assertRaises(OSError):
                repair._curl_download_bytes("https://example.invalid/two", "two", max_bytes=4)
            self.assertEqual(fake_curl.handles[0].options, {})
            self.assertEqual(fake_curl.created, 1)

    def test_libcurl_redirect_body_does_not_pollute_final_download_or_progress(self) -> None:
        fake_curl = FakePycurl([[
            {"status": 302, "reason": "Found", "content_length": 8, "chunks": [b"redirect"]},
            {"status": 200, "content_length": 4, "chunks": [b"data"]},
        ]])
        progress = repair.OverallDownloadProgress(4, 1)
        with patch.object(repair, "_pycurl", fake_curl), patch.object(
            repair, "_CURL_LOCAL", threading.local()
        ), redirect_stdout(io.StringIO()):
            body, status = repair._curl_download_bytes(
                "https://example.invalid/object",
                "object",
                overall_progress=progress,
                planned_size=4,
            )

        self.assertEqual(bytes(body), b"data")
        self.assertEqual(status, 200)
        self.assertEqual(progress.wire_bytes, 4)
        self.assertEqual(sum(item[1] for item in progress._active.values()), 4)

    def test_libcurl_retries_transient_http_status_on_same_handle(self) -> None:
        fake_curl = FakePycurl([
            {"status": 503, "content_length": 0, "chunks": []},
            {"status": 200, "content_length": 4, "chunks": [b"data"]},
        ])
        progress = repair.OverallDownloadProgress(4, 1)
        with patch.object(repair, "_pycurl", fake_curl), patch.object(
            repair, "_CURL_LOCAL", threading.local()
        ), patch.object(repair, "validate_shcc"), patch.object(
            repair.time, "sleep"
        ), redirect_stdout(io.StringIO()):
            body, error, status = repair.download_asset(
                "https://example.invalid/object",
                display_name="object",
                expected_hash="hash",
                oodle=object(),
                expected_size=4,
                overall_progress=progress,
            )

        self.assertEqual(bytes(body or b""), b"data")
        self.assertIsNone(error)
        self.assertEqual(status, 200)
        self.assertEqual(fake_curl.created, 1)
        self.assertEqual(len(fake_curl.handles[0].history), 2)
        self.assertEqual(progress.completed, 0)
        self.assertEqual(progress.files_completed, 0)
        self.assertEqual(sum(item[1] for item in progress._active.values()), 4)

    def test_repair_progress_commits_only_after_successful_save(self):
        for fail in (False, True):
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                progress = repair.OverallDownloadProgress(4, 1)

                def download(*_args, **_kwargs):
                    progress.start_attempt(4)
                    progress.update(4)
                    return b"data", None, 200

                def save(*_args, **_kwargs):
                    self.assertEqual((progress.completed, progress.files_completed), (0, 0))
                    if fail:
                        raise OSError("synthetic write failure")

                with patch.object(repair, "download_asset", side_effect=download), \
                        patch.object(repair, "atomic_write", side_effect=save), \
                        redirect_stdout(io.StringIO()):
                    result = repair.repair_object(
                        content_root=root, name="0/Test!1_hash", expected_hash="hash",
                        oodle=object(), label="Completion", expected_size=4,
                        overall_progress=progress,
                    )
                self.assertEqual(result[0], "failed" if fail else "downloaded")
                self.assertEqual((progress.completed, progress.files_completed),
                                 (0, 0) if fail else (4, 1))
                self.assertEqual(progress._active, {})
                self.assertEqual(progress.wire_bytes, 4)

    def test_invalid_exact_object_is_not_verified_twice(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            asset = repair.ManifestAsset("0", "packed", "/Test.bin", bytes(16), 1)
            name = repair.cache_name(asset.logical_path, 0x44, asset.hash_b64, asset.namespace)
            original = root / name
            original.parent.mkdir(parents=True)
            original.write_bytes(b"bad")
            observation = repair.ObservedObject("0", "/Test.bin", 0x44, asset.hash_b64, original)
            with redirect_stdout(io.StringIO()):
                evidence = repair.build_patch_type_evidence([observation], None, None)
            resolver = repair.TypeResolver(None, None, evidence)
            with patch.object(repair, "validate_shcc", side_effect=repair.RepairError("invalid")) as verify, \
                    patch.object(repair, "download_asset", return_value=(b"replacement", None, 200)), \
                    patch.object(repair, "atomic_write") as save, redirect_stdout(io.StringIO()):
                result = repair.repair_manifest_asset(
                    asset, content_root=root, source_content_root=root,
                    resolver=resolver, oodle=object(), label="Completion"
                )
            self.assertEqual(result[0], "repaired")
            verify.assert_called_once()
            self.assertEqual(save.call_args.args[:2], (original, b"replacement"))

    def test_preflight_invalid_object_is_reused_or_rechecked_if_replaced(self):
        valid = ShccOodleTests._direct_shcc(bytes(range(16)))
        corrupt = valid[:-1] + bytes([valid[-1] ^ 1])
        for observed in (False, True):
            for replaced in (False, True):
                with self.subTest(observed=observed, replaced=replaced), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp)
                    asset = repair.ManifestAsset("0", "packed", "/Asset.bin", bytes(range(16)), len(valid))
                    name = repair.cache_name(asset.logical_path, 0x44, asset.hash_b64, asset.namespace)
                    path = root / name
                    path.parent.mkdir(parents=True)
                    path.write_bytes(corrupt)
                    observation = repair.ObservedObject("0", asset.logical_path, 0x44, asset.hash_b64, path)
                    with redirect_stdout(io.StringIO()):
                        evidence = repair.build_patch_type_evidence([observation], None, None) if observed else None
                    resolver = repair.TypeResolver(None, None, evidence)
                    hints = {(asset.namespace, asset.logical_path): 0x44}
                    rejected = {}
                    with patch.object(repair, "validate_shcc", wraps=repair.validate_shcc) as verify, \
                            patch.object(repair, "download_asset", return_value=(valid, None, 200)) as download, \
                            redirect_stdout(io.StringIO()):
                        planned, size = repair.plan_manifest_downloads(
                            [asset], content_root=root, source_content_root=root, oodle=object(),
                            resolver=resolver, base_type_hints=hints, base_group_type_hints={}, openwf_hints={},
                            rejected_objects=rejected,
                        )
                        self.assertEqual((planned, size), ([asset], len(valid)))
                        self.assertIn(path, rejected[asset.key])
                        if replaced:
                            new_path = path.with_suffix(".replacement")
                            new_path.write_bytes(valid)
                            repair.os.replace(new_path, path)
                        result = repair.repair_planned_manifest_downloads(
                            planned, content_root=root, source_content_root=root, oodle=object(),
                            resolver=resolver, label="Completion", base_type_hints=hints,
                            base_group_type_hints={}, openwf_hints={}, rejected_objects=rejected,
                            overall_progress=repair.OverallDownloadProgress(size, len(planned)), workers=1,
                        )
                    self.assertEqual(path.read_bytes(), valid)
                    self.assertEqual(result[asset.key][0], "present" if replaced else "repaired")
                    self.assertEqual(verify.call_count, 2 if replaced else 1)
                    self.assertEqual(download.call_count, 0 if replaced else 1)

    def test_rejected_check_compares_opened_file_identity_not_path_stat(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "corrupt.bin"
            path.write_bytes(b"bad")
            with path.open("rb") as stream:
                signature = repair._file_signature(repair.os.fstat(stream.fileno()))
            rejected = {path: repair.RejectedLocalObject(signature, "bad object")}
            # Simulate platforms where path.stat() and fstat() expose different
            # identity fields. Rechecking an unchanged file must not rely on stat().
            with patch.object(Path, "stat", side_effect=AssertionError("path-stat identity is not comparable")):
                self.assertEqual(repair._rejected_local_reason(rejected, path), "bad object")
            path.write_bytes(b"changed")
            self.assertIsNone(repair._rejected_local_reason(rejected, path))

    def test_preflight_read_error_is_not_cached_as_corruption(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            asset = repair.ManifestAsset("0", "packed", "/Test.bin", bytes(16), 1)
            name = repair.cache_name(asset.logical_path, 0x44, asset.hash_b64, asset.namespace)
            path = root / name
            path.parent.mkdir(parents=True)
            path.write_bytes(b"fixture")
            resolver = repair.TypeResolver(None, None, None)
            hints = {(asset.namespace, asset.logical_path): 0x44}
            rejected = {}
            with patch.object(repair, "validate_shcc", side_effect=[OSError("read failed"), None]) as verify, \
                    patch.object(repair, "download_asset") as download, redirect_stdout(io.StringIO()):
                planned, size = repair.plan_manifest_downloads(
                    [asset], content_root=root, oodle=object(), resolver=resolver, base_type_hints=hints,
                    base_group_type_hints={}, openwf_hints={}, rejected_objects=rejected,
                )
                self.assertFalse(rejected)
                result = repair.repair_planned_manifest_downloads(
                    planned, content_root=root, source_content_root=root, oodle=object(),
                    resolver=resolver, label="Completion", base_type_hints=hints,
                    base_group_type_hints={}, openwf_hints={}, rejected_objects=rejected,
                    overall_progress=repair.OverallDownloadProgress(size, len(planned)), workers=1,
                )
            self.assertEqual(result[asset.key][0], "present")
            self.assertEqual(verify.call_count, 2)
            download.assert_not_called()

    def test_planned_asset_verified_locally_is_removed_from_cdn_total(self):
        asset = repair.ManifestAsset("0", "packed", "/Asset.bin", bytes(16), 100)
        progress = repair.OverallDownloadProgress(100, 1)
        with patch.object(repair, "repair_manifest_asset", return_value=("present", None, "asset", None)), \
                redirect_stdout(io.StringIO()):
            result = repair.repair_planned_manifest_downloads(
                [asset], content_root=Path("patch"), source_content_root=Path("patch"),
                oodle=object(), resolver=repair.TypeResolver(None, None, None), label="Completion",
                base_type_hints={}, base_group_type_hints={}, openwf_hints={}, overall_progress=progress, workers=1,
            )
        self.assertEqual(result[asset.key][0], "present")
        self.assertEqual((progress.completed, progress.total, progress.files_completed, progress.files_total),
                         (0, 0, 0, 0))

    def test_overall_download_progress_rolls_back_retry_and_adjusts_total(self) -> None:
        with redirect_stdout(io.StringIO()):
            progress = repair.OverallDownloadProgress(300, 2)
            progress.start_attempt(100)
            progress.update(40)
            progress.rollback_attempt()
            self.assertEqual(progress.completed, 0)
            self.assertEqual(progress.wire_bytes, 40)

            progress.start_attempt(100)
            progress.update(120)
            progress.commit_attempt(120)

        self.assertEqual(progress.completed, 120)
        self.assertEqual(progress.total, 320)
        self.assertEqual(progress.files_completed, 1)

    def test_crc32c_known_vector_python_fallback(self) -> None:
        with patch.object(repair, "_google_crc32c", None):
            self.assertEqual(repair.crc32c(b"123456789"), 0xE3069283)

    def test_crc32c_prefix_matches_for_mutable_and_immutable_inputs(self):
        with patch.object(repair, "_google_crc32c", None):
            for data in (b"123456789ignored", bytearray(b"123456789ignored")):
                self.assertEqual(repair.crc32c(data, end=9), 0xE3069283)
                self.assertEqual(repair.crc32c(data, end=0), 0)

    def test_crc32c_uses_native_google_backend_when_available(self) -> None:
        chunks: list[bytes] = []

        class FakeChecksum:
            def update(self, chunk):
                chunks.append(bytes(chunk))

            def digest(self):
                return (0xE3069283).to_bytes(4, "big")

        class FakeGoogleCRC32C:
            implementation = "c"
            Checksum = FakeChecksum

        with patch.object(repair, "_google_crc32c", FakeGoogleCRC32C):
            result = repair.crc32c(b"123456789ignored", end=9)

        self.assertEqual(result, 0xE3069283)
        self.assertEqual(chunks, [b"123456789"])

    def test_overall_download_message_scope_restores_bottom_progress(self) -> None:
        progress = repair.OverallDownloadProgress(10, 1)
        with patch.object(progress.line, "finish") as finisher, patch.object(
            progress, "_render"
        ) as renderer:
            with progress.message_scope():
                pass

        finisher.assert_called_once()
        renderer.assert_called_once_with(force=True)

    def test_manifest_type_fallback_helper_keeps_priority_order(self) -> None:
        asset = repair.ManifestAsset(
            namespace="A",
            section="packed",
            logical_path="/Synthetic.shader",
            manifest_hash=bytes(range(16)),
            info=0x20000100,
        )
        resolver = repair.TypeResolver(None, None, None)
        with patch.object(
            repair,
            "resolve_manifest_asset_type",
            return_value=(None, None),
        ):
            type_id, source = repair._resolve_manifest_asset_type_with_fallbacks(
                asset,
                resolver=resolver,
                base_type_hint=0x11,
                base_group_type_hint=0x22,
                openwf_type_hint=0x33,
            )

        self.assertEqual(type_id, 0x11)
        self.assertEqual(source, "original base same-path CommonHeader type hint")

    def test_planned_downloads_report_finished_assets_in_path_order(self) -> None:
        assets = [
            repair.ManifestAsset(
                namespace="0",
                section="packed",
                logical_path=f"/Finished{index}.bin",
                manifest_hash=bytes([index]) * 16,
                info=0x20000004,
            )
            for index in (2, 1)
        ]

        def fake_repair(asset, **_kwargs):
            name = f"0{asset.logical_path}!44_{asset.hash_b64}"
            return "downloaded", "CDN", name, 200

        progress = repair.OverallDownloadProgress(8, 2)
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as temp, patch.object(
            repair,
            "repair_manifest_asset",
            side_effect=fake_repair,
        ), redirect_stdout(output):
            root = Path(temp)
            results = repair.repair_planned_manifest_downloads(
                assets,
                content_root=root,
                source_content_root=root,
                oodle=object(),
                resolver=repair.TypeResolver(None, None, None),
                label="Completion",
                base_type_hints={},
                base_group_type_hints={},
                openwf_hints={},
                overall_progress=progress,
                workers=2,
            )

        self.assertEqual(len(results), 2)
        text = output.getvalue()
        self.assertEqual(text.count("Finished1.bin"), 1)
        self.assertEqual(text.count("Finished2.bin"), 1)
        self.assertLess(text.index("Finished1.bin"), text.index("Finished2.bin"))

    def test_parallel_download_results_are_ordered_despite_reverse_completion(self) -> None:
        assets = [
            repair.ManifestAsset(
                namespace="0",
                section="packed",
                logical_path=f"/Lotus/AbilityVideos/AshPower{index}_s.bk2",
                manifest_hash=bytes([index]) * 16,
                info=0x20000004,
            )
            for index in (4, 2, 3, 1)
        ]
        second_finished = threading.Event()
        completion_order: list[int] = []
        completion_lock = threading.Lock()

        def fake_repair(asset, **_kwargs):
            number = int(asset.logical_path.split("AshPower")[1].split("_")[0])
            if number == 1:
                if not second_finished.wait(timeout=3.0):
                    raise AssertionError("Second worker did not run in parallel")
                # Ensure the second future completes before the first one.
                time.sleep(0.05)
            with completion_lock:
                completion_order.append(number)
            if number == 2:
                second_finished.set()
            name = f"0{asset.logical_path}!AA_{asset.hash_b64}"
            return "downloaded", "CDN", name, 200

        output = io.StringIO()
        with tempfile.TemporaryDirectory() as temp, patch.object(
            repair, "repair_manifest_asset", side_effect=fake_repair
        ), redirect_stdout(output):
            root = Path(temp)
            results = repair.repair_planned_manifest_downloads(
                assets,
                content_root=root,
                source_content_root=root,
                oodle=object(),
                resolver=repair.TypeResolver(None, None, None),
                label="Completion",
                base_type_hints={},
                base_group_type_hints={},
                openwf_hints={},
                overall_progress=repair.OverallDownloadProgress(16, 4),
                workers=2,
            )

        self.assertEqual(len(results), 4)
        self.assertEqual(completion_order[0], 2)
        rows = [line for line in output.getvalue().splitlines() if line.startswith("[Downloaded] 200 | ")]
        self.assertEqual(len(rows), 4)
        for number, row in enumerate(rows, 1):
            self.assertIn(f"AshPower{number}_s.bk2", row)

    def test_base_toc_fingerprint_is_stable_and_detects_edits(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first = root / "first"
            second = root / "second"
            first.mkdir()
            second.mkdir()
            for directory in (first, second):
                (directory / "H.Windows.toc").write_bytes(b"base toc data")
                (directory / "H.Windows_en.toc").write_bytes(b"english toc")
            fingerprint = repair.base_toc_fingerprint(first)
            self.assertEqual(len(fingerprint), 64)
            self.assertEqual(fingerprint, repair.base_toc_fingerprint(second))
            (second / "H.Windows.toc").write_bytes(b"base toc DATA")
            self.assertNotEqual(fingerprint, repair.base_toc_fingerprint(second))

    def test_incorrect_pinned_base_rejected_before_patch_access(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            patch_root = root / "patch"
            base_root = root / "base"
            cache_dir = base_root / "Cache.Windows"
            patch_root.mkdir()
            cache_dir.mkdir(parents=True)
            (cache_dir / "H.Windows.toc").write_bytes(b"header")
            with patch.object(repair, "resolve_content_root") as resolve, redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(repair.RepairError, "fingerprint differs"):
                    repair.run(patch_root, base_root, expected_base_fingerprint="0" * 64)
                resolve.assert_not_called()

    def test_worker_disk_wait_is_coordinated_and_resumable(self) -> None:
        from collections import namedtuple
        DiskUsage = namedtuple("DiskUsage", "total used free")
        progress = repair.OverallDownloadProgress(10, 1)
        event = threading.Event()
        free_values = iter((1, 1, repair.DISK_SAFETY_HEADROOM_BYTES + 10))
        lines = io.StringIO()
        with tempfile.TemporaryDirectory() as temp, patch.object(
            repair.shutil, "disk_usage",
            side_effect=lambda _path: DiskUsage(4 * 1024**3, 0, next(free_values)),
        ), patch.object(repair.threading.Event, "wait", return_value=False), patch.object(
            repair, "_warn_low_disk_space"
        ), redirect_stdout(lines):
            with repair._download_worker_context(event, progress):
                repair._wait_for_disk_space(Path(temp), 4, "test asset")
        output = lines.getvalue()
        self.assertEqual(output.count("[Waiting]"), 1)
        self.assertEqual(output.count("[Resumed]"), 1)

    def test_cancelled_disk_wait_aborts_without_busy_loop(self) -> None:
        progress = repair.OverallDownloadProgress(1, 1)
        event = threading.Event()
        event.set()
        with tempfile.TemporaryDirectory() as temp, patch.object(
            repair.shutil, "disk_usage"
        ) as usage:
            with repair._download_worker_context(event, progress):
                with self.assertRaises(CancelledError):
                    repair._wait_for_disk_space(Path(temp), 10, "cancelled asset")
            usage.assert_not_called()

    def test_cancelled_atomic_write_preserves_previous_file(self) -> None:
        progress = repair.OverallDownloadProgress(1, 1)
        event = threading.Event()
        event.set()
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / "asset.bin"
            destination.write_bytes(b"unchanged")
            with repair._download_worker_context(event, progress):
                with self.assertRaises(CancelledError):
                    repair.atomic_write(destination, b"replacement")
            self.assertEqual(destination.read_bytes(), b"unchanged")
            self.assertEqual(list(Path(temp).glob(".wfpr-*.tmp")), [])

    def test_ctrl_c_cancels_queued_downloads_and_stops_running_workers(self) -> None:
        assets = [
            repair.ManifestAsset(
                namespace="0", section="packed", logical_path=f"/Asset{number}.bin",
                manifest_hash=bytes([number]) * 16, info=0x20000004,
            )
            for number in range(1, 7)
        ]
        entered = threading.Event()
        cancelled = threading.Event()
        seen: list[int] = []
        lock = threading.Lock()

        def fake_repair(asset, **_kwargs):
            with lock:
                seen.append(int(asset.logical_path.split("Asset")[1].split(".")[0]))
            entered.set()
            event = repair._WORKER_CONTEXT.cancel_event
            if event.wait(timeout=3.0):
                cancelled.set()
                raise CancelledError()
            raise AssertionError("Worker was not cancelled")

        def fake_wait(_futures, **_kwargs):
            if not entered.wait(timeout=3.0):
                raise AssertionError("Worker not started")
            raise KeyboardInterrupt()

        with tempfile.TemporaryDirectory() as temp, patch.object(
            repair, "repair_manifest_asset", side_effect=fake_repair
        ), patch.object(repair, "wait", side_effect=fake_wait), redirect_stdout(io.StringIO()):
            root = Path(temp)
            with self.assertRaises(KeyboardInterrupt):
                repair.repair_planned_manifest_downloads(
                    assets, content_root=root, source_content_root=root,
                    oodle=object(), resolver=repair.TypeResolver(None, None, None),
                    label="Completion", base_type_hints={}, base_group_type_hints={},
                    openwf_hints={}, overall_progress=repair.OverallDownloadProgress(20, 6),
                    workers=2,
                )
        self.assertTrue(cancelled.is_set())
        self.assertLessEqual(len(seen), 2)

    def test_download_cancellation_during_curl_callback(self) -> None:
        event = threading.Event()
        progress = repair.OverallDownloadProgress(4, 1)
        fake_curl = FakePycurl([{"status": 200, "content_length": 4, "chunks": [b"data"]}])
        real_perform = FakeCurl.perform

        def interrupted_perform(handle):
            event.set()
            real_perform(handle)

        with patch.object(repair, "_pycurl", fake_curl), patch.object(
            repair, "_CURL_LOCAL", threading.local()
        ), patch.object(FakeCurl, "perform", interrupted_perform), redirect_stdout(io.StringIO()):
            with repair._download_worker_context(event, progress):
                with self.assertRaises(CancelledError):
                    repair.download_asset(
                        "https://example.invalid/asset", display_name="asset",
                        expected_hash="hash", oodle=object(), expected_size=4,
                        overall_progress=progress,
                    )
        self.assertEqual(fake_curl.created, 1)
        self.assertIn(fake_curl.XFERINFOFUNCTION, fake_curl.handles[0].history[0])
        self.assertEqual(fake_curl.handles[0].options, {})
        self.assertEqual(progress.completed, 0)

    def test_warning_prefix_uses_yellow_with_windows_console_handle(self):
        class Console(io.StringIO):
            def isatty(self):
                return True

            def fileno(self):
                return 42

        stream = Console()
        msvcrt = Mock()
        msvcrt.get_osfhandle.return_value = 0x123456789
        kernel32 = Mock()

        def get_mode(handle, mode):
            self.assertEqual(handle.value, 0x123456789)
            mode._obj.value = 0
            return 1

        kernel32.GetConsoleMode.side_effect = get_mode
        kernel32.SetConsoleMode.return_value = 1
        with patch.object(repair.os, "name", "nt"), \
                patch.dict(sys.modules, {"msvcrt": msvcrt}), \
                patch.object(repair.ctypes, "WinDLL", return_value=kernel32, create=True), \
                patch.object(common, "_COLOR_SUPPORT_CACHE", {}), patch.dict(repair.os.environ):
            repair.os.environ.pop("NO_COLOR", None)
            repair.print_warning("sample", prefix="[H.Cache]", file=stream)
            repair.print_warning("another", file=stream)
            msvcrt.get_osfhandle.assert_called_once_with(42)
            kernel32.SetConsoleMode.assert_called_once()
            handle, mode = kernel32.SetConsoleMode.call_args.args
            self.assertEqual(handle.value, 0x123456789)
            self.assertEqual(mode, 5)
            self.assertEqual(stream.getvalue(), "[H.Cache] \x1b[33mWARNING:\x1b[0m sample\n"
                                                "\x1b[33mWARNING:\x1b[0m another\n")

    def test_warning_remains_plain_when_redirected_or_color_disabled(self):
        stream = io.StringIO()
        repair.print_warning("sample", file=stream)
        self.assertEqual(stream.getvalue(), "WARNING: sample\n")
        with patch.dict(repair.os.environ, {"NO_COLOR": "1"}), \
                patch.object(stream, "isatty", return_value=True):
            repair.print_warning("disabled", file=stream)
        self.assertEqual(stream.getvalue(), "WARNING: sample\nWARNING: disabled\n")

    def test_redirected_output_not_colored_from_stale_stream_cache(self) -> None:
        buffer = io.StringIO()
        with patch.object(common, "_COLOR_SUPPORT_CACHE", {(id(buffer), 42): True}):
            self.assertFalse(repair._enable_console_colors(buffer))
            with redirect_stdout(buffer):
                repair._print(repair._object_result_message("downloaded", "0/test", None, 200))
        self.assertEqual(buffer.getvalue(), "[Downloaded] 200 | /0/test | CDN\n")

    def test_modified_base64_matches_reference(self):
        for size in range(257):
            data = bytes(range(256))[:size]
            self.assertEqual(repair.b64m_encode(data), base64.b64encode(data).decode("ascii").rstrip("=").replace("/", "-"))

    def test_progress_fit_and_clear_before_log(self):
        stream = io.StringIO()
        with patch.object(stream, "isatty", return_value=True), redirect_stdout(stream), \
                patch.object(repair.shutil, "get_terminal_size", return_value=repair.os.terminal_size((12, 24))):
            progress = repair.TransientLine()
            self.assertTrue(progress.render("日本語 progress", "日本語 progress", force=True))
            self.assertLessEqual(common.console_text_width(stream.getvalue().strip()), 11)
            repair._print("[Copied] OK | /0/test")
            self.assertFalse(progress._visible)
        self.assertTrue(stream.getvalue().endswith("[Copied] OK | /0/test\n"))

class PatchRuntimeValidationTests(unittest.TestCase):
    def test_patch_runtime_validation_exercises_native_dependencies(self):
        capstone = Mock(CS_ARCH_X86=1, CS_MODE_64=2)
        decoder = capstone.Cs.return_value
        decoder.disasm.return_value = iter([Mock(mnemonic="nop")])
        pycurl = Mock()
        oodle = Mock()
        with (patch.object(repair, "_load_optional_type_dependencies", return_value=(None, capstone, None)),
              patch.object(repair, "_require_pycurl", return_value=pycurl),
              patch.object(repair, "_native_crc32c_available", return_value=True),
              patch.object(repair, "crc32c", return_value=0xE3069283),
              patch.object(repair, "Oodle", return_value=oodle)):
            repair.validate_patch_runtime()
            capstone.Cs.assert_called_once_with(1, 2)
            decoder.disasm.assert_called_once_with(b"\x90", 0)
            pycurl.Curl.return_value.close.assert_called_once_with()
            oodle._load.assert_called_once_with()

    def test_patch_runtime_validation_rejects_broken_decoder(self):
        capstone = Mock()
        capstone.Cs.return_value.disasm.return_value = iter([])
        with (patch.object(repair, "_load_optional_type_dependencies", return_value=(None, capstone, None)),
              self.assertRaisesRegex(repair.RepairError, "Capstone x64 decoding")):
            repair.validate_patch_runtime()

if __name__ == "__main__":
    unittest.main()
