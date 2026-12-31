from __future__ import annotations

import contextlib
import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import config
import cache as engine
import patch_workflow as workflow

def args(*values):
    parser = config.build_argument_parser()
    parsed = parser.parse_args(values)
    config.validate_patch_arguments(parser, parsed)
    return parsed

class PatchWorkflowTests(unittest.TestCase):
    def test_worker_validation(self):
        for value in ("0", "-1", "1025", "bad", "1.5"):
            with self.subTest(value=value), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                args("--launcherless", "--steam-base", "base", "--workers", value)
        self.assertEqual(args("--launcherless", "--steam-base", "base", "-j", "12").workers, 12)

    def test_index_parser_requires_exe_and_cache_and_ignores_root_filtered_entries(self):
        digest = "a" * 32
        inventory = f"/Lotus/Language/MOTD.rtf.{'b'*32}.lzma,1\n/Tools/test.bin.{'c'*32}.lzma,3\n/Warframe.x64.exe.{digest}.lzma,123\n/Cache.Windows/H.Cache.Windows.toc.{'d'*32}.lzma,456"
        index = engine.parse_launcher_index(inventory.encode())
        self.assertEqual((index.exe_md5, index.exe_size, index.cache_entries), (digest, 123, 1))
        with self.assertRaises(engine.RepairError):
            engine.parse_launcher_index(f"/Warframe.x64.exe.{digest}.lzma,1".encode())
        with self.assertRaises(engine.RepairError):
            engine.parse_launcher_index((inventory + f"\n/Warframe.x64.exe.{'b'*32}.lzma,1").encode())

    def test_output_cannot_be_inside_base_even_when_cache_directory_was_selected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cache = root / "base" / "Cache.Windows"
            cache.mkdir(parents=True)
            output = cache.parent / "patch"
            with patch.object(engine, "bootstrap_launcherless") as bootstrap:
                with self.assertRaisesRegex(engine.RepairError, "read-only input"):
                    workflow.run_patch_command(args("--launcherless", "-b", str(cache), "-o", str(output)))
            bootstrap.assert_not_called()
            self.assertFalse(output.exists())

    def test_only_stripped_bootstrap_stays_separate_from_output_and_base(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base = root / "base"
            cache = base / "Cache.Windows"
            cache.mkdir(parents=True)
            original = cache / "H.Cache.Windows.toc"
            original.write_bytes(b"untouched")
            output = root / "stripped"
            with patch.object(engine, "bootstrap_launcherless") as bootstrap, patch.object(engine, "run", return_value=0) as repair:
                self.assertEqual(workflow.run_patch_command(args("--launcherless", "-b", str(base), "-q", "-o", str(output))), 0)
                stage = bootstrap.call_args.args[0]
                self.assertNotEqual(stage, output)
                self.assertEqual(repair.call_args.kwargs["stripped_output"], output)
                self.assertEqual(repair.call_args.kwargs["section_mode"], "only-stripped")
                self.assertEqual(repair.call_args.args[1], base)
            self.assertFalse(stage.exists())
            self.assertEqual(original.read_bytes(), b"untouched")

    def test_repair_rejects_output_links_to_base(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "base" / "Cache.Windows").mkdir(parents=True)
            repair = root / "patch"
            repair.mkdir()
            try:
                (repair / "OpenWF").symlink_to(root / "base", target_is_directory=True)
            except OSError:
                self.skipTest("directory symlinks unavailable")
            with self.assertRaisesRegex(engine.RepairError, "linked output"):
                workflow.run_patch_command(args("--repair", str(repair), "-b", str(root / "base")))

    def test_mode_options_cannot_be_combined_with_capture(self):
        for values in (("--workers", "2"), ("--launcherless", "-b", "base", "-p", "Launcher.exe"),
                       ("--repair", "patch", "-b", "base", "-o", "other")):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                args(*values)

    def test_bootstrap_executable_reuses_verified_base_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base = root / "base"
            base.mkdir()
            output = root / "patch"
            output.mkdir()
            source = base / "Warframe.x64.exe"
            payload = b"MZ synthetic"
            source.write_bytes(payload)
            digest = hashlib.md5(payload, usedforsecurity=False).hexdigest()
            with patch.object(engine, "_curl_download_bytes") as cdn:
                result = engine._bootstrap_executable(output, base, None, engine.LauncherIndex(f"Warframe.x64.exe.{digest}.lzma", digest, 1, 1))
            self.assertEqual(result.read_bytes(), payload)
            self.assertEqual(source.read_bytes(), payload)
            cdn.assert_not_called()

    def test_verified_executable_copy_failure_does_not_download(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            payload = b"MZ synthetic"
            (root / "Warframe.x64.exe").write_bytes(payload)
            digest = hashlib.md5(payload, usedforsecurity=False).hexdigest()
            index = engine.LauncherIndex(f"Warframe.x64.exe.{digest}.lzma", digest, 1, 1)
            with patch.object(engine, "atomic_write", side_effect=PermissionError("read-only destination")), \
                    patch.object(engine, "_curl_download_bytes") as cdn:
                with self.assertRaisesRegex(PermissionError, "read-only destination"):
                    engine._bootstrap_executable(root / "patch", root, None, index)
                cdn.assert_not_called()

    def test_reuse_verified_exact_object_and_ignore_corrupt_previous_object(self):
        import struct

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            content, previous = root / "new", root / "old"
            digest = bytes(range(16))
            asset = engine.ManifestAsset("0", "packed", "/Example.bin", digest, 0x20000100)
            name = engine.cache_name(asset.logical_path, 0x44, asset.hash_b64, asset.namespace)
            body = engine.SHCC_PREAMBLE + struct.pack("<BII", 0, len(digest), len(digest)) + digest + b"\x52"
            valid = body + struct.pack("<I", engine.crc32c(body))
            old = previous / name
            old.parent.mkdir(parents=True)
            content.mkdir()
            old.write_bytes(valid)
            options = dict(content_root=content, oodle=object(), resolver=engine.TypeResolver(None, None, None),
                base_type_hints={("0", "/Example.bin"): 0x44}, base_group_type_hints={},
                openwf_hints={}, reuse_content_root=previous)
            cached = {}
            with patch.object(engine, "_iter_content_objects") as scan, contextlib.redirect_stdout(io.StringIO()):
                planned, total = engine.plan_manifest_downloads([asset], cached_results=cached, **options)
                scan.assert_not_called()
            self.assertEqual((planned, total), ([], 0))
            self.assertEqual(cached[asset.key][0], "copied")
            self.assertEqual((content / name).read_bytes(), valid)
            self.assertEqual(old.read_bytes(), valid)
            (content / name).unlink()
            with patch.object(engine, "atomic_write", side_effect=PermissionError("write denied")):
                planned, total = engine.plan_manifest_downloads([asset], cached_results=cached, **options)
            self.assertEqual((planned, total), ([], 0))
            self.assertEqual(cached[asset.key][:2], ("failed", "write denied"))
            old.write_bytes(b"corrupt")
            with contextlib.redirect_stdout(io.StringIO()):
                planned, total = engine.plan_manifest_downloads([asset], cached_results={}, **options)
            self.assertEqual((planned, total), ([asset], asset.cdn_size))
            self.assertFalse((content / name).exists())
            self.assertEqual(old.read_bytes(), b"corrupt")

    def test_capture_protects_resolved_cache_and_reused_content_before_fingerprinting(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base = root / "base"
            base.mkdir()
            cache = root / "install" / "Cache.Windows"
            cache.mkdir(parents=True)
            reuse = root / "reuse"
            reuse.mkdir()
            content = root / "content"
            (content / "0").mkdir(parents=True)
            try:
                (base / "Cache.Windows").symlink_to(cache, target_is_directory=True)
                (reuse / "Content").symlink_to(content, target_is_directory=True)
            except OSError:
                self.skipTest("directory symlinks unavailable")
            parsed = args("--steam-base", str(base), "--reuse-patch", str(reuse))
            with patch.object(engine, "base_toc_fingerprint") as fingerprint:
                for output in (cache.parent / "output", content / "output"):
                    with self.assertRaisesRegex(engine.RepairError, "read-only input"):
                        workflow.validate_capture_completion(parsed, output)
                fingerprint.assert_not_called()

    def test_capture_can_complete_after_launcher_exit(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base = root / "base"
            (base / "Cache.Windows").mkdir(parents=True)
            (base / "Cache.Windows" / "H.Cache.Windows.toc").write_bytes(b"fixture")
            out = root / "patches"
            out.mkdir()
            parsed = args("--steam-base", str(base), "--workers", "4", "--process", "Launcher.exe")
            workflow.validate_capture_completion(parsed, out)
            with self.assertRaisesRegex(engine.RepairError, "read-only input"):
                workflow.validate_capture_completion(parsed, base)
            session = out / "capture"
            session.mkdir()
            with patch.object(engine, "manifest_files", return_value=[object()]), patch.object(workflow, "run_patch_command", return_value=0) as run:
                self.assertEqual(workflow.complete_capture(parsed, session), 0)
                self.assertEqual(run.call_args.args[0].repair, session)
                self.assertEqual(run.call_args.args[0].workers, 4)
                self.assertIsNone(parsed.repair)
                self.assertEqual(len(parsed.base_fingerprint), 64)

    def test_oodle_runtime_is_under_tools(self):
        dll = engine.bundled_oodle_path()
        self.assertEqual(dll.parent.name, "tools")
        self.assertEqual(dll.stat().st_size, engine.OODLE_X64_SIZE)
        self.assertEqual(hashlib.sha256(dll.read_bytes()).hexdigest(), engine.OODLE_X64_SHA256)

    def test_frozen_and_source_type_cache_fingerprints_match(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "Warframe.x64.exe"
            path.write_bytes(b"synthetic executable")
            source = engine._type_cache_key(path)
            with patch.object(engine.sys, "frozen", True, create=True):
                frozen = engine._type_cache_key(path)
            self.assertEqual(source, frozen)
