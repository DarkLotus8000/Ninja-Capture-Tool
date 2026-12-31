"""One-shot update patch creation and repair, without starting a capture proxy."""
from __future__ import annotations

import copy
import os
import stat
import tempfile
import time
from pathlib import Path

import cache as engine
from common import TOOL_DIR, display_path_text, io_path, print_console, resolve_io_path, path_is_reparse_point

def _overlap(first: Path, second: Path) -> bool:
    first, second = resolve_io_path(first), resolve_io_path(second)
    return first.is_relative_to(second) or second.is_relative_to(first)

def _require_disjoint(path: Path, read_only: Path, label: str) -> None:
    if _overlap(path, read_only):
        raise engine.RepairError(f"{label} must be separate from read-only input: {display_path_text(read_only)}")

def _reject_linked_output_tree(root: Path) -> None:
    # A portable capture normally contains plain files and directories only.
    # Do not let a junction/symlink redirect a repair's writes to the Steam base.
    root = io_path(root)
    if path_is_reparse_point(root):
        raise engine.RepairError(f"Refusing a linked output path: {display_path_text(root)}")
    if not root.exists():
        return
    pending = [root]
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                if entry.is_symlink() or (os.name == "nt" and
                        entry.stat(follow_symlinks=False).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                    raise engine.RepairError(f"Refusing a linked output path: {display_path_text(entry.path)}")
                if entry.is_dir(follow_symlinks=False):
                    pending.append(entry.path)

def _new_output_path() -> Path:
    parent = TOOL_DIR / "output"
    timestamp = time.strftime("%Y-%m-%d_%H-%M-%S")
    candidate = parent / timestamp
    suffix = 2
    while io_path(candidate).exists():
        candidate = parent / f"{timestamp}_{suffix}"
        suffix += 1
    return candidate

def validate_capture_completion(args, metadata_root: Path) -> None:
    base = Path(display_path_text(resolve_io_path(args.steam_base.expanduser())))
    cache = engine.find_cache_windows_dir(io_path(base))
    if cache is None:
        raise engine.RepairError("Select the original unupdated Steam base or its Cache.Windows directory.")
    protected = [base, cache.parent]
    if args.reuse_patch is not None:
        protected.append(Path(display_path_text(resolve_io_path(args.reuse_patch.expanduser()))))
    for directory in protected:
        _require_disjoint(metadata_root, directory, "Capture output")
    actual = engine.base_toc_fingerprint(cache)
    if args.base_fingerprint is not None and actual != args.base_fingerprint:
        raise engine.RepairError(f"Steam base fingerprint mismatch: expected {args.base_fingerprint}, got {actual}.")
    # Pin the base before the launcher starts downloading, not just afterward.
    args.base_fingerprint = actual

def complete_capture(args, session_root: Path) -> int:
    content = io_path(session_root / "OpenWF" / "Content")
    if not engine.manifest_files(content) and not engine.h_cache_files(content):
        print_console("[Patch] WARNING: No captured B.Cache or H.Cache metadata; patch completion is unavailable.")
        return 1
    completion = copy.copy(args)
    completion.repair = session_root
    completion.output = None
    print_console("\n[Patch] Completing captured update patch against the read-only Steam base.")
    return run_patch_command(completion)

def run_patch_command(args) -> int:
    base = Path(display_path_text(resolve_io_path(args.steam_base.expanduser())))
    if not io_path(base).is_dir():
        raise engine.RepairError(f"Steam base is not a directory: {base}")
    cache = engine.find_cache_windows_dir(io_path(base))
    if cache is None:
        raise engine.RepairError("Select the original unupdated Steam base or its Cache.Windows directory.")
    # Protect the installation root even if the user selected Cache.Windows.
    base_install = resolve_io_path(cache).parent

    reuse = Path(display_path_text(resolve_io_path(args.reuse_patch.expanduser()))) if args.reuse_patch else None
    reuse_content = None
    if reuse is not None:
        candidates = (reuse / "OpenWF" / "Content", reuse / "Content", reuse)
        reuse_content = next((candidate for candidate in candidates if io_path(candidate).is_dir() and
                              any(io_path(candidate / namespace).is_dir() for namespace in ("0", "9", "A"))), None)
        if reuse_content is None:
            raise engine.RepairError(f"Previous patch has no OpenWF Content directory: {reuse}")
    read_only = [base, base_install]
    if reuse is not None:
        read_only += [reuse, resolve_io_path(reuse_content)]
    mode = args.section_mode
    source = Path(display_path_text(resolve_io_path(args.repair.expanduser()))) if args.repair else None
    output = Path(display_path_text(resolve_io_path(args.output.expanduser()))) if args.output else (
        _new_output_path().resolve() if args.launcherless or mode == "only-stripped" else source
    )
    type_cache = None if args.no_type_cache else (
        Path(display_path_text(resolve_io_path(args.type_cache.expanduser()))) if args.type_cache else engine.DEFAULT_TYPE_CACHE.resolve()
    )

    for protected in read_only:
        _require_disjoint(output, protected, "Patch output")
        if source is not None:
            _require_disjoint(source, protected, "Repair source")
        if type_cache is not None:
            _require_disjoint(type_cache, protected, "TypeCache")
    if type_cache is not None:
        _require_disjoint(type_cache, output, "TypeCache")
        if source is not None:
            _require_disjoint(type_cache, source, "TypeCache")
        _reject_linked_output_tree(type_cache)
    if source is not None and mode == "only-stripped":
        _require_disjoint(output, source, "Stripped output")

    _reject_linked_output_tree(output)
    if source is not None:
        if source != output:
            _reject_linked_output_tree(source)
        if not io_path(source).is_dir():
            raise engine.RepairError(f"Repair source is not a directory: {source}")
    workers = args.workers if args.workers is not None else engine.DEFAULT_DOWNLOAD_WORKERS
    base_fingerprint = args.base_fingerprint
    if args.launcherless:
        # Validate before fetching metadata, then pin the original base against
        # any changes occurring during the bootstrap window.
        actual = engine.base_toc_fingerprint(cache)
        if base_fingerprint is not None and actual != base_fingerprint:
            raise engine.RepairError(f"Steam base fingerprint mismatch: expected {base_fingerprint}, got {actual}.")
        base_fingerprint = actual
    options = dict(
        section_mode=mode,
        download_workers=workers,
        expected_base_fingerprint=base_fingerprint,
        type_cache=type_cache,
        parallel_oodle=not args.serial_oodle,
        reuse_content_root=reuse_content,
        openwf_log=args.openwf_log,
    )
    if source is not None:
        return engine.run(source, base, stripped_output=output if mode == "only-stripped" else None, **options)

    if io_path(output).exists():
        raise engine.RepairError(f"Launcherless output already exists: {output}. Use a new directory.")
    io_path(output.parent).mkdir(parents=True, exist_ok=True)
    print_console(f"[Launcherless] Output: {output}")
    print_console(f"[Base] Original unupdated Steam base: {base}")
    bootstrap_options = dict(
        index_file=args.index,
        manifest_type=args.manifest_type,
        type_cache=type_cache,
        workers=workers,
        reuse_root=reuse,
        reuse_content_root=reuse_content,
        parallel_oodle=not args.serial_oodle,
    )
    if mode == "only-stripped":
        # Metadata and non-stripped bootstrap objects are not part of this output.
        with tempfile.TemporaryDirectory(prefix=".nct-bootstrap-", dir=io_path(output.parent)) as stage:
            staged = Path(stage)
            return engine.run(staged, base, stripped_output=output,
                              bootstrap=engine.bootstrap_launcherless(staged, base, **bootstrap_options), **options)
    io_path(output).mkdir()
    return engine.run(output, base, bootstrap=engine.bootstrap_launcherless(output, base, **bootstrap_options), **options)
