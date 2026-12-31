"""One-shot update patch creation and repair, without starting a capture proxy."""
from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

import patch_engine as engine
from common import TOOL_DIR


def _overlap(first: Path, second: Path) -> bool:
    first, second = first.resolve(), second.resolve()
    return first.is_relative_to(second) or second.is_relative_to(first)


def _require_disjoint(path: Path, read_only: Path, label: str) -> None:
    if _overlap(path, read_only):
        raise engine.RepairError(f"{label} must be separate from read-only input: {read_only}")


def _reject_linked_output_tree(root: Path) -> None:
    # A portable capture normally contains plain files and directories only.
    # Do not let a junction/symlink redirect a repair's writes to the Steam base.
    if not root.exists():
        return
    for directory, children, files in os.walk(root, followlinks=False):
        for name in children + files:
            path = Path(directory) / name
            if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
                raise engine.RepairError(f"Refusing a linked output path: {path}")


def _new_output_path() -> Path:
    parent = TOOL_DIR / "output"
    timestamp = time.strftime("%Y-%m-%d_%H-%M-%S")
    candidate = parent / timestamp
    suffix = 2
    while candidate.exists():
        candidate = parent / f"{timestamp}_{suffix}"
        suffix += 1
    return candidate


def run_patch_command(args) -> int:
    base = args.steam_base.expanduser().resolve()
    if not base.is_dir():
        raise engine.RepairError(f"Steam base is not a directory: {base}")
    cache = engine.find_cache_windows_dir(base)
    if cache is None:
        raise engine.RepairError("Select the original unupdated Steam base or its Cache.Windows directory.")
    # Protect the installation root even if the user selected Cache.Windows.
    base_install = cache.resolve().parent

    reuse = args.reuse_patch.expanduser().resolve() if args.reuse_patch else None
    reuse_content = None
    if reuse is not None:
        candidates = (reuse / "OpenWF" / "Content", reuse / "Content", reuse)
        reuse_content = next((candidate for candidate in candidates if candidate.is_dir() and
                              any((candidate / namespace).is_dir() for namespace in ("0", "9", "A"))), None)
        if reuse_content is None:
            raise engine.RepairError(f"Previous patch has no OpenWF Content directory: {reuse}")
    read_only = [base, base_install]
    if reuse is not None:
        read_only += [reuse, reuse_content.resolve()]
    mode = args.section_mode
    source = args.repair.expanduser().resolve() if args.repair else None
    output = args.output.expanduser().resolve() if args.output else (
        _new_output_path().resolve() if args.launcherless or mode == "only-stripped" else source
    )
    type_cache = None if args.no_type_cache else (
        args.type_cache.expanduser().resolve() if args.type_cache else engine.DEFAULT_TYPE_CACHE.resolve()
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
        _reject_linked_output_tree(source)
        if not source.is_dir():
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

    if output.exists():
        raise engine.RepairError(f"Launcherless output already exists: {output}. Use a new directory.")
    output.parent.mkdir(parents=True, exist_ok=True)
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
        with tempfile.TemporaryDirectory(prefix=".nct-bootstrap-", dir=output.parent) as stage:
            staged = Path(stage)
            engine.bootstrap_launcherless(staged, base, **bootstrap_options)
            return engine.run(staged, base, stripped_output=output, **options)
    output.mkdir()
    engine.bootstrap_launcherless(output, base, **bootstrap_options)
    return engine.run(output, base, **options)
