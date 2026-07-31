"""Resolve bundled assets and writable data paths for source and EXE runs."""

from __future__ import annotations

import os
import sys
from pathlib import Path


PRODUCT_DATA_DIR = "盘识"
CONFIG_FILES = ("settings.json", "user_labels.json")
KNOWLEDGE_FILE = "knowledge_base.json"


def bundled_root() -> Path:
    """Return the read-only source/bundle root containing frontend and defaults."""

    frozen_root = getattr(sys, "_MEIPASS", None)
    if frozen_root:
        return Path(str(frozen_root)).resolve()
    return Path(__file__).resolve().parents[1]


def default_runtime_root() -> Path:
    """Return a per-user writable root without requiring administrator rights."""

    override = os.environ.get("DISK_SENSE_HOME", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    local = os.environ.get("LOCALAPPDATA", "").strip()
    base = Path(local) if local else Path.home() / "AppData" / "Local"
    return (base / PRODUCT_DATA_DIR).resolve()


def _atomic_copy_if_needed(source: Path, destination: Path, *, always_refresh: bool) -> None:
    payload = source.read_bytes()
    if destination.is_file():
        if not always_refresh or destination.read_bytes() == payload:
            return
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_bytes(payload)
    os.replace(temporary, destination)


def prepare_runtime_project(
    bundle: Path | None = None,
    *,
    frozen: bool | None = None,
    target_root: Path | None = None,
) -> Path:
    """Create the writable EXE data home and return the application project root.

    The built-in knowledge base is refreshed on application upgrades. User settings
    and user labels are copied only on first run, so local choices are preserved.
    """

    bundle_root = (bundle or bundled_root()).resolve()
    is_frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
    runtime_override = os.environ.get("DISK_SENSE_HOME", "").strip()
    if not is_frozen and not runtime_override:
        return bundle_root

    project_root = (target_root or default_runtime_root()).resolve()
    source_data = bundle_root / "data"
    destination_data = project_root / "data"
    _atomic_copy_if_needed(
        source_data / KNOWLEDGE_FILE,
        destination_data / KNOWLEDGE_FILE,
        always_refresh=True,
    )
    for filename in CONFIG_FILES:
        _atomic_copy_if_needed(
            source_data / filename,
            destination_data / filename,
            always_refresh=False,
        )
    (destination_data / "runtime").mkdir(parents=True, exist_ok=True)
    return project_root
