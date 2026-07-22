"""PyInstaller entry point for 盘识 Disk Sense."""

import sys

from backend.server import main


def _configure_utf8_output() -> None:
    """Keep Chinese startup messages safe when output is redirected on English Windows."""

    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if not callable(reconfigure):
            continue
        try:
            reconfigure(encoding="utf-8", errors="backslashreplace")
        except (OSError, ValueError):
            # Some embedded or already-closed streams cannot be reconfigured.
            continue


if __name__ == "__main__":
    _configure_utf8_output()
    raise SystemExit(main())
