"""Database-selection flow: auto GUI attach -> open worker ROM -> select back to the GUI db."""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_worker import make_rom  # noqa: E402
from snes_mcp.server import backend  # noqa: E402


def current():
    info = backend.status()
    cur = info.get("current") or {}
    return cur.get("path"), info.get("error")


def main():
    path, err = current()
    print("auto-select:", path, err or "")
    assert path and "Clock Tower" in path, "GUI database was not auto-selected"

    rom = Path(tempfile.mkdtemp(prefix="snes_sel_")) / "test.smc"
    make_rom(rom)
    backend.open_rom(str(rom))
    path, err = current()
    print("after open_rom:", path, err or "")
    assert path and "test.smc" in path, "headless worker was not selected"

    backend.set_preferred("Clock Tower")
    path, err = current()
    print("after select GUI:", path, err or "")
    assert path and "Clock Tower" in path, "switch back to the GUI database failed"

    backend.close()
    print("selection flow OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())