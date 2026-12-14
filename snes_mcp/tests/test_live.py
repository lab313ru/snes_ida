"""Read-only checks of the snes-mcp stack against the currently open IDA database.

Run with the snes-mcp venv Python:  python snes_mcp/tests/test_live.py
Uses snes_mcp.server's backend + remote declarations; never mutates the database.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from snes_mcp import server  # noqa: E402
from snes_mcp.backend import SnesBackendError  # noqa: E402
from snes_mcp.server import backend  # noqa: E402


def show(title, value):
    text = json.dumps(value, indent=1, default=str)
    if len(text) > 3000:
        text = text[:3000] + "\n... truncated"
    print("=== %s ===\n%s" % (title, text))


def main():
    try:
        handle = backend.handle()
    except SnesBackendError as exc:
        print("NO DATABASE:", exc)
        return 1
    print("attached:", handle.instance.idb_path, "(backend %s)" % handle.instance.backend)

    show("cart_info", backend.call(server.cart_info))
    segments = backend.call(server.list_segments)
    show("segments (first 12)", {"total": segments.get("total"), "counts": segments.get("counts"),
                                 "first": segments.get("segments", [])[:12]})
    show("resolve C0:8000", backend.call(server.resolve_address, "C0:8000"))
    show("resolve 00:FFFC", backend.call(server.resolve_address, "00:FFFC"))
    show("resolve 7E:1234", backend.call(server.resolve_address, "7E:1234"))
    show("resolve VRAM", backend.call(server.resolve_address, "01000000"))

    vectors = backend.call(server.cart_info).get("vectors", [])
    show("vectors", [v for v in vectors if v.get("value")])

    # Find the reset function and inspect its known registers.
    info = backend.call(server.cart_info)
    reset = next((v for v in info.get("vectors", []) if v.get("label") == "RESET"), None)
    if reset and reset.get("target_ea"):
        ea = reset["target_ea"]
        show("get_regs @ reset (0x%X..+0x40)" % ea, backend.call(server.get_regs, ea, ea + 0x40))

    # A d24 read where the module made offsets, and an immediate search.
    show("search_imm 0x8000", backend.call(server.search_imm, 0x8000, 10))
    show("width_mismatches", backend.call(server.width_mismatches, 5))
    show("auto_mx_fixes", backend.call(server.auto_mx_fixes, 5))

    # Tiles: first 4bpp tiles of the reset bank (grayscale).
    if reset and reset.get("target_ea"):
        show("tiles", backend.call(server.tile_pixels, reset["target_ea"], "4bpp", 4))

    show("debug_status", backend.call(server.debug_status))

    # io lookup is client side.
    from snes_mcp.io_map import lookup
    show("io_lookup INIDISP", lookup("INIDISP"))
    show("io_lookup 0x4200", lookup("4200"))
    return 0


if __name__ == "__main__":
    sys.exit(main())