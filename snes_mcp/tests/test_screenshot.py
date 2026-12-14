"""Usage: python test_screenshot.py <bridge-enabled Mesen> <Clock Tower (J).smc> <scene.mmo> [new PNG path]"""
import asyncio
import base64
from io import BytesIO
from pathlib import Path
import sys
import tempfile
import time

from PIL import Image
from clock_tower_session import with_clock_tower


async def verify(call):
    for mode, base, expected in (("current", None, 0xC00000), ("wram", None, 0x7E0000),
                                 ("zero", None, 0), ("selected", 0x7E0100, 0x7E0000),
                                 ("custom", 0x7F0000, 0x7F0000)):
        result = await call("snes_set_immediate_offset", address=0xC0D003, mode=mode, base=base)
        assert result["value"] == 0x1FFF and result["base_ea"] == expected
        assert result["width"] == 2 and result["listing"], result
    byte = await call("snes_set_immediate_offset", address=0xC0D00D, mode="wram")
    assert byte["width"] == 1 and byte["target_ea"] == 0x7E0080
    for ea, operand in ((0xC0D003, "#$1FFF"), (0xC0D00D, "#$80")):
        cleared = await call("snes_set_immediate_offset", address=ea, mode="clear")
        assert cleared["base_ea"] is None and cleared["target_ea"] is None
        assert operand in cleared["listing"].upper(), cleared
    await call("snes_debug_movie", action="play", movie_path=str(Path(sys.argv[3]).resolve()))
    await call("snes_run_until", address=0xC20010, max_polls=5)
    hit = await call("snes_run_until", address=0xC0D2D3, max_polls=600)
    assert hit["reason"] == "target", hit
    before = await call("snes_debug_status")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(sys.argv[4]).resolve() if len(sys.argv) > 4 else Path(folder) / "game frame.png"
        blocks = await call("snes_debug_screenshot", output_path=str(path))
        png = base64.b64decode(next(b.data for b in blocks if b.type == "image"), validate=True)
        assert path.read_bytes() == png
        with Image.open(BytesIO(png)) as image:
            image.load()
            assert image.format == "PNG" and image.width >= 256
            assert image.convert("RGB").getcolors(16) is None
            print("Captured", image.size, "PNG at", hex(before["pc"]), flush=True)
    after = await call("snes_debug_status")
    assert before["pc"] == after["pc"] == 0xC0D2D3 and after["state"] == "suspended"


if __name__ == "__main__":
    folder = tempfile.TemporaryDirectory()
    try:
        asyncio.run(with_clock_tower(*(Path(arg).resolve() for arg in sys.argv[1:3]), Path(folder.name), verify))
    finally:
        # Windows can keep IDB files open briefly after the Nexus worker disconnects.
        for attempt in range(40):
            try:
                folder.cleanup()
                break
            except PermissionError:
                if attempt == 39:
                    raise
                time.sleep(0.25)
