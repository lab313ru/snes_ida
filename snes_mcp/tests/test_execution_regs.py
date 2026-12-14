"""Run with the bridge-enabled emulator and a Japanese Clock Tower ROM."""
import asyncio
from pathlib import Path
import sys
import tempfile
from clock_tower_session import with_clock_tower


async def verify(call):
    stop = await call("snes_run_until", address=0xC0D127, max_polls=100)
    assert stop["reason"] == "target"
    for ea, name in ((0xC0D0AA, "7E0060"), (0xC0D0C7, "7E0060"), (0xC0D101, "7E00C3"),
                     (0xC0D103, "7E00C2"), (0xC0D10D, "7E00DC"), (0xC0D0DD, "$00,X"),
                     (0xC0D0A5, "7E0150")):
        row = (await call("snes_get_regs", address=ea))["instructions"][0]
        assert name in row["text"], row
        assert row["d"]["value"] == 0 and row["db"]["value"] == row["pb"]["value"] == 0x80
        assert not row["register_conflicts"]
        assert row["observed_flags"]["E"] is False, row
        assert set(row["observed_flags"]) == set("NVMXDIZCE")
    check = await call("snes_verify_asar_range", start=0xC0D092, end=0xC0D138)
    assert check["match"] and check["assembled_size"] == 166
    assert (await call("snes_save"))["saved"]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        asyncio.run(with_clock_tower(*(Path(arg).resolve() for arg in sys.argv[1:]), Path(temp), verify))
